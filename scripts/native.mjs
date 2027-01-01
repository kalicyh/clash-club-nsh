import { spawnSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import {
  chmodSync,
  copyFileSync,
  createReadStream,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  renameSync,
  rmSync,
  writeFileSync
} from 'node:fs'
import { join, resolve } from 'node:path'
import process from 'node:process'
import { fileURLToPath } from 'node:url'

const root = fileURLToPath(new URL('../', import.meta.url))
const native = join(root, 'native')
const mac = process.platform === 'darwin'
const win = process.platform === 'win32'
const linux = process.platform === 'linux'
const suffix = win ? '.exe' : ''
const bundledCore = 'concord' + suffix
const toolchain = process.env.RUSTUP_TOOLCHAIN || 'stable'
const rustup =
  spawnSync('rustup', ['which', '--toolchain', toolchain, 'cargo'], { stdio: 'ignore' }).status ===
  0
// Select the toolchain without bypassing the Cargo executable on PATH.
const toolchainArgs = rustup ? [`+${toolchain}`] : []

function run(program, args, cwd = native, capture = false) {
  const result = spawnSync(program, args, {
    cwd,
    encoding: 'utf8',
    maxBuffer: 16 * 1024 * 1024,
    stdio: capture ? ['ignore', 'pipe', 'inherit'] : 'inherit'
  })
  if (result.error) throw result.error
  if (result.status !== 0)
    throw new Error(program + ' failed (' + (result.status ?? result.signal) + ')')
  return result.stdout?.trim()
}

function cargo(args, capture = false) {
  return run('cargo', [...toolchainArgs, ...args], native, capture)
}

function buildNative() {
  // Package both daemon (`clash-club`) and UI (`clash-club-ui`) executables and
  // manifest metadata from the same Cargo invocation, including cache hits.
  const messages = cargo(
    [
      'build',
      '--workspace',
      '--release',
      '--locked',
      '--bin',
      'clash-club',
      '--bin',
      'clash-club-ui',
      '--message-format=json-render-diagnostics'
    ],
    true
  )
    .split('\n')
    .map((line) => JSON.parse(line))
  const daemonBin = messages.find(
    (m) => m.reason === 'compiler-artifact' && m.target.name === 'clash-club' && m.executable
  )
  const uiBin = messages.find(
    (m) => m.reason === 'compiler-artifact' && m.target.name === 'clash-club-ui' && m.executable
  )
  const build = messages.find(
    (m) =>
      m.reason === 'build-script-executed' &&
      (m.package_id === daemonBin?.package_id || m.package_id === uiBin?.package_id) &&
      existsSync(join(m.out_dir, 'nsh.json'))
  )
  if (!daemonBin || !uiBin || !build)
    throw new Error('Missing native executables or build metadata from Cargo')
  const manifest = JSON.parse(readFileSync(join(build.out_dir, 'nsh.json'), 'utf8'))
  process.stdout.write(`Cargo executable: ${daemonBin.executable}\n`)
  process.stdout.write(`Cargo UI executable: ${uiBin.executable}\n`)
  process.stdout.write(`${manifest.name} ${manifest.version} Build ${manifest.build}\n`)
  return { exe: daemonBin.executable, uiExe: uiBin.executable, manifest }
}

function copy(source, dest, exe = false) {
  copyFileSync(source, dest)
  if (exe && !win) chmodSync(dest, 0o755)
}
function signingIdentity() {
  if (!mac || process.argv[2] !== 'package') return '-'
  if (process.env.NSH_MACOS_SIGN_IDENTITY) return process.env.NSH_MACOS_SIGN_IDENTITY
  const list = run('/usr/bin/security', ['find-identity', '-v', '-p', 'codesigning'], native, true)
  const matches = [
    ...list.matchAll(/([0-9A-F]{40}) "(Developer ID Application|Apple Development):/g)
  ]
  if (matches.length > 1) throw new Error('Select one identity with NSH_MACOS_SIGN_IDENTITY')
  if (!matches.length) {
    if (process.env.CI) {
      throw new Error(
        'Missing macOS signing identity in CI; set NSH_MACOS_SIGN_IDENTITY=- explicitly for ad hoc builds.'
      )
    }
    console.warn('Ad hoc build. Set NSH_MACOS_SIGN_IDENTITY for signed builds.')
  }
  return matches[0]?.[1] ?? '-'
}
const identity = signingIdentity()
function sign(binary, hardened = false, id, entitlements) {
  const options = hardened ? ['--options', 'runtime'] : []
  if (entitlements) options.push('--entitlements', entitlements)
  if (id) options.push('--identifier', id)
  if (identity === '-') options.push('--timestamp=none')
  run('/usr/bin/codesign', ['--force', '--sign', identity, ...options, binary])
}
async function fileSha256(file) {
  const hash = createHash('sha256')
  for await (const chunk of createReadStream(file)) hash.update(chunk)
  return hash.digest('hex')
}

async function sidecars(dir, arch) {
  const manifest = JSON.parse(
    readFileSync(new URL('./native-concord.json', import.meta.url), 'utf8')
  )
  const target = `${process.platform}-${arch}`
  const pin = manifest.targets[target]
  const sidecar = join(dir, 'sidecar')
  mkdirSync(sidecar, { recursive: true })
  if (!pin) throw new Error('Missing Concord target for ' + arch)
  const sourceManifestPath = join(root, 'extra', 'sidecar', 'concord-build.json')
  const fromSource = existsSync(sourceManifestPath)
  let expectedCoreHash = pin.binarySha256
  let expectedLibrary = pin.library || null
  let expectedLibraryHash = pin.librarySha256 || null
  if (fromSource) {
    const built = JSON.parse(readFileSync(sourceManifestPath, 'utf8'))
    const source = manifest.source
    const revisionMatches = source?.release
      ? built.release === source.release && /^[a-f0-9]{40}$/.test(built.revision || '')
      : built.revision === source?.revision
    const hasTsnet = built.tsnet != null
    if (
      !source ||
      built.schema !== 1 ||
      built.repository !== source.repository ||
      !revisionMatches ||
      built.target !== target ||
      built.core?.file !== bundledCore ||
      !/^[a-f0-9]{64}$/.test(built.core?.sha256 || '') ||
      (hasTsnet &&
        (built.tsnet?.file !== pin.library ||
          built.tsnet?.pinned !== true ||
          !/^[a-f0-9]{64}$/.test(built.tsnet?.sha256 || '')))
    ) {
      throw new Error(
        'Invalid or stale source-built Concord metadata in extra/sidecar/concord-build.json'
      )
    }
    expectedCoreHash = built.core.sha256
    expectedLibrary = hasTsnet ? built.tsnet.file : null
    expectedLibraryHash = hasTsnet ? built.tsnet.sha256 : null
  }
  const binaries = [[bundledCore, expectedCoreHash]]
  if (expectedLibrary) binaries.push([expectedLibrary, expectedLibraryHash])
  for (const [name, hash] of binaries) {
    const bin = join(sidecar, name)
    copy(join(root, 'extra', 'sidecar', name), bin, name === bundledCore)
    if ((await fileSha256(bin)) !== hash) {
      throw new Error('SHA-256 mismatch for ' + name + '. Run nub run prepare:native')
    }
  }
  if (fromSource && expectedLibrary) {
    const coreBytes = readFileSync(join(sidecar, bundledCore))
    if (!coreBytes.includes(Buffer.from(expectedLibraryHash, 'ascii'))) {
      throw new Error('Source-built Concord does not embed the Tailscale library SHA-256 pin')
    }
  }
  for (const name of ['LICENSE', 'THIRD_PARTY_NOTICES.md']) {
    copy(join(root, 'extra', 'sidecar', name), join(sidecar, name))
  }
}
async function resources(dir) {
  const { geo } = JSON.parse(
    readFileSync(new URL('./native-concord.json', import.meta.url), 'utf8')
  )
  const files = join(dir, 'files')
  mkdirSync(files, { recursive: true })
  for (const name of ['country.mmdb', 'geoip.metadb', 'geosite.dat', 'ASN.mmdb']) {
    const src = join(root, 'extra', 'files', name)
    const dest = join(files, name)
    copy(src, dest)
    const expected = geo?.files?.[name]?.sha256
    if (!expected || (await fileSha256(dest)) !== expected) {
      throw new Error('SHA-256 mismatch for ' + name + '. Run nub run prepare:native')
    }
  }
  copy(join(root, 'LICENSE'), join(dir, 'LICENSE'))
  copy(join(native, 'assets', 'services', 'LICENSE.md'), join(dir, 'service-icons-LICENSE.md'))
}

function macInstaller(staging, app, output, manifest) {
  const payload = join(staging, 'payload')
  const scripts = join(staging, 'scripts')
  const components = join(staging, 'components.plist')
  const component = join(staging, 'ClashClub.pkg')
  const distribution = join(staging, 'Distribution')
  mkdirSync(scripts)
  for (const name of ['preinstall', 'postinstall']) {
    copy(join(native, 'macos', 'pkg', name), join(scripts, name), true)
  }
  // A LaunchDaemon inside an app must be notarized on Ventura and later. Keep
  // one sealed root network daemon in the PKG as a fallback for signed local
  // builds and for Monterey, never an executable found under a mutable path.
  if (identity !== '-') {
    const label = 'org.clash.club.network'
    const plist = join(scripts, label + '.plist')
    const contents = join(app, 'Contents')
    copy(join(contents, 'MacOS', 'club-network'), join(scripts, label), true)
    copy(join(contents, 'Library', 'LaunchDaemons', label + '.plist'), plist)
    run('/usr/bin/plutil', ['-remove', 'BundleProgram', plist])
    run('/usr/bin/plutil', [
      '-insert',
      'Program',
      '-string',
      '/Library/PrivilegedHelperTools/' + label,
      plist
    ])
    run('/usr/bin/plutil', ['-lint', plist])
  }
  run('/usr/bin/pkgbuild', ['--analyze', '--root', payload, components])
  run('/usr/bin/plutil', ['-replace', '0.BundleIsRelocatable', '-bool', 'NO', components])
  run('/usr/bin/plutil', ['-replace', '0.BundleOverwriteAction', '-string', 'upgrade', components])
  run('/usr/bin/pkgbuild', [
    '--root',
    payload,
    '--component-plist',
    components,
    '--identifier',
    manifest.id,
    '--version',
    manifest.version,
    '--ownership',
    'recommended',
    '--install-location',
    '/Applications',
    '--scripts',
    scripts,
    component
  ])

  // Installer requests a normal quit in the user's GUI session before preinstall runs.
  run('/usr/bin/productbuild', ['--synthesize', '--package', component, distribution])
  const xml = readFileSync(distribution, 'utf8')
  const end = '</installer-gui-script>'
  if (!xml.includes(end)) throw new Error('Invalid synthesized installer distribution')
  const title = manifest.name
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
  const close = `<pkg-ref id="${manifest.id}"><must-close><app id="${manifest.id}"/><app id="${manifest.id}.ui"/></must-close></pkg-ref>`
  writeFileSync(
    distribution,
    xml.replace(end, () => `<title>${title}</title>\n${close}\n${end}`)
  )
  const installer = process.env.NSH_MACOS_INSTALLER_IDENTITY
  run('/usr/bin/productbuild', [
    '--distribution',
    distribution,
    '--package-path',
    staging,
    ...(installer ? ['--sign', installer] : []),
    output
  ])
}

function writeMacPlist(path, fields, extraXml = '') {
  const values = Object.entries(fields)
    .map(([k, v]) => '<key>' + k + '</key><string>' + v + '</string>')
    .join('\n')
  writeFileSync(
    path,
    '<?xml version="1.0" encoding="UTF-8"?>\n<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">\n<plist version="1.0"><dict>\n' +
      values +
      '\n<key>NSHighResolutionCapable</key><true/>\n' +
      extraXml +
      '</dict></plist>\n'
  )
  run('/usr/bin/plutil', ['-lint', path])
}

function macBundle(output, exe, uiExe, manifest) {
  const contents = join(output, 'Contents')
  const bin = join(contents, 'MacOS')
  mkdirSync(bin, { recursive: true })
  const res = join(contents, 'Resources')
  // Legacy pinned Concord (< pure-Rust Tailscale) checks exact upstream tsnet bytes
  // before loading. Only verify the library and grant library-validation exemption when bundled.
  const library = join(res, 'sidecar', 'libconcord_tsnet.dylib')
  const hasLibrary = existsSync(library)
  if (hasLibrary) {
    run('/usr/bin/codesign', ['--verify', '--strict', library])
  }
  const label = 'org.clash.club.network'
  const network = join(native, 'macos', 'network')
  const service = join(bin, 'club-network')
  const daemons = join(contents, 'Library', 'LaunchDaemons')
  mkdirSync(daemons, { recursive: true })
  copy(join(network, label + '.plist'), join(daemons, label + '.plist'))
  run('/usr/bin/plutil', ['-lint', join(daemons, label + '.plist')])
  run('/usr/bin/clang', [
    '-Os',
    '-fobjc-arc',
    '-fblocks',
    process.arch === 'arm64' ? '-mmacosx-version-min=13.0' : '-mmacosx-version-min=12.0',
    ...['Foundation', 'Security', 'SystemConfiguration', 'IOKit'].flatMap((name) => [
      '-framework',
      name
    ]),
    ...['Service.m', 'Proxy.m', 'Tun.m'].map((name) => join(network, name)),
    '-o',
    service
  ])
  sign(service, true, label)
  run('/usr/bin/codesign', ['--verify', '--strict', service])
  sign(
    join(res, 'sidecar', bundledCore),
    true,
    'org.clash.club.core',
    hasLibrary ? join(native, 'macos', 'concord.entitlements') : ''
  )
  copy(join(root, 'build', 'icon.icns'), join(res, 'AppIcon.icns'))
  const name = 'clash-club'
  copy(exe, join(bin, name), true)
  const arch = run('/usr/bin/lipo', ['-archs', join(bin, name)], native, true)
  run('/usr/bin/lipo', [join(res, 'sidecar', bundledCore), '-verify_arch', arch])
  run('/usr/bin/lipo', [service, '-verify_arch', arch])
  if (hasLibrary) {
    run('/usr/bin/lipo', [library, '-verify_arch', arch])
  }

  // Bundle the ephemeral GUI process as a signed nested helper app so only the
  // lightweight resident daemon holds the `org.clash.club` XPC signing identity.
  const uiApp = join(contents, 'Helpers', 'Clash Club UI.app')
  const uiContents = join(uiApp, 'Contents')
  const uiBinDir = join(uiContents, 'MacOS')
  const uiResDir = join(uiContents, 'Resources')
  mkdirSync(uiBinDir, { recursive: true })
  mkdirSync(uiResDir, { recursive: true })
  const uiBinName = 'clash-club-ui'
  copy(uiExe, join(uiBinDir, uiBinName), true)
  run('/usr/bin/lipo', [join(uiBinDir, uiBinName), '-verify_arch', arch])
  copy(join(root, 'build', 'icon.icns'), join(uiResDir, 'AppIcon.icns'))
  const uiBundleId = `${manifest.id}.ui`
  writeMacPlist(
    join(uiContents, 'Info.plist'),
    {
      CFBundleDevelopmentRegion: 'zh_CN',
      CFBundleDisplayName: manifest.name,
      CFBundleName: manifest.name,
      CFBundleIdentifier: uiBundleId,
      CFBundleExecutable: uiBinName,
      CFBundleIconFile: 'AppIcon',
      CFBundlePackageType: 'APPL',
      CFBundleShortVersionString: manifest.version,
      CFBundleVersion: String(manifest.build),
      CFBundleInfoDictionaryVersion: '6.0',
      LSApplicationCategoryType: 'public.app-category.utilities',
      LSMinimumSystemVersion: arch === 'arm64' ? '13.0' : '12.0'
    },
    '<key>LSUIElement</key><true/>\n'
  )
  sign(uiApp, true, uiBundleId)
  run('/usr/bin/codesign', ['--verify', '--deep', '--strict', uiApp])

  const fields = {
    CFBundleDevelopmentRegion: 'zh_CN',
    CFBundleDisplayName: manifest.name,
    CFBundleName: manifest.name,
    CFBundleIdentifier: manifest.id,
    CFBundleExecutable: name,
    CFBundleIconFile: 'AppIcon',
    CFBundlePackageType: 'APPL',
    CFBundleShortVersionString: manifest.version,
    CFBundleVersion: String(manifest.build),
    CFBundleInfoDictionaryVersion: '6.0',
    LSApplicationCategoryType: 'public.app-category.utilities',
    LSMinimumSystemVersion: arch === 'arm64' ? '13.0' : '12.0'
  }
  writeMacPlist(join(contents, 'Info.plist'), fields, '<key>LSUIElement</key><true/>\n')
  sign(output, true)
  run('/usr/bin/codesign', ['--verify', '--deep', '--strict', output])
}

function windowsInstaller(app, output, manifest) {
  const programFiles = process.env['ProgramFiles(x86)'] || process.env.ProgramFiles
  const nsis = programFiles && join(programFiles, 'NSIS', 'makensis.exe')
  const compiler = nsis && existsSync(nsis) ? nsis : 'makensis.exe'
  run(compiler, [
    '/V2',
    '/WX',
    '/INPUTCHARSET',
    'UTF8',
    '/DPRODUCT=' + manifest.name,
    '/DVERSION=' + manifest.version,
    '/DBUILD=' + manifest.build,
    '/DSOURCE=' + app,
    '/DOUTPUT=' + output,
    join(native, 'windows', 'installer.nsi')
  ])
}

export async function pack() {
  const targets = run('rustc', [...toolchainArgs, '-vV'], native, true)
  const host = targets.match(/^host: (.+)$/m)?.[1]
  if (!host || (process.env.CARGO_BUILD_TARGET && process.env.CARGO_BUILD_TARGET !== host))
    throw new Error('Package on the target OS and CPU architecture')
  if (!existsSync(join(root, 'extra', 'sidecar', bundledCore)))
    throw new Error('Prepare Concord first with nub run prepare:native')
  // Keep stripping in Cargo. Xcode 16's strip can reject __LINKEDIT after
  // signature removal, and macOS shell wrappers can hide libLLVM from rust-objcopy.
  if (mac) process.env.RUSTC_WRAPPER = ''
  const dist = resolve(root, process.env.NSH_DIST_DIR || 'dist/native')
  mkdirSync(dist, { recursive: true })
  const staging = mkdtempSync(join(dist, '.bundle-'))
  const name = mac ? 'Clash Club.app' : 'Clash Club'
  const os = mac ? 'macos' : win ? 'windows' : 'linux'
  const cpu = host.split('-')[0]
  const arch = { x86_64: 'x64', aarch64: 'arm64', i686: 'ia32' }[cpu]
  const app = mac ? join(staging, 'payload', name) : join(staging, name)
  try {
    const res = mac ? join(app, 'Contents', 'Resources') : join(app, 'resources')
    await sidecars(res, arch)
    if (mac) {
      const { buildConcordWorker } = await import('./build-concord-worker.mjs')
      const built = buildConcordWorker(arch)
      const executable = typeof built === 'string' ? built : built.executable
      const library = typeof built === 'string' ? null : built.library
      copy(executable, join(res, 'sidecar', bundledCore), true)
      if (library) {
        copy(library, join(res, 'sidecar', 'libconcord_tsnet.dylib'))
      }
    }
    await resources(res)
    const { exe, uiExe, manifest } = buildNative()
    const ext = mac ? '.pkg' : win ? '.zip' : '.tar.gz'
    const archive = `clash-club-${manifest.version}-${os}-${cpu}${ext}`
    const output = join(staging, archive)
    if (mac) {
      macBundle(app, exe, uiExe, manifest)
      macInstaller(staging, app, output, manifest)
    } else {
      copy(exe, join(app, 'clash-club' + suffix), true)
      copy(uiExe, join(app, 'clash-club-ui' + suffix), true)
      copy(
        join(root, 'resources', win ? 'icon.ico' : linux ? 'icon-linux.png' : 'icon.png'),
        join(app, win ? 'icon.ico' : linux ? 'icon-linux.png' : 'icon.png')
      )
      run('tar', [win ? '-acf' : '-czf', output, name], staging)
    }
    const artifacts = [archive]
    if (win && host.startsWith('x86_64-')) {
      const installer = archive.replace(/\.zip$/, '-setup.exe')
      windowsInstaller(app, join(staging, installer), manifest)
      artifacts.push(installer)
    }
    for (const file of artifacts) {
      const hash = await fileSha256(join(staging, file))
      writeFileSync(join(staging, file + '.sha256'), hash + '  ' + file + '\n')
    }
    const final = join(dist, name)
    if (existsSync(final)) renameSync(final, join(staging, 'previous'))
    try {
      renameSync(app, final)
    } catch (error) {
      if (existsSync(join(staging, 'previous'))) renameSync(join(staging, 'previous'), final)
      throw error
    }
    for (const file of artifacts) {
      renameSync(join(staging, file), join(dist, file))
      renameSync(join(staging, file + '.sha256'), join(dist, file + '.sha256'))
      process.stdout.write(join(dist, file) + '\n')
    }
    return { version: manifest.version, archive: join(dist, archive) }
  } finally {
    rmSync(staging, { force: true, recursive: true })
  }
}

if (
  process.argv[1] &&
  realpathSync(process.argv[1]) === realpathSync(fileURLToPath(import.meta.url))
) {
  switch (process.argv[2]) {
    case 'dev':
      cargo(['build', '--workspace', '--locked', '--bin', 'clash-club', '--bin', 'clash-club-ui'])
      cargo(['run', '--locked', '-p', 'club-daemon', '--bin', 'clash-club'])
      break
    case 'test':
      cargo(['test', '--workspace', '--locked', '--all-targets'])
      break
    case 'check':
      cargo(['fmt', '--all', '--', '--check'])
      cargo(['clippy', '--workspace', '--locked', '--all-targets', '--', '-D', 'warnings'])
      break
    case 'package':
      await pack()
      break
    default:
      throw new Error('Usage: node scripts/native.mjs dev|check|test|package')
  }
}
