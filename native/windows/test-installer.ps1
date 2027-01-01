$ErrorActionPreference = 'Stop'
$dist = Join-Path $PSScriptRoot '..\..\dist\native'
$source = Join-Path $dist 'Clash Club'
$installers = @(Get-ChildItem -LiteralPath $dist -Filter '*-windows-x86_64-setup.exe')
if ($installers.Count -ne 1) { throw 'Expected exactly one installer' }
$setup = $installers[0].FullName
$version = $installers[0].VersionInfo.ProductVersion
$build = git -C $PSScriptRoot rev-list --count HEAD
if ($LASTEXITCODE -ne 0 -or $installers[0].VersionInfo.FileVersion -cne "$version.$build" -or
    $installers[0].VersionInfo.ProductName -cne 'Clash Club' -or
    $installers[0].Name -cne "clash-club-$version-windows-x86_64-setup.exe") {
    throw 'Installer name and version must match the release and Git build number'
}
$root = Join-Path $env:LOCALAPPDATA 'Programs\Clash Club'
$app = Join-Path $root 'app'
$key = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\org.mihomo-party.clash-club.native'
$shortcutFolders = 'Programs', 'DesktopDirectory' | ForEach-Object { [Environment]::GetFolderPath($_) }
$shortcuts = $shortcutFolders | ForEach-Object { Join-Path $_ 'Clash Club.lnk' }

foreach ($path in @($root, $key) + $shortcuts) {
    if (Test-Path -LiteralPath $path) { throw "Test requires a clean Windows profile: $path already exists" }
}

function Invoke-Setup([string]$Path, [string]$Arguments = '/S') {
    $process = Start-Process -FilePath $Path -ArgumentList $Arguments -PassThru -Wait
    if ($process.ExitCode -ne 0) { throw "$Path exited with $($process.ExitCode)" }
}

# Silent mode must install the app without running it or the proxy.
Invoke-Setup $setup
$entry = Get-ItemProperty -LiteralPath $key
if ($entry.DisplayVersion -cne "$version Build $build" -or $entry.DisplayName -cne 'Clash Club') {
    throw 'Wrong installed name or version'
}
foreach ($shortcut in $shortcuts) {
    if (!(Test-Path -LiteralPath $shortcut)) { throw "Missing shortcut: $shortcut" }
}
Remove-Item -LiteralPath (@("$app\icon.ico") + $shortcuts)
Invoke-Setup $setup
foreach ($shortcut in $shortcuts) {
    if (!(Test-Path -LiteralPath $shortcut)) { throw "Missing shortcut after reinstall: $shortcut" }
}
$files = Get-ChildItem -LiteralPath $source -Recurse -File
if ((Get-ChildItem -LiteralPath $app -Recurse -File).Count -ne $files.Count) {
    throw 'Installed tree does not match the in-app update layout'
}
foreach ($file in $files) {
    $installed = Join-Path $app ([IO.Path]::GetRelativePath($source, $file.FullName))
    if ((Get-FileHash -LiteralPath $installed).Hash -ne (Get-FileHash -LiteralPath $file.FullName).Hash) {
        throw "Installer changed $installed"
    }
}

# Leave a synthetic user file among the binaries to guard against recursive removal.
$keep = Join-Path $app 'data-native\keep.txt'
New-Item -Path $keep -ItemType File -Value 'keep' -Force | Out-Null
# Pass _?= as the final unquoted NSIS argument so Uninstall.exe runs
# synchronously instead of copying itself to %TEMP% and exiting early.
Invoke-Setup "$root\Uninstall.exe" "/S _?=$root"
if ((Get-Content -LiteralPath $keep -Raw) -cne 'keep') { throw 'Uninstaller removed user data' }
foreach ($path in @($key, "$app\clash-club.exe", "$app\clash-club-ui.exe", "$app\resources", "$app\icon.ico") + $shortcuts) {
    if (Test-Path -LiteralPath $path) { throw "Uninstaller left $path" }
}
Write-Host "Verified installation, repair and removal of Clash Club $version"
