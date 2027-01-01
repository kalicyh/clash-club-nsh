use semver::Version;
use std::{env, fs, path::Path, process::Command};

fn git(args: &[&str]) -> String {
    let output = Command::new("git")
        .args(args)
        .output()
        .expect("Git is required to build Clash Club");
    assert!(
        output.status.success(),
        "git {} failed: {}",
        args[0],
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout)
        .unwrap()
        .trim_end()
        .to_owned()
}

fn release_tag(tag: &str) -> bool {
    tag.strip_prefix('v')
        .and_then(|s| Version::parse(s).ok())
        .is_some_and(|v| v.pre.is_empty() && v.build.is_empty())
}

fn version(head: &str) -> String {
    let reference = env::var("GITHUB_REF").unwrap_or_default();
    if let Some(tag) = reference.strip_prefix("refs/tags/") {
        assert!(
            release_tag(tag),
            "Expected a release tag in the form vX.Y.Z"
        );
        assert_eq!(
            git(&["rev-parse", &format!("{reference}^{{commit}}")]),
            head,
            "Release tag does not point to HEAD"
        );
        return tag[1..].to_owned();
    }

    // Filter before describe so a closer dev or prerelease tag cannot hide a release.
    let tags = git(&["tag", "--list", "v[0-9]*"]);
    let mut args = vec!["describe", "--tags", "--abbrev=0"];
    for tag in tags.lines().filter(|tag| release_tag(tag)) {
        args.extend(["--match", tag]);
    }
    assert!(
        args.len() > 3,
        "No vX.Y.Z release tag found. Fetch the project tags."
    );
    args.push(head);
    git(&args)[1..].to_owned()
}

pub fn generate() {
    let manifest_path = Path::new(file!()).with_file_name("nsh.json");
    println!("cargo:rerun-if-changed={}", manifest_path.display());
    println!("cargo:rerun-if-env-changed=GITHUB_REF");
    assert_eq!(
        git(&["rev-parse", "--is-shallow-repository"]),
        "false",
        "Build numbers require full history. Run git fetch --unshallow --tags."
    );
    // HEAD can stay unchanged across commits on a branch, or when tagging a built commit.
    for name in ["HEAD", "refs/heads", "refs/tags", "packed-refs"] {
        let path = git(&["rev-parse", "--git-path", name]);
        if Path::new(&path).exists() {
            println!("cargo:rerun-if-changed={path}");
        }
    }
    let head = git(&["rev-parse", "HEAD"]);
    let version = version(&head);
    let build: u64 = git(&["rev-list", "--count", &head]).parse().unwrap();
    println!("cargo:rustc-env=CLASH_CLUB_VERSION={version}");
    println!("cargo:rustc-env=CLASH_CLUB_BUILD={build}");

    let mut manifest: serde_json::Value =
        serde_json::from_str(include_str!("nsh.json")).expect("invalid nsh.json");
    let name = manifest["name"].as_str().expect("missing name in nsh.json");
    let id = manifest["id"].as_str().expect("missing id in nsh.json");
    println!("cargo:rustc-env=CLASH_CLUB_APP_NAME={name}");
    println!("cargo:rustc-env=CLASH_CLUB_APP_ID={id}");
    manifest["version"] = version.into();
    manifest["build"] = build.into();
    let out = env::var_os("OUT_DIR").unwrap();
    fs::write(Path::new(&out).join("nsh.json"), manifest.to_string()).unwrap();
}
