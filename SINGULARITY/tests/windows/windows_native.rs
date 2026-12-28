#![cfg(windows)]

use singularity::platform::{
    canonicalize_installation_path, derive_mutex_name, validate_windows_path_syntax, InstanceMutex,
};
use std::fs;
use tempfile::TempDir;

#[test]
fn win_mutex_blocks_second_instance() {
    let dir = TempDir::new().expect("tempdir");
    let expected_name = derive_mutex_name(dir.path());
    assert!(expected_name.starts_with(r"Local\SINGULARITY-"));

    let g1 = InstanceMutex::try_acquire(dir.path()).expect("first mutex");
    assert_eq!(g1.name(), expected_name);
    let g2 = InstanceMutex::try_acquire(dir.path());
    assert!(
        g2.is_err(),
        "second instance must be rejected by Win32 mutex"
    );
    drop(g1);

    let _g3 = InstanceMutex::try_acquire(dir.path()).expect("re-acquire mutex");
}

#[test]
fn win_path_rejects_unsupported_forms() {
    assert!(validate_windows_path_syntax(r"relative\tool.exe").is_err());
    assert!(validate_windows_path_syntax(r"\\server\share\tool.exe").is_err());
    assert!(validate_windows_path_syntax(r"\\.\pipe\something").is_err());
    assert!(validate_windows_path_syntax(r"C:\a\..\b\tool.exe").is_err());
    assert!(validate_windows_path_syntax(r"C:\tools\tool.exe:ads").is_err());
    assert!(validate_windows_path_syntax(r"C:\tools\.\tool.exe").is_err());
    assert!(validate_windows_path_syntax(r"C:\tools\tool.exe.").is_err());
    assert!(validate_windows_path_syntax(r"C:\tools\tool.exe ").is_err());
    assert!(validate_windows_path_syntax(r"C:\tools\NUL.exe").is_err());
}

#[test]
fn win_case_insensitive_alias_shares_path_key() {
    let dir = TempDir::new().expect("tempdir");
    let file = dir.path().join("MyTool.exe");
    fs::write(&file, b"fixture").expect("write");

    let upper = file.to_string_lossy().to_uppercase();
    let lower = file.to_string_lossy().to_lowercase();

    let c1 = canonicalize_installation_path(&upper).expect("canon upper");
    let c2 = canonicalize_installation_path(&lower).expect("canon lower");
    assert_eq!(c1.path_key, c2.path_key);
}

#[test]
fn win_hardlink_alias_is_rejected() {
    let dir = TempDir::new().expect("tempdir");
    let original = dir.path().join("orig.exe");
    let hardlink = dir.path().join("link.exe");
    fs::write(&original, b"fixture").expect("write");
    fs::hard_link(&original, &hardlink).expect("hard_link");

    assert!(canonicalize_installation_path(&original.to_string_lossy()).is_err());
    assert!(canonicalize_installation_path(&hardlink.to_string_lossy()).is_err());
}

#[test]
fn win_rejects_junction_before_canonicalization() {
    let dir = TempDir::new().unwrap();
    fs::create_dir(dir.path().join("target")).unwrap();
    fs::write(dir.path().join("target/tool.exe"), b"fixture").unwrap();
    assert!(std::process::Command::new("cmd.exe")
        .current_dir(dir.path())
        .args(["/D", "/C", "mklink", "/J", "alias", "target"])
        .output()
        .unwrap()
        .status
        .success());
    assert!(
        canonicalize_installation_path(&dir.path().join("alias/tool.exe").to_string_lossy())
            .is_err()
    );
}

#[test]
fn locked_file_is_unreadable_until_released() {
    use singularity::integrity::{compute_file_sha256, IntegrityObservation};
    use std::os::windows::fs::OpenOptionsExt;
    let dir = TempDir::new().unwrap();
    let file = dir.path().join("locked.exe");
    fs::write(&file, b"locked").unwrap();
    let lock = fs::OpenOptions::new()
        .read(true)
        .share_mode(0)
        .open(&file)
        .unwrap();
    assert!(matches!(
        compute_file_sha256(&file),
        Err(IntegrityObservation::Unreadable)
    ));
    drop(lock);
    assert!(compute_file_sha256(&file).is_ok());
}
