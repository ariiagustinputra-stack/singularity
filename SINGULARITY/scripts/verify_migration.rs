//! Test-only helper compiled into the native verifier's isolated temporary root.
use singularity::{authentication::SecretToken, config::AppConfig, database::activate_memory};

fn main() {
    let root = std::env::current_dir().unwrap();
    assert!(root.starts_with(std::env::temp_dir()));
    assert!(root
        .file_name()
        .unwrap()
        .to_string_lossy()
        .starts_with("singularity-native-"));
    let config = AppConfig::new(root, 47891).unwrap();
    let mut token = String::new();
    std::io::stdin().read_line(&mut token).unwrap();
    let owner = SecretToken::from_raw(token).unwrap();
    assert!(activate_memory(&config, &owner).unwrap().is_file());
}
