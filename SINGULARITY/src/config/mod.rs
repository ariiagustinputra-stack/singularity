use std::fmt;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

pub const DEFAULT_WINDOWS_ROOT: &str = r"D:\SINGULARITY";
pub const DEFAULT_PORT: u16 = 47891;
pub const MAX_BODY_BYTES: usize = 64 * 1024;
pub const MAX_STRING_LEN: usize = 512;
pub const MAX_REASON_LEN: usize = 1024;
pub const MAX_PREFERENCES: usize = 8;
pub const MAX_CONCURRENT_REQUESTS: usize = 32;
pub const REQUEST_TIMEOUT_SECS: u64 = 15;
pub const WRITER_QUEUE_CAPACITY: usize = 128;
pub const MAX_AUDIT_PAGE_SIZE: usize = 100;
pub const DEFAULT_AUDIT_PAGE_SIZE: usize = 50;
pub const MAX_RESOLVE_RETRIES: usize = 3;
pub const PROTOCOL_VERSION: &str = "1.0";

#[derive(Debug, Clone)]
pub struct AppConfig {
    pub root_dir: PathBuf,
    pub host: Ipv4Addr,
    pub port: u16,
    pub max_body_bytes: usize,
    pub max_concurrent_requests: usize,
    pub request_timeout_secs: u64,
    pub writer_queue_capacity: usize,
}

impl AppConfig {
    pub fn new(root_dir: PathBuf, port: u16) -> Result<Self, ConfigError> {
        let cfg = Self {
            root_dir,
            host: Ipv4Addr::LOCALHOST,
            port,
            max_body_bytes: MAX_BODY_BYTES,
            max_concurrent_requests: MAX_CONCURRENT_REQUESTS,
            request_timeout_secs: REQUEST_TIMEOUT_SECS,
            writer_queue_capacity: WRITER_QUEUE_CAPACITY,
        };
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn default_root() -> PathBuf {
        if let Ok(env_root) = std::env::var("SINGULARITY_ROOT") {
            let trimmed = env_root.trim();
            if !trimmed.is_empty() {
                return PathBuf::from(trimmed);
            }
        }
        if cfg!(windows) {
            PathBuf::from(DEFAULT_WINDOWS_ROOT)
        } else {
            PathBuf::from("./singularity-data")
        }
    }

    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.host != Ipv4Addr::LOCALHOST {
            return Err(ConfigError(
                "HTTP gateway must bind exclusively to 127.0.0.1".to_string(),
            ));
        }
        if self.max_body_bytes == 0 || self.max_body_bytes > 1024 * 1024 {
            return Err(ConfigError(
                "max_body_bytes must be between 1 and 1048576".to_string(),
            ));
        }
        if self.writer_queue_capacity == 0 {
            return Err(ConfigError(
                "writer_queue_capacity must be greater than zero".to_string(),
            ));
        }
        Ok(())
    }

    pub fn bind_addr(&self) -> std::net::SocketAddr {
        std::net::SocketAddr::from((self.host, self.port))
    }

    pub fn bin_dir(&self) -> PathBuf {
        self.root_dir.join("bin")
    }

    pub fn database_dir(&self) -> PathBuf {
        self.root_dir.join("database")
    }

    pub fn database_path(&self) -> PathBuf {
        self.database_dir().join("singularity.sqlite3")
    }

    pub fn configs_dir(&self) -> PathBuf {
        self.root_dir.join("configs")
    }

    pub fn logs_dir(&self) -> PathBuf {
        self.root_dir.join("logs")
    }

    pub fn temp_dir(&self) -> PathBuf {
        self.root_dir.join("temp")
    }

    pub fn lock_file_path(&self) -> PathBuf {
        self.configs_dir().join("instance.lock")
    }

    pub fn ensure_runtime_dirs(&self) -> Result<(), std::io::Error> {
        for dir in [
            &self.root_dir,
            &self.bin_dir(),
            &self.database_dir(),
            &self.configs_dir(),
            &self.logs_dir(),
            &self.temp_dir(),
        ] {
            std::fs::create_dir_all(dir)?;
        }
        Ok(())
    }

    pub fn resolve_root(explicit: Option<&Path>) -> PathBuf {
        match explicit {
            Some(p) => p.to_path_buf(),
            None => Self::default_root(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct ConfigError(pub String);

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl std::error::Error for ConfigError {}

/// Returns current UTC Unix timestamp in milliseconds.
pub fn now_unix_ms() -> i64 {
    let dur = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    i64::try_from(dur.as_millis()).unwrap_or(i64::MAX)
}

/// Validates that a string is a canonical lowercase/standard UUID v4.
pub fn validate_uuid_v4(value: &str) -> Result<String, &'static str> {
    let parsed = uuid::Uuid::parse_str(value).map_err(|_| "invalid UUID syntax")?;
    if parsed.get_version() != Some(uuid::Version::Random) {
        return Err("UUID must be version 4");
    }
    Ok(parsed.hyphenated().to_string())
}

/// Generates a new random UUID v4 string.
pub fn new_uuid_v4() -> String {
    uuid::Uuid::new_v4().hyphenated().to_string()
}

/// Validates a resource type (`runtime` or `tool`).
pub fn validate_resource_type(value: &str) -> Result<&'static str, &'static str> {
    match value {
        "runtime" => Ok("runtime"),
        "tool" => Ok("tool"),
        _ => Err("resource type must be 'runtime' or 'tool'"),
    }
}

/// Validates a resource name (lowercase alphanumeric, hyphen, underscore, dot; 1..=64 chars).
pub fn validate_resource_name(value: &str) -> Result<(), &'static str> {
    if value.is_empty() || value.len() > 64 {
        return Err("resource name must be 1..=64 characters");
    }
    if !value
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err("resource name must contain only lowercase ASCII, digits, '-', '_', or '.'");
    }
    if value.starts_with('.') || value.contains("..") {
        return Err("resource name must not start with '.' or contain '..'");
    }
    Ok(())
}

/// Validates a permission scope (`*` or `<type>:<name>`).
pub fn validate_scope(scope: &str) -> Result<(), &'static str> {
    if scope == "*" {
        return Ok(());
    }
    let Some((res_type, res_name)) = scope.split_once(':') else {
        return Err("scope must be '*' or '<type>:<name>'");
    };
    validate_resource_type(res_type)?;
    validate_resource_name(res_name)?;
    Ok(())
}
