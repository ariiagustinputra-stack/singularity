pub(crate) mod consent;
use sha2::{Digest, Sha256};
use std::fmt;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone)]
pub struct PlatformError {
    pub code: &'static str,
    pub message: String,
}

impl PlatformError {
    pub fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}

impl fmt::Display for PlatformError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

impl std::error::Error for PlatformError {}

/// Canonicalized path identity produced by platform-native inspection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CanonicalPathInfo {
    /// Display path in canonical normalized form.
    pub canonical_path: String,
    /// Stable uniqueness key stored in `resource_installations.path_key`.
    pub path_key: String,
    /// Original normalized filesystem path used for opening/reading.
    pub os_path: PathBuf,
    /// Optional platform file-identity metadata (for audit/evidence).
    pub file_identity_note: String,
}

/// Computes a deterministic mutex identifier from the normalized root directory.
pub fn derive_mutex_name(root_dir: &Path) -> String {
    let raw = normalize_root_for_mutex(root_dir);
    let mut hasher = Sha256::new();
    hasher.update(b"SINGULARITY-INSTANCE-MUTEX-V1\0");
    hasher.update(raw.as_bytes());
    let digest = hasher.finalize();
    format!("Local\\SINGULARITY-{}", hex::encode(&digest[..16]))
}

fn normalize_root_for_mutex(root_dir: &Path) -> String {
    let resolved = std::fs::canonicalize(root_dir).unwrap_or_else(|_| root_dir.to_path_buf());
    let s = resolved.to_string_lossy().to_string();
    if cfg!(windows) {
        let stripped = s.strip_prefix(r"\\?\").unwrap_or(&s);
        stripped.replace('/', r"\").to_ascii_lowercase()
    } else {
        s
    }
}

/// Validates a path and resolves its canonical identity without executing it.
pub fn canonicalize_installation_path(raw_path: &str) -> Result<CanonicalPathInfo, PlatformError> {
    if raw_path.trim().is_empty() {
        return Err(PlatformError::new("INVALID_PATH", "path must not be empty"));
    }
    if raw_path.contains('\0') {
        return Err(PlatformError::new(
            "INVALID_PATH",
            "path must not contain NUL bytes",
        ));
    }
    if cfg!(windows) || looks_like_windows_path(raw_path) {
        validate_windows_path_syntax(raw_path)?;
    }

    #[cfg(windows)]
    {
        windows_impl::canonicalize_windows_path(raw_path)
    }

    #[cfg(not(windows))]
    {
        unix_impl::canonicalize_unix_path(raw_path)
    }
}

/// Pure syntax checks for Windows path forms that Slice 1 rejects explicitly.
pub fn validate_windows_path_syntax(raw_path: &str) -> Result<(), PlatformError> {
    // Reject UNC / network paths (`\\server\share` or `//server/share`).
    if raw_path.starts_with(r"\\?\UNC\") || raw_path.starts_with(r"\\.\") {
        return Err(PlatformError::new(
            "UNSUPPORTED_PATH",
            "device and UNC paths are not supported in Slice 1",
        ));
    }
    if let Some(rest) = raw_path.strip_prefix(r"\\?\") {
        // Extended-length local drive paths allowed only for `\\?\C:\...`.

        if !has_ascii_drive_prefix(rest) {
            return Err(PlatformError::new(
                "UNSUPPORTED_PATH",
                "unsupported extended-length path prefix",
            ));
        }
    } else if raw_path.starts_with(r"\\") || raw_path.starts_with("//") {
        return Err(PlatformError::new(
            "UNSUPPORTED_PATH",
            "UNC and network paths are not supported in Slice 1",
        ));
    } else if !has_ascii_drive_prefix(raw_path) {
        return Err(PlatformError::new(
            "INVALID_PATH",
            "Windows path must be absolute with a drive letter (e.g. D:\\tools\\app.exe)",
        ));
    }

    let after_prefix = raw_path.strip_prefix(r"\\?\").unwrap_or(raw_path);
    let rest = &after_prefix[2..]; // Skip `X:`.

    // Reject Alternate Data Streams (any colon after drive prefix).
    if rest.contains(':') {
        return Err(PlatformError::new(
            "UNSUPPORTED_PATH",
            "alternate data streams are not supported in Slice 1",
        ));
    }

    // Reject traversal segments (`..`), ambiguous dot segments (`.`),
    // trailing dot/space aliasing, and reserved DOS device names.
    for segment in rest.split(['\\', '/']) {
        if segment.is_empty() {
            continue;
        }
        if segment == ".." {
            return Err(PlatformError::new(
                "INVALID_PATH",
                "path traversal segments ('..') are rejected",
            ));
        }
        if segment == "." {
            return Err(PlatformError::new(
                "INVALID_PATH",
                "ambiguous '.' path segment is rejected",
            ));
        }
        if segment.ends_with('.') || segment.ends_with(' ') {
            return Err(PlatformError::new(
                "INVALID_PATH",
                "path segment ending with '.' or space creates Windows alias ambiguity",
            ));
        }
        if is_reserved_dos_name(segment) {
            return Err(PlatformError::new(
                "UNSUPPORTED_PATH",
                format!("reserved Windows device name '{segment}' is rejected"),
            ));
        }
    }

    Ok(())
}

fn is_reserved_dos_name(segment: &str) -> bool {
    let base = segment
        .split('.')
        .next()
        .unwrap_or(segment)
        .trim_end_matches(' ')
        .to_ascii_uppercase();
    matches!(
        base.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    )
}

fn looks_like_windows_path(raw: &str) -> bool {
    raw.starts_with(r"\\") || has_ascii_drive_prefix(raw)
}

fn has_ascii_drive_prefix(s: &str) -> bool {
    let bytes = s.as_bytes();
    bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes[2] == b'\\' || bytes[2] == b'/')
}

/// Checks if a single-instance mutex is currently held without holding it afterwards.
pub fn is_instance_running(root_dir: &Path) -> bool {
    match InstanceMutex::try_acquire(root_dir) {
        Ok(guard) => {
            drop(guard);
            false
        }
        Err(err) if err.code == "INSTANCE_ALREADY_RUNNING" => true,
        Err(_) => false,
    }
}

/// Cross-platform single-instance lock.
/// On Windows, uses a Win32 Named Mutex held by a dedicated owner thread so
/// `ReleaseMutex` is always invoked on the creating thread.
/// On Unix development/test hosts, uses a non-blocking `flock` lock file.
pub struct InstanceMutex {
    _inner: MutexInner,
}

enum MutexInner {
    #[cfg(windows)]
    Windows {
        shutdown_tx: Option<std::sync::mpsc::Sender<()>>,
        join: Option<std::thread::JoinHandle<()>>,
        name: String,
    },
    #[cfg(not(windows))]
    Unix { _file: std::fs::File, name: String },
}

impl InstanceMutex {
    pub fn try_acquire(root_dir: &Path) -> Result<Self, PlatformError> {
        let name = derive_mutex_name(root_dir);
        #[cfg(windows)]
        {
            windows_impl::acquire_windows_mutex(name)
        }
        #[cfg(not(windows))]
        {
            unix_impl::acquire_unix_lock(root_dir, name)
        }
    }

    pub fn name(&self) -> &str {
        match &self._inner {
            #[cfg(windows)]
            MutexInner::Windows { name, .. } => name,
            #[cfg(not(windows))]
            MutexInner::Unix { name, .. } => name,
        }
    }
}

#[cfg(windows)]
impl Drop for InstanceMutex {
    fn drop(&mut self) {
        let MutexInner::Windows {
            shutdown_tx, join, ..
        } = &mut self._inner;
        if let Some(tx) = shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(handle) = join.take() {
            let _ = handle.join();
        }
    }
}

#[cfg(windows)]
mod windows_impl {
    use super::*;
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use std::ptr::null_mut;
    use windows_sys::Win32::Foundation::{
        CloseHandle, GetLastError, ERROR_ALREADY_EXISTS, INVALID_HANDLE_VALUE,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FileCaseSensitiveInfo, GetFileAttributesW, GetFileInformationByHandle,
        GetFileInformationByHandleEx, GetFinalPathNameByHandleW, BY_HANDLE_FILE_INFORMATION,
        FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS,
        FILE_FLAG_OPEN_REPARSE_POINT, FILE_NAME_NORMALIZED, FILE_READ_ATTRIBUTES,
        FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, INVALID_FILE_ATTRIBUTES,
        OPEN_EXISTING, VOLUME_NAME_DOS,
    };
    use windows_sys::Win32::System::Threading::{CreateMutexW, ReleaseMutex};

    fn to_wide(s: &str) -> Vec<u16> {
        OsStr::new(s).encode_wide().chain(Some(0)).collect()
    }

    pub(super) fn acquire_windows_mutex(name: String) -> Result<InstanceMutex, PlatformError> {
        let (ready_tx, ready_rx) = std::sync::mpsc::channel::<Result<(), PlatformError>>();
        let (shutdown_tx, shutdown_rx) = std::sync::mpsc::channel::<()>();
        let thread_name = name.clone();

        let join = std::thread::Builder::new()
            .name("singularity-instance-mutex".to_string())
            .spawn(move || {
                let wide_name = to_wide(&thread_name);
                // SAFETY: `wide_name` is NUL-terminated UTF-16 and lives across the call.
                let handle = unsafe { CreateMutexW(null_mut(), 1, wide_name.as_ptr()) };
                if handle.is_null() {
                    let code = unsafe { GetLastError() };
                    let _ = ready_tx.send(Err(PlatformError::new(
                        "MUTEX_FAILED",
                        format!("CreateMutexW failed with Win32 error {code}"),
                    )));
                    return;
                }
                let last_err = unsafe { GetLastError() };
                if last_err == ERROR_ALREADY_EXISTS {
                    unsafe {
                        CloseHandle(handle);
                    }
                    let _ = ready_tx.send(Err(PlatformError::new(
                        "INSTANCE_ALREADY_RUNNING",
                        format!("another SINGULARITY instance holds mutex '{thread_name}'"),
                    )));
                    return;
                }

                let _ = ready_tx.send(Ok(()));
                let _ = shutdown_rx.recv();

                unsafe {
                    ReleaseMutex(handle);
                    CloseHandle(handle);
                }
            })
            .map_err(|e| PlatformError::new("MUTEX_FAILED", e.to_string()))?;

        match ready_rx.recv() {
            Ok(Ok(())) => Ok(InstanceMutex {
                _inner: MutexInner::Windows {
                    shutdown_tx: Some(shutdown_tx),
                    join: Some(join),
                    name,
                },
            }),
            Ok(Err(err)) => {
                let _ = join.join();
                Err(err)
            }
            Err(_) => {
                let _ = join.join();
                Err(PlatformError::new(
                    "MUTEX_FAILED",
                    "mutex owner thread terminated unexpectedly",
                ))
            }
        }
    }

    pub(super) fn canonicalize_windows_path(
        raw_path: &str,
    ) -> Result<CanonicalPathInfo, PlatformError> {
        let normalized_input = raw_path.replace('/', r"\");
        // A junction can disappear from the final path returned by Windows.
        verify_ancestors_safe(&normalized_input)?;
        let wide_input = to_wide(&normalized_input);

        // First inspect attributes without following reparse points.
        let attrs = unsafe { GetFileAttributesW(wide_input.as_ptr()) };
        if attrs == INVALID_FILE_ATTRIBUTES {
            let code = unsafe { GetLastError() };
            return Err(PlatformError::new(
                "RESOURCE_UNAVAILABLE",
                format!("path is not accessible (Win32 error {code})"),
            ));
        }
        if (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return Err(PlatformError::new(
                "UNSUPPORTED_PATH",
                "reparse points, symlinks, and junctions are not supported in Slice 1",
            ));
        }
        if (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0 {
            return Err(PlatformError::new(
                "INVALID_PATH",
                "path must refer to a regular file, not a directory",
            ));
        }

        // Open handle without following reparse points to verify identity and links.
        let handle = unsafe {
            CreateFileW(
                wide_input.as_ptr(),
                FILE_READ_ATTRIBUTES,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                null_mut(),
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
                null_mut(),
            )
        };
        if handle == INVALID_HANDLE_VALUE {
            let code = unsafe { GetLastError() };
            return Err(PlatformError::new(
                "RESOURCE_UNAVAILABLE",
                format!("failed to open file metadata handle (Win32 error {code})"),
            ));
        }

        let result = inspect_open_handle(handle);
        unsafe {
            CloseHandle(handle);
        }
        let (canonical_path, info, case_sensitive_parent) = result?;

        if (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return Err(PlatformError::new(
                "UNSUPPORTED_PATH",
                "reparse points, symlinks, and junctions are not supported in Slice 1",
            ));
        }

        if (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0 {
            return Err(PlatformError::new(
                "INVALID_PATH",
                "path must refer to a regular file, not a directory",
            ));
        }

        // Reject hard-linked aliases because multiple paths would refer to the same file.
        if info.nNumberOfLinks > 1 {
            return Err(PlatformError::new(
                "UNSUPPORTED_PATH",
                format!(
                    "file has {} hard links; hard-link aliases are rejected in Slice 1",
                    info.nNumberOfLinks
                ),
            ));
        }

        if case_sensitive_parent == Some(true) {
            return Err(PlatformError::new(
                "UNSUPPORTED_PATH",
                "per-directory case-sensitive Windows directories are rejected in Slice 1",
            ));
        }

        // Reject any ancestor directory that is a reparse point or case-sensitive.
        verify_ancestors_safe(&canonical_path)?;

        let vol_serial = info.dwVolumeSerialNumber;
        let file_index = ((info.nFileIndexHigh as u64) << 32) | (info.nFileIndexLow as u64);

        // Build deterministic path_key combining normalized case-folded path and file identity.
        let path_key = format!(
            "win:{vol_serial:08x}:{file_index:016x}:{}",
            canonical_path.to_ascii_lowercase()
        );

        let file_identity_note = format!(
            "volume={vol_serial:08x},file_index={file_index:016x},links={},case_sensitive_parent={:?}",
            info.nNumberOfLinks, case_sensitive_parent
        );

        Ok(CanonicalPathInfo {
            os_path: PathBuf::from(&canonical_path),
            canonical_path,
            path_key,
            file_identity_note,
        })
    }

    pub(super) fn inspect_open_handle(
        handle: windows_sys::Win32::Foundation::HANDLE,
    ) -> Result<(String, BY_HANDLE_FILE_INFORMATION, Option<bool>), PlatformError> {
        let mut buf = vec![0u16; 1024];
        let flags = FILE_NAME_NORMALIZED | VOLUME_NAME_DOS;
        let mut len =
            unsafe { GetFinalPathNameByHandleW(handle, buf.as_mut_ptr(), buf.len() as u32, flags) };
        if len == 0 {
            let code = unsafe { GetLastError() };
            return Err(PlatformError::new(
                "INVALID_PATH",
                format!("GetFinalPathNameByHandleW failed (Win32 error {code})"),
            ));
        }
        if len as usize >= buf.len() {
            buf.resize(len as usize + 1, 0);
            len = unsafe {
                GetFinalPathNameByHandleW(handle, buf.as_mut_ptr(), buf.len() as u32, flags)
            };
            if len == 0 || len as usize >= buf.len() {
                return Err(PlatformError::new(
                    "INVALID_PATH",
                    "failed to read full canonical Windows path",
                ));
            }
        }
        let raw_final = String::from_utf16_lossy(&buf[..len as usize]);
        let canonical = raw_final
            .strip_prefix(r"\\?\")
            .unwrap_or(&raw_final)
            .to_string();

        if !has_ascii_drive_prefix(&canonical) {
            return Err(PlatformError::new(
                "UNSUPPORTED_PATH",
                "resolved canonical path is not a local drive-letter path",
            ));
        }

        let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
        let ok = unsafe { GetFileInformationByHandle(handle, &mut info) };
        if ok == 0 {
            let code = unsafe { GetLastError() };
            return Err(PlatformError::new(
                "INVALID_PATH",
                format!("GetFileInformationByHandle failed (Win32 error {code})"),
            ));
        }

        // Check parent directory case-sensitivity if supported on this NTFS build.
        let parent = Path::new(&canonical).parent().map(Path::to_path_buf);
        let case_sensitive_parent = parent.and_then(|p| query_dir_case_sensitive(&p).ok());

        Ok((canonical, info, case_sensitive_parent))
    }

    fn verify_ancestors_safe(canonical_path: &str) -> Result<(), PlatformError> {
        let mut current = Path::new(canonical_path).parent();
        while let Some(dir) = current {
            let s = dir.to_string_lossy();
            let wide = to_wide(&s);
            let attrs = unsafe { GetFileAttributesW(wide.as_ptr()) };
            if attrs == INVALID_FILE_ATTRIBUTES {
                return Err(PlatformError::new(
                    "RESOURCE_UNAVAILABLE",
                    "cannot inspect ancestor",
                ));
            }
            if (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
                return Err(PlatformError::new(
                    "UNSUPPORTED_PATH",
                    format!(
                        "ancestor directory '{}' is a reparse point/junction",
                        dir.display()
                    ),
                ));
            }
            if query_dir_case_sensitive(dir)? {
                return Err(PlatformError::new(
                    "UNSUPPORTED_PATH",
                    format!(
                        "ancestor directory '{}' has case-sensitive mode enabled",
                        dir.display()
                    ),
                ));
            }
            current = dir.parent();
        }
        Ok(())
    }

    fn query_dir_case_sensitive(dir: &Path) -> Result<bool, PlatformError> {
        let wide = to_wide(&dir.to_string_lossy());
        let handle = unsafe {
            CreateFileW(
                wide.as_ptr(),
                FILE_READ_ATTRIBUTES,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                null_mut(),
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
                null_mut(),
            )
        };
        if handle == INVALID_HANDLE_VALUE {
            return Err(PlatformError::new(
                "METADATA_UNAVAILABLE",
                "could not open directory handle",
            ));
        }
        // Win32 FILE_CASE_SENSITIVE_INFO contains one ULONG Flags.
        let mut flags = 0u32;
        let ok = unsafe {
            GetFileInformationByHandleEx(
                handle,
                FileCaseSensitiveInfo,
                (&mut flags as *mut u32).cast(),
                std::mem::size_of_val(&flags) as u32,
            )
        };
        unsafe {
            CloseHandle(handle);
        }
        if ok == 0 {
            return Err(PlatformError::new(
                "METADATA_UNAVAILABLE",
                "FileCaseSensitiveInfo not supported on this filesystem",
            ));
        }
        Ok((flags & 0x1) != 0)
    }
}

#[cfg(not(windows))]
mod unix_impl {
    use super::*;
    use std::fs::OpenOptions;
    use std::os::unix::fs::MetadataExt;
    use std::os::unix::io::AsRawFd;

    extern "C" {
        fn flock(fd: i32, operation: i32) -> i32;
    }

    const LOCK_EX: i32 = 2;
    const LOCK_NB: i32 = 4;

    pub(super) fn acquire_unix_lock(
        root_dir: &Path,
        name: String,
    ) -> Result<InstanceMutex, PlatformError> {
        let lock_dir = root_dir.join("configs");
        std::fs::create_dir_all(&lock_dir)
            .map_err(|e| PlatformError::new("LOCK_ERROR", e.to_string()))?;
        let lock_path = lock_dir.join("instance.lock");
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&lock_path)
            .map_err(|e| PlatformError::new("LOCK_ERROR", e.to_string()))?;

        // SAFETY: `file` owns a valid open file descriptor.
        let rc = unsafe { flock(file.as_raw_fd(), LOCK_EX | LOCK_NB) };
        if rc != 0 {
            return Err(PlatformError::new(
                "INSTANCE_ALREADY_RUNNING",
                format!("another SINGULARITY instance holds lock for '{name}'"),
            ));
        }

        Ok(InstanceMutex {
            _inner: MutexInner::Unix { _file: file, name },
        })
    }

    pub(super) fn canonicalize_unix_path(
        raw_path: &str,
    ) -> Result<CanonicalPathInfo, PlatformError> {
        let path = Path::new(raw_path);
        if !path.is_absolute() {
            return Err(PlatformError::new("INVALID_PATH", "path must be absolute"));
        }
        for comp in path.components() {
            if matches!(comp, std::path::Component::ParentDir) {
                return Err(PlatformError::new(
                    "INVALID_PATH",
                    "path traversal segments ('..') are rejected",
                ));
            }
        }
        // Reject symlinks directly on the target path.
        let sym_meta = std::fs::symlink_metadata(path).map_err(|e| {
            PlatformError::new(
                "RESOURCE_UNAVAILABLE",
                format!("path is not accessible: {e}"),
            )
        })?;
        if sym_meta.file_type().is_symlink() {
            return Err(PlatformError::new(
                "UNSUPPORTED_PATH",
                "symlinks/reparse points are rejected in Slice 1",
            ));
        }
        if !sym_meta.is_file() {
            return Err(PlatformError::new(
                "INVALID_PATH",
                "path must refer to a regular file",
            ));
        }
        if sym_meta.nlink() > 1 {
            return Err(PlatformError::new(
                "UNSUPPORTED_PATH",
                "hard-link aliases are rejected in Slice 1",
            ));
        }

        // Also reject symlinked ancestor directories (matches Windows ancestor reparse check).
        let mut parent = path.parent();
        while let Some(dir) = parent {
            if let Ok(meta) = std::fs::symlink_metadata(dir) {
                if meta.file_type().is_symlink() {
                    return Err(PlatformError::new(
                        "UNSUPPORTED_PATH",
                        format!("ancestor directory '{}' is a symlink", dir.display()),
                    ));
                }
            }
            parent = dir.parent();
        }

        let canonical = std::fs::canonicalize(path).map_err(|e| {
            PlatformError::new(
                "RESOURCE_UNAVAILABLE",
                format!("failed to canonicalize path: {e}"),
            )
        })?;
        let canonical_str = canonical.to_string_lossy().to_string();
        let path_key = format!("posix:{}:{}", sym_meta.dev(), sym_meta.ino());
        let file_identity_note = format!(
            "platform=non-windows-dev,dev={},ino={},links={}",
            sym_meta.dev(),
            sym_meta.ino(),
            sym_meta.nlink()
        );

        Ok(CanonicalPathInfo {
            os_path: canonical,
            canonical_path: canonical_str,
            path_key,
            file_identity_note,
        })
    }
}

#[cfg(windows)]
pub(crate) fn matches_open_file(file: &std::fs::File, expected: &str) -> bool {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT,
    };
    let Ok((path, info, _)) = windows_impl::inspect_open_handle(file.as_raw_handle()) else {
        return false;
    };
    let index = (u64::from(info.nFileIndexHigh) << 32) | u64::from(info.nFileIndexLow);
    info.nNumberOfLinks == 1
        && info.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT) == 0
        && format!(
            "win:{:08x}:{index:016x}:{}",
            info.dwVolumeSerialNumber,
            path.to_ascii_lowercase()
        ) == expected
}
