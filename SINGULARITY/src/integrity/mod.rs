use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

pub const HASH_SCOPE_ENTRYPOINT_ONLY: &str = "ENTRYPOINT_ONLY";
const HASH_BUFFER_SIZE: usize = 64 * 1024;
const MAX_PE_RESOURCE_BYTES: usize = 4 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Architecture {
    #[serde(rename = "x86_64")]
    X86_64,
    #[serde(rename = "x86")]
    X86,
    #[serde(rename = "arm64")]
    Arm64,
    #[serde(rename = "unknown")]
    Unknown,
}

impl Architecture {
    pub fn as_str(self) -> &'static str {
        match self {
            Architecture::X86_64 => "x86_64",
            Architecture::X86 => "x86",
            Architecture::Arm64 => "arm64",
            Architecture::Unknown => "unknown",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "x86_64" => Some(Architecture::X86_64),
            "x86" => Some(Architecture::X86),
            "arm64" => Some(Architecture::Arm64),
            "unknown" => Some(Architecture::Unknown),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum IntegrityObservation {
    Match,
    Mismatch,
    Missing,
    Unreadable,
    Unchecked,
}

impl IntegrityObservation {
    pub fn as_str(self) -> &'static str {
        match self {
            IntegrityObservation::Match => "MATCH",
            IntegrityObservation::Mismatch => "MISMATCH",
            IntegrityObservation::Missing => "MISSING",
            IntegrityObservation::Unreadable => "UNREADABLE",
            IntegrityObservation::Unchecked => "UNCHECKED",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum MetadataComparison {
    Match,
    Conflict,
    Incomparable,
    Unavailable,
}

#[derive(Debug, Clone)]
pub struct PassiveInspection {
    pub sha256: [u8; 32],
    pub architecture: Architecture,
    pub metadata_version: Option<String>,
    pub metadata_status: String,
    pub file_size: u64,
}

/// Computes SHA-256 of a file using streaming buffered reads without executing it.
pub fn compute_file_sha256(path: &Path) -> Result<([u8; 32], u64), IntegrityObservation> {
    hash_open_file(&mut open_entrypoint(path, None)?)
}

fn open_entrypoint(path: &Path, expected: Option<&str>) -> Result<File, IntegrityObservation> {
    let mut options = File::options();
    options.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::{
            FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_READ,
        };
        options
            .share_mode(FILE_SHARE_READ)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let file = match options.open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(IntegrityObservation::Missing);
        }
        Err(_) => return Err(IntegrityObservation::Unreadable),
    };
    #[cfg(windows)]
    if expected.is_some_and(|key| !crate::platform::matches_open_file(&file, key)) {
        return Err(IntegrityObservation::Mismatch);
    }
    #[cfg(not(windows))]
    if expected.is_some_and(|key| {
        crate::platform::canonicalize_installation_path(&path.to_string_lossy())
            .map_or(true, |p| p.path_key != key)
    }) {
        return Err(IntegrityObservation::Mismatch);
    }
    Ok(file)
}

fn hash_open_file(file: &mut File) -> Result<([u8; 32], u64), IntegrityObservation> {
    let mut hasher = Sha256::new();
    let mut buf = [0u8; HASH_BUFFER_SIZE];
    let mut total: u64 = 0;

    loop {
        match file.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                hasher.update(&buf[..n]);
                total = total.saturating_add(n as u64);
            }
            Err(_) => return Err(IntegrityObservation::Unreadable),
        }
    }

    Ok((hasher.finalize().into(), total))
}

/// Inspects an entrypoint file passively (SHA-256, PE architecture, optional VS_FIXEDFILEINFO version).
/// Never executes the file and never loads it as a library.
pub fn inspect_entrypoint_passive(path: &Path) -> Result<PassiveInspection, IntegrityObservation> {
    inspect_verified(path, None)
}

pub(crate) fn inspect_verified(
    path: &Path,
    expected: Option<&str>,
) -> Result<PassiveInspection, IntegrityObservation> {
    let mut file = open_entrypoint(path, expected)?;
    let (sha256, file_size) = hash_open_file(&mut file)?;
    file.rewind()
        .map_err(|_| IntegrityObservation::Unreadable)?;
    let (architecture, metadata_version, metadata_status) = parse_pe_passive(&mut file);
    Ok(PassiveInspection {
        sha256,
        architecture,
        metadata_version,
        metadata_status,
        file_size,
    })
}

/// Checks current file bytes against a recorded baseline hash without modifying state.
pub fn verify_entrypoint_hash(
    path: &Path,
    baseline_hash: &[u8; 32],
) -> (IntegrityObservation, Option<[u8; 32]>) {
    verify_open_entrypoint(path, baseline_hash, None)
}

pub(crate) fn verify_open_entrypoint(
    path: &Path,
    baseline_hash: &[u8; 32],
    expected: Option<&str>,
) -> (IntegrityObservation, Option<[u8; 32]>) {
    match open_entrypoint(path, expected).and_then(|mut file| hash_open_file(&mut file)) {
        Ok((observed, _)) => {
            if &observed == baseline_hash {
                (IntegrityObservation::Match, Some(observed))
            } else {
                (IntegrityObservation::Mismatch, Some(observed))
            }
        }
        Err(obs) => (obs, None),
    }
}

/// Compares `claimed_version` with passive `metadata_version` conservatively.
/// Only reports `Conflict` when both parse cleanly into comparable numeric tuples and differ.
pub fn compare_claimed_and_metadata(
    claimed_version: &str,
    metadata_version: Option<&str>,
) -> MetadataComparison {
    let Some(meta) = metadata_version else {
        return MetadataComparison::Unavailable;
    };
    let Some(claimed_parts) = parse_numeric_prefix(claimed_version) else {
        return MetadataComparison::Incomparable;
    };
    let Some(meta_parts) = parse_numeric_prefix(meta) else {
        return MetadataComparison::Incomparable;
    };

    // Compare major, minor, patch (default missing minor/patch to 0).
    for idx in 0..3 {
        let c = claimed_parts.get(idx).copied().unwrap_or(0);
        let m = meta_parts.get(idx).copied().unwrap_or(0);
        if c != m {
            return MetadataComparison::Conflict;
        }
    }
    // If both explicitly specify a 4th component (Windows revision), compare it too.
    if claimed_parts.len() >= 4 && meta_parts.len() >= 4 && claimed_parts[3] != meta_parts[3] {
        return MetadataComparison::Conflict;
    }

    MetadataComparison::Match
}

fn parse_numeric_prefix(s: &str) -> Option<Vec<u64>> {
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return None;
    }
    // Strip prerelease/build suffix only if separated cleanly after numeric core.
    let core = trimmed.split(['-', '+']).next().unwrap_or(trimmed);
    let mut parts = Vec::new();
    for seg in core.split('.') {
        if seg.is_empty() || !seg.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        parts.push(seg.parse::<u64>().ok()?);
    }
    if parts.is_empty() || parts.len() > 4 {
        return None;
    }
    Some(parts)
}

/// Pure-Rust passive PE32/PE32+ header & RT_VERSION parser (no unsafe, no execution).
fn parse_pe_passive(file: &mut File) -> (Architecture, Option<String>, String) {
    let mut dos = [0u8; 64];
    if file.read_exact(&mut dos).is_err() || &dos[0..2] != b"MZ" {
        return (
            Architecture::Unknown,
            None,
            "UNAVAILABLE_NOT_A_PE_FILE".to_string(),
        );
    }

    let pe_offset = u32::from_le_bytes([dos[0x3C], dos[0x3D], dos[0x3E], dos[0x3F]]) as u64;
    if pe_offset == 0 || pe_offset > 1024 * 1024 {
        return (
            Architecture::Unknown,
            None,
            "UNAVAILABLE_INVALID_PE_OFFSET".to_string(),
        );
    }
    if file.seek(SeekFrom::Start(pe_offset)).is_err() {
        return (
            Architecture::Unknown,
            None,
            "UNAVAILABLE_INVALID_PE_OFFSET".to_string(),
        );
    }

    let mut pe_header = [0u8; 24];
    if file.read_exact(&mut pe_header).is_err() || &pe_header[0..4] != b"PE\0\0" {
        return (
            Architecture::Unknown,
            None,
            "UNAVAILABLE_INVALID_PE_SIGNATURE".to_string(),
        );
    }

    let machine = u16::from_le_bytes([pe_header[4], pe_header[5]]);
    let num_sections = u16::from_le_bytes([pe_header[6], pe_header[7]]) as usize;
    let opt_header_size = u16::from_le_bytes([pe_header[20], pe_header[21]]) as usize;

    let arch = match machine {
        0x8664 => Architecture::X86_64,
        0x014c => Architecture::X86,
        0xaa64 => Architecture::Arm64,
        _ => Architecture::Unknown,
    };

    if !(96..=4096).contains(&opt_header_size) || num_sections == 0 || num_sections > 96 {
        return (arch, None, "UNAVAILABLE_NO_RESOURCE_DIRECTORY".to_string());
    }

    let mut opt = vec![0u8; opt_header_size];
    if file.read_exact(&mut opt).is_err() {
        return (
            arch,
            None,
            "UNAVAILABLE_TRUNCATED_OPTIONAL_HEADER".to_string(),
        );
    }

    let magic = u16::from_le_bytes([opt[0], opt[1]]);
    // DataDirectory[2] is IMAGE_DIRECTORY_ENTRY_RESOURCE.
    let (data_dir_offset, num_rva_offset) = match magic {
        0x010b => (96usize, 92usize),   // PE32
        0x020b => (112usize, 108usize), // PE32+
        _ => return (arch, None, "UNAVAILABLE_UNKNOWN_PE_MAGIC".to_string()),
    };

    if opt.len() < data_dir_offset + 24 || opt.len() < num_rva_offset + 4 {
        return (arch, None, "UNAVAILABLE_NO_RESOURCE_DIRECTORY".to_string());
    }
    let num_rva = u32::from_le_bytes([
        opt[num_rva_offset],
        opt[num_rva_offset + 1],
        opt[num_rva_offset + 2],
        opt[num_rva_offset + 3],
    ]);
    if num_rva <= 2 || num_rva > 16 {
        return (arch, None, "UNAVAILABLE_NO_RESOURCE_DIRECTORY".to_string());
    }

    let rsrc_entry_off = data_dir_offset + 2 * 8;
    let rsrc_rva = u32::from_le_bytes([
        opt[rsrc_entry_off],
        opt[rsrc_entry_off + 1],
        opt[rsrc_entry_off + 2],
        opt[rsrc_entry_off + 3],
    ]);
    let rsrc_size = u32::from_le_bytes([
        opt[rsrc_entry_off + 4],
        opt[rsrc_entry_off + 5],
        opt[rsrc_entry_off + 6],
        opt[rsrc_entry_off + 7],
    ]);
    if rsrc_rva == 0 || rsrc_size == 0 {
        return (arch, None, "UNAVAILABLE_NO_VERSION_RESOURCE".to_string());
    }

    // Read section headers to map RVA -> file offset.
    let mut sections = Vec::with_capacity(num_sections);
    for _ in 0..num_sections {
        let mut sh = [0u8; 40];
        if file.read_exact(&mut sh).is_err() {
            return (
                arch,
                None,
                "UNAVAILABLE_TRUNCATED_SECTION_TABLE".to_string(),
            );
        }
        let virt_size = u32::from_le_bytes([sh[8], sh[9], sh[10], sh[11]]);
        let virt_addr = u32::from_le_bytes([sh[12], sh[13], sh[14], sh[15]]);
        let raw_size = u32::from_le_bytes([sh[16], sh[17], sh[18], sh[19]]);
        let raw_ptr = u32::from_le_bytes([sh[20], sh[21], sh[22], sh[23]]);
        sections.push((virt_addr, virt_size.max(raw_size), raw_ptr, raw_size));
    }

    let Some(rsrc_file_off) = rva_to_file_offset(rsrc_rva, &sections) else {
        return (
            arch,
            None,
            "UNAVAILABLE_UNMAPPED_RESOURCE_SECTION".to_string(),
        );
    };

    let read_len = (rsrc_size as usize).min(MAX_PE_RESOURCE_BYTES);
    if file.seek(SeekFrom::Start(rsrc_file_off as u64)).is_err() {
        return (arch, None, "UNAVAILABLE_RESOURCE_SEEK_ERROR".to_string());
    }
    let mut rsrc_bytes = vec![0u8; read_len];
    if file.read_exact(&mut rsrc_bytes).is_err() {
        return (arch, None, "UNAVAILABLE_RESOURCE_READ_ERROR".to_string());
    }

    match extract_rt_version(&rsrc_bytes, rsrc_rva, &sections, file) {
        Some(ver) => (arch, Some(ver), "EXTRACTED_VS_FIXEDFILEINFO".to_string()),
        None => (arch, None, "UNAVAILABLE_NO_VERSION_RESOURCE".to_string()),
    }
}

fn rva_to_file_offset(rva: u32, sections: &[(u32, u32, u32, u32)]) -> Option<u32> {
    for &(va, span, raw_ptr, raw_size) in sections {
        if rva >= va && rva < va.saturating_add(span) {
            let delta = rva - va;
            if delta < raw_size {
                return Some(raw_ptr.saturating_add(delta));
            }
        }
    }
    None
}

fn read_u16(bytes: &[u8], off: usize) -> Option<u16> {
    let slice = bytes.get(off..off + 2)?;
    Some(u16::from_le_bytes([slice[0], slice[1]]))
}

fn read_u32(bytes: &[u8], off: usize) -> Option<u32> {
    let slice = bytes.get(off..off + 4)?;
    Some(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn find_dir_entry_offset(
    rsrc: &[u8],
    dir_off: usize,
    target_id: Option<u32>,
) -> Option<(u32, bool)> {
    let named = read_u16(rsrc, dir_off + 12)? as usize;
    let id_count = read_u16(rsrc, dir_off + 14)? as usize;
    let total = named.saturating_add(id_count);
    let entries_start = dir_off + 16;

    for i in 0..total {
        let off = entries_start.checked_add(i.checked_mul(8)?)?;
        let name_or_id = read_u32(rsrc, off)?;
        let data_or_subdir = read_u32(rsrc, off + 4)?;
        let is_subdir = (data_or_subdir & 0x8000_0000) != 0;
        let child_off = data_or_subdir & 0x7FFF_FFFF;

        if let Some(wanted) = target_id {
            if (name_or_id & 0x8000_0000) == 0 && name_or_id == wanted {
                return Some((child_off, is_subdir));
            }
        } else {
            return Some((child_off, is_subdir));
        }
    }
    None
}

fn extract_rt_version(
    rsrc: &[u8],
    _rsrc_rva: u32,
    sections: &[(u32, u32, u32, u32)],
    file: &mut File,
) -> Option<String> {
    // Level 1: RT_VERSION = 16.
    let (lvl2_off, true) = find_dir_entry_offset(rsrc, 0, Some(16))? else {
        return None;
    };
    // Level 2: first resource name/id entry.
    let (lvl3_off, true) = find_dir_entry_offset(rsrc, lvl2_off as usize, None)? else {
        return None;
    };
    // Level 3: first language entry (must be data entry, not subdir).
    let (data_entry_off, false) = find_dir_entry_offset(rsrc, lvl3_off as usize, None)? else {
        return None;
    };

    let data_rva = read_u32(rsrc, data_entry_off as usize)?;
    let data_size = read_u32(rsrc, data_entry_off as usize + 4)? as usize;
    if !(92..=65536).contains(&data_size) {
        return None;
    }

    let data_file_off = rva_to_file_offset(data_rva, sections)?;
    file.seek(SeekFrom::Start(data_file_off as u64)).ok()?;
    let mut ver_buf = vec![0u8; data_size];
    file.read_exact(&mut ver_buf).ok()?;

    // Scan for VS_FIXEDFILEINFO signature 0xFEEF04BD and expected dwStrucVersion (0x00010000).
    let limit = ver_buf.len().saturating_sub(51);
    for pos in (0..limit).step_by(4) {
        if read_u32(&ver_buf, pos) == Some(0xFEEF_04BD)
            && read_u32(&ver_buf, pos + 4) == Some(0x0001_0000)
        {
            let file_ver_ms = read_u32(&ver_buf, pos + 8)?;
            let file_ver_ls = read_u32(&ver_buf, pos + 12)?;
            let major = (file_ver_ms >> 16) & 0xFFFF;
            let minor = file_ver_ms & 0xFFFF;
            let build = (file_ver_ls >> 16) & 0xFFFF;
            let rev = file_ver_ls & 0xFFFF;
            return Some(format!("{major}.{minor}.{build}.{rev}"));
        }
    }
    None
}

#[cfg(windows)]
#[test]
fn inspection_checks_open_handle_and_excludes_writers() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("tool.exe");
    std::fs::write(&path, b"same").unwrap();
    let original =
        crate::platform::canonicalize_installation_path(&path.to_string_lossy()).unwrap();
    let file = open_entrypoint(&path, Some(&original.path_key)).unwrap();
    assert!(File::options().write(true).open(&path).is_err());
    drop(file);
    std::fs::rename(&path, dir.path().join("old.exe")).unwrap();
    std::fs::write(&path, b"same").unwrap();
    assert!(matches!(
        inspect_verified(&path, Some(&original.path_key)),
        Err(IntegrityObservation::Mismatch)
    ));
}
