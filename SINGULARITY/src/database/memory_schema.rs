//! Offline opt-in migration and startup verification. No implicit upgrades.
use super::*;
use crate::memory::storage::service_store as v3;
pub(crate) const V3: &str = include_str!("../../migrations/0003_memory_service.sql");
fn pinned() -> Result<[u8; 32]> {
    let h: [u8; 32] = Sha256::digest(V3.as_bytes()).into();
    require(hex::encode(h) == "4ba7f1e5a7666e0b701d3fc30554ff076e5ea531412c55992c8fa12d713280cb")?;
    Ok(h)
}
pub(super) fn check_manifest(db: &Connection) -> Result<()> {
    require(db.query_row(
        "SELECT count(*)=1 FROM schema_migrations WHERE version=3 AND checksum=?1",
        [pinned()?],
        |r| r.get(0),
    )?)
}
#[path = "maintenance.rs"]
pub(crate) mod maintenance;
/// Explicit offline upgrade of a verified v2 database.
pub fn upgrade_service(config: &AppConfig, owner: &SecretToken) -> Result<PathBuf> {
    upgrade(config, owner, false)
}
fn upgrade(config: &AppConfig, owner: &SecretToken, require_binding: bool) -> Result<PathBuf> {
    let (_lock, mut db) = offline(config)?;
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    require(version(&tx)? == 2)?;
    inspect(&tx)?;
    verify_state(&tx)?;
    let account = authenticate_owner(&tx, owner).map_err(|_| denied())?;
    if require_binding {
        require(tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM memory_bindings WHERE actor=? AND actor_hash=?)",
            params![account.id, owner.sha256()],
            |r| r.get(0),
        )?)?;
    }
    let bytes: u64 = tx.query_row(
        "SELECT page_count * page_size FROM pragma_page_count,pragma_page_size",
        [],
        |r| r.get(0),
    )?;
    space_available(
        &config.database_dir(),
        bytes.saturating_mul(3).saturating_add(8 << 20),
    )?;
    let backup = config
        .database_dir()
        .join(format!("before-0003-{}.sqlite3", new_uuid_v4()));
    copy_verified(&open_reader_connection(&config.database_path())?, &backup)?;
    let mut restored = Connection::open_in_memory()?;
    require(matches!(
        Backup::new(&open_reader_connection(&backup)?, &mut restored)?.step(-1)?,
        StepResult::Done
    ))?;
    inspect(&restored)?;
    for memory in [true, false] {
        require(fingerprint(&tx, memory)? == fingerprint(&restored, memory)?)?;
    }
    let now = now_unix_ms();
    tx.execute_batch(V3)?;
    tx.execute(
        "INSERT INTO schema_migrations VALUES(3,?1,?2)",
        params![pinned()?, now],
    )?;
    v3::transition(&tx, &account.id, now)?;
    inspect(&tx)?;
    let head = verify_seal(&tx)?;
    commit_memory(tx, &head)?;
    drop(db);
    open_and_verify_database(&config.database_path())?;
    Ok(backup)
}

#[cfg(test)]
#[path = "memory_tests.rs"]
mod tests;
use crate::{authentication::authenticate_owner, config::AppConfig, platform::InstanceMutex};
use rusqlite::{
    backup::{Backup, StepResult},
    types::ValueRef,
    Transaction,
};
use std::{fs, io::Write};

pub(crate) const SQL: &str = include_str!("../../migrations/0002_memory.sql");
type Result<T> = std::result::Result<T, DatabaseError>;
fn denied() -> DatabaseError {
    DatabaseError("memory unavailable: verification or reconciliation required".into())
}
impl From<rusqlite::Error> for DatabaseError {
    fn from(_: rusqlite::Error) -> Self {
        denied()
    }
}
fn require(ok: bool) -> Result<()> {
    if ok {
        Ok(())
    } else {
        Err(denied())
    }
}
fn checksum() -> [u8; 32] {
    Sha256::digest(SQL.replace("\r\n", "\n")).into()
}
pub(super) fn verify_version(db: &Connection) -> Result<()> {
    let legacy = Sha256::digest(
        MIGRATION_0001_SQL
            .replace("\r\n", "\n")
            .replace('\n', "\r\n"),
    );
    require(db.query_row(
        "SELECT count(*)=2 FROM schema_migrations WHERE
        (version=1 AND checksum IN (?1,?2)) OR (version=2 AND checksum=?3)",
        params![
            migration_0001_checksum().as_slice(),
            legacy.as_slice(),
            checksum().as_slice()
        ],
        |r| r.get(0),
    )?)
}
pub(crate) fn version(db: &Connection) -> Result<i64> {
    Ok(
        db.query_row("SELECT max(version) FROM schema_migrations", [], |r| {
            r.get(0)
        })?,
    )
}

// Include typed values with explicit boundaries. Table names come only from
// pinned manifests. Never include a content sample or SQL error in a log.
fn fingerprint(db: &Connection, memory: bool) -> Result<String> {
    let mut h = Sha256::new();
    h.update(b"SINGULARITY-STORAGE-V2\0");
    for name in list_application_tables(db)? {
        if name.starts_with("memory_") != memory {
            continue;
        }
        h.update(name.as_bytes());
        let mut stmt = db.prepare(&format!("SELECT * FROM {name} ORDER BY rowid"))?;
        let cols = stmt.column_count();
        let mut rows = stmt.query([])?;
        while let Some(row) = rows.next()? {
            h.update([255]);
            for i in 0..cols {
                let v = row.get_ref(i)?;
                match v {
                    ValueRef::Null => h.update([0]),
                    ValueRef::Integer(n) => {
                        h.update([1]);
                        h.update(n.to_be_bytes());
                    }
                    ValueRef::Text(b) | ValueRef::Blob(b) => {
                        h.update([if matches!(v, ValueRef::Text(_)) { 2 } else { 3 }]);
                        h.update((b.len() as u64).to_be_bytes());
                        h.update(b);
                    }
                    ValueRef::Real(_) => return Err(denied()),
                }
            }
        }
    }
    Ok(hex::encode(h.finalize()))
}
fn inspect(db: &Connection) -> Result<AuditVerificationReport> {
    run_integrity_check(db)?;
    verify_schema(db)?;
    run_foreign_key_check(db)?;
    let report = verify_audit_chain(db).map_err(|_| denied())?;
    if version(db)? >= 2 {
        verify_seal(db)?;
    }
    Ok(report)
}
fn verify_seal(db: &Connection) -> Result<String> {
    if version(db)? == 3 {
        return v3::verify(db);
    }
    crate::memory::storage::validate(db)?;
    let (hash, digest, generation): (Vec<u8>, String, i64) = db.query_row(
        "SELECT hash,json_extract(payload,'$.snapshot'),json_extract(payload,'$.generation')
         FROM audit_log WHERE action='MEMORY_COMMIT' ORDER BY sequence DESC LIMIT 1",
        [],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
    )?;
    require(
        generation
            == db.query_row("SELECT generation FROM memory_catalog", [], |r| {
                r.get::<_, i64>(0)
            })?
            && digest == fingerprint(db, true)?,
    )?;
    Ok(hex::encode(hash))
}
pub(crate) fn seal(db: &Connection, actor: &str, event: &str, subject: &str) -> Result<String> {
    let generation: i64 =
        db.query_row("SELECT generation FROM memory_catalog", [], |r| r.get(0))?;
    let snapshot = fingerprint(db, true)?;
    let seq=append_audit_in_tx(db,Some(actor),"MEMORY_COMMIT",
        &serde_json::json!({"generation":generation,"snapshot":snapshot,"event":event,"subject":subject}),
        now_unix_ms()).map_err(|_|denied())?;
    let hash: Vec<u8> =
        db.query_row("SELECT hash FROM audit_log WHERE sequence=?1", [seq], |r| {
            r.get(0)
        })?;
    Ok(hex::encode(hash))
}

// An interrupted commit and a rollback after a committed revocation can
// present identical old bytes. Never authorize the old side of a pending pair.
fn path(db: &Connection) -> Result<PathBuf> {
    fs::canonicalize(db.path().ok_or_else(denied)?).map_err(|_| denied())
}
fn anchor(p: &Path) -> PathBuf {
    p.with_extension("memory-head")
}
fn bound(p: &Path, head: &str) -> String {
    let mut h = Sha256::new();
    h.update(p.as_os_str().as_encoded_bytes());
    h.update(head.as_bytes());
    hex::encode(h.finalize())
}
#[cfg(test)]
thread_local! {
    static FAULT: std::cell::Cell<(&'static str,bool)> = const {std::cell::Cell::new(("",false))};
}
#[cfg(test)]
fn fault(stage: &str, prepared: bool) -> Result<()> {
    if FAULT.get() == (stage, prepared) {
        FAULT.set(("", false));
        return Err(denied());
    }
    Ok(())
}
fn replace(p: &Path, contents: &str) -> Result<()> {
    #[cfg(test)]
    let prepared = contents.contains(' ');
    #[cfg(test)]
    fault("create", prepared)?;
    let temp = p.with_extension(new_uuid_v4());
    let mut f = fs::File::create_new(&temp).map_err(|_| denied())?;
    #[cfg(test)]
    fault("write", prepared)?;
    f.write_all(contents.as_bytes()).map_err(|_| denied())?;
    #[cfg(test)]
    fault("sync", prepared)?;
    f.sync_all().map_err(|_| denied())?;
    drop(f);
    #[cfg(test)]
    fault("rename", prepared)?;
    fs::rename(temp, p).map_err(|_| denied())
}
fn marker(db: &Connection, head: &str, finalize: bool) -> Result<()> {
    let p = path(db)?;
    let expected = bound(&p, head);
    let a = anchor(&p);
    let current = fs::read_to_string(&a).map_err(|_| denied())?;
    if current == expected {
        return Ok(());
    }
    let (old, new) = current.split_once(' ').ok_or_else(denied)?;
    require(finalize && new == expected && head != "v1")?;
    let prior:Option<Vec<u8>>=db.query_row(
        "SELECT hash FROM audit_log WHERE action='MEMORY_COMMIT' ORDER BY sequence DESC LIMIT 1 OFFSET 1",
        [],|r|r.get(0)).optional()?;
    let previous = prior.map(hex::encode).unwrap_or_else(|| "v1".to_owned());
    require(old == bound(&p, &previous))?;
    replace(&a, &expected)
}
pub(crate) fn verify_state(db: &Connection) -> Result<()> {
    verify_schema(db)?;
    verify_version(db)?;
    run_foreign_key_check(db)?;
    verify_audit_chain(db).map_err(|_| denied())?;
    marker(db, &verify_seal(db)?, false)
}
pub(super) fn preflight(p: &Path) -> Result<()> {
    let a = anchor(p);
    if !p.try_exists().map_err(|_| denied())? || fs::metadata(p).map_err(|_| denied())?.len() == 0 {
        return require(!a.try_exists().map_err(|_| denied())?);
    }
    let db = open_reader_connection(p)?;
    let exists: bool = db.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE name='schema_migrations')",
        [],
        |r| r.get(0),
    )?;
    if exists {
        if version(&db)? != 1 {
            inspect(&db)?;
        } else {
            verify_schema(&db)?;
        }
        check_startup(&db)?;
    } else {
        require(!a.try_exists().map_err(|_| denied())?)?;
    }
    Ok(())
}
pub(super) fn check_startup(db: &Connection) -> Result<()> {
    if version(db)? >= 2 {
        marker(db, &verify_seal(db)?, true)
    } else {
        let p = path(db)?;
        if anchor(&p).try_exists().map_err(|_| denied())? {
            marker(db, "v1", true)?;
        }
        Ok(())
    }
}
#[cfg(test)]
pub(crate) fn crash_at(point: &str) {
    if std::env::var("SINGULARITY_TEST_BOUNDARY").as_deref() == Ok(point) {
        std::process::exit(73);
    }
}
pub(crate) fn commit_memory(tx: Transaction<'_>, new: &str) -> Result<()> {
    let p = path(&tx)?;
    let a = anchor(&p);
    let old = if a.try_exists().map_err(|_| denied())? {
        fs::read_to_string(&a).map_err(|_| denied())?
    } else {
        bound(&p, "v1")
    };
    let next = bound(&p, new);
    replace(&a, &format!("{old} {next}"))?;
    #[cfg(test)]
    crash_at("before");
    // A deferred constraint failure can leave the transaction open. Restore
    // the prior marker only after explicit rollback has succeeded.
    if tx.execute_batch("COMMIT").is_err() {
        if !tx.is_autocommit() && tx.rollback().is_ok() {
            replace(&a, &old)?;
        }
        return Err(denied());
    }
    drop(tx);
    #[cfg(test)]
    crash_at("after");
    replace(&a, &next)
}

// Seal revocation alongside the Slice 1 identity event. A pre-rotation
// backup must not pass the high-water mark even before the next memory write.
pub(super) fn commit_identity_change(tx: Transaction<'_>, actor: &str, target: &str) -> Result<()> {
    if version(&tx)? == 1 {
        tx.commit()?;
        return Ok(());
    }
    if version(&tx)? == 3 {
        return v3::invalidate(tx, actor, target);
    }
    verify_state(&tx)?;
    tx.execute("DELETE FROM memory_bindings WHERE actor=?1", [target])?;
    tx.execute(
        "UPDATE memory_catalog SET generation=generation+1,policy_epoch=?1",
        [new_uuid_v4()],
    )?;
    tx.execute(
        "UPDATE memory_spaces SET policy_epoch=(SELECT generation FROM memory_catalog)",
        [],
    )?;
    tx.execute(
        "INSERT INTO memory_tombstones SELECT ?1,?2,'binding',generation,?3 FROM memory_catalog",
        params![new_uuid_v4(), target, now_unix_ms()],
    )?;
    let head = seal(&tx, actor, "invalidate_actor", target)?;
    commit_memory(tx, &head)
}

// Backup and destination must be new files in trusted, private directories.
fn copy_verified(src: &Connection, dest: &Path) -> Result<()> {
    require(!anchor(dest).try_exists().map_err(|_| denied())?)?;
    for suffix in ["-wal", "-shm", "-journal"] {
        let mut side = dest.as_os_str().to_owned();
        side.push(suffix);
        require(!Path::new(&side).try_exists().map_err(|_| denied())?)?;
    }
    fs::File::create_new(dest).map_err(|_| denied())?;
    let mut out = Connection::open_with_flags(dest, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
    require(matches!(
        Backup::new(src, &mut out)?.step(-1)?,
        StepResult::Done
    ))?;
    drop(out);
    let check = open_reader_connection(dest)?;
    inspect(&check)?;
    require(
        fingerprint(src, false)? == fingerprint(&check, false)?
            && fingerprint(src, true)? == fingerprint(&check, true)?,
    )
}
fn space_available(dir: &Path, needed: u64) -> Result<()> {
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::Storage::FileSystem::GetDiskFreeSpaceExW;
        let wide: Vec<u16> = dir.as_os_str().encode_wide().chain(Some(0)).collect();
        let mut available = 0;
        // SAFETY: wide is terminated, available is writable. Other outputs are optional.
        let ok = unsafe {
            GetDiskFreeSpaceExW(
                wide.as_ptr(),
                &mut available,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };
        require(ok != 0 && available >= needed)
    }
    #[cfg(not(windows))]
    {
        // Unix development builds. Fail closed if the volume cannot be measured.
        let output = std::process::Command::new("/bin/df")
            .arg("-Pk")
            .arg(dir.canonicalize().map_err(|_| denied())?)
            .output()
            .map_err(|_| denied())?;
        let free = std::str::from_utf8(&output.stdout)
            .ok()
            .and_then(|s| s.lines().last())
            .and_then(|line| line.split_whitespace().nth(3))
            .and_then(|n| n.parse::<u64>().ok());
        require(output.status.success() && free.is_some_and(|f| f.saturating_mul(1024) >= needed))
    }
}
fn offline(config: &AppConfig) -> Result<(InstanceMutex, Connection)> {
    let guard = InstanceMutex::try_acquire(&config.root_dir).map_err(|_| denied())?;
    let p = config.database_path();
    require(p.is_file())?;
    let (db, _) = open_and_verify_database(&p)?;
    Ok((guard, db))
}
/// Upgrade an initialized v1 installation only after explicit owner authentication.
pub fn activate_memory(config: &AppConfig, owner: &SecretToken) -> Result<PathBuf> {
    let (_guard, mut db) = offline(config)?;
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    require(version(&tx)? == 1)?;
    inspect(&tx)?;
    let account = authenticate_owner(&tx, owner).map_err(|_| denied())?;
    let n: i64 = tx.query_row(
        "SELECT page_count * page_size FROM pragma_page_count,pragma_page_size",
        [],
        |r| r.get(0),
    )?;
    space_available(
        &config.database_dir(),
        (n as u64).saturating_mul(3).saturating_add(8 * 1024 * 1024),
    )?;
    let backup = config
        .database_dir()
        .join(format!("before-0002-{}.sqlite3", new_uuid_v4()));
    // The writer holds RESERVED. A separate reader sees all committed WAL frames.
    let source = open_reader_connection(&config.database_path())?;
    copy_verified(&source, &backup)?;
    let mut rehearsal = Connection::open_in_memory()?;
    require(matches!(
        Backup::new(&open_reader_connection(&backup)?, &mut rehearsal)?.step(-1)?,
        StepResult::Done
    ))?;
    inspect(&rehearsal)?;
    require(fingerprint(&tx, false)? == fingerprint(&rehearsal, false)?)?;
    drop(source);
    let prior = fingerprint(&tx, false)?;
    tx.execute_batch(SQL)?;
    require(fingerprint(&tx, false)? == prior)?;
    tx.execute(
        "INSERT INTO schema_migrations VALUES(2,?1,?2)",
        params![checksum().as_slice(), now_unix_ms()],
    )?;
    tx.execute(
        "INSERT INTO memory_catalog VALUES(1,?1,1,?2)",
        params![account.id, new_uuid_v4()],
    )?;
    let head = seal(&tx, &account.id, "activate", "0002")?;
    inspect(&tx)?;
    commit_memory(tx, &head)?;
    drop(db);
    open_and_verify_database(&config.database_path())?;
    Ok(backup)
}
pub fn backup_memory(config: &AppConfig, owner: &SecretToken, dest: &Path) -> Result<()> {
    let (_guard, mut db) = offline(config)?;
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    authenticate_owner(&tx, owner).map_err(|_| denied())?;
    verify_state(&tx)?;
    copy_verified(&open_reader_connection(&config.database_path())?, dest)
}
/// Restored copies have no trusted marker. No writer or reader is returned.
pub fn restore_quarantined(backup: &Path, dest: &Path) -> Result<()> {
    let src = open_reader_connection(backup)?;
    inspect(&src)?;
    require(matches!(version(&src)?, 2 | 3))?;
    copy_verified(&src, dest)
}
fn verify_ancestor(tx: &Transaction<'_>, quarantine: &Path) -> Result<Connection> {
    let old = open_reader_connection(quarantine)?;
    old.execute_batch("BEGIN DEFERRED")?;
    let prefix = inspect(&old)?;
    require(
        matches!((version(&old)?, version(tx)?), (2, 2 | 3) | (3, 3))
            && !anchor(quarantine).try_exists().map_err(|_| denied())?,
    )?;
    let hash: Vec<u8> = tx.query_row(
        "SELECT hash FROM audit_log WHERE sequence=?1",
        [prefix.entries_checked],
        |r| r.get(0),
    )?;
    require(hex::encode(hash) == prefix.head_hash)?;
    Ok(old)
}
/// Require a trusted current source and an ancestor on its audit chain.
/// Materialize the current snapshot at a *new* location. Never undo a purge,
/// credential rotation or revocation by overlaying old rows on the live DB.
pub fn reconcile_memory(
    config: &AppConfig,
    owner: &SecretToken,
    quarantine: &Path,
    dest: &AppConfig,
) -> Result<()> {
    let (_guard, mut db) = offline(config)?;
    let _other = InstanceMutex::try_acquire(&dest.root_dir).map_err(|_| denied())?;
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    authenticate_owner(&tx, owner).map_err(|_| denied())?;
    verify_state(&tx)?;
    verify_ancestor(&tx, quarantine)?;
    let target = dest.database_path();
    copy_verified(&open_reader_connection(&config.database_path())?, &target)?;
    let p = fs::canonicalize(&target).map_err(|_| denied())?;
    replace(&anchor(&p), &bound(&p, &verify_seal(&tx)?))?;
    open_and_verify_database(&target)?;
    Ok(())
}
