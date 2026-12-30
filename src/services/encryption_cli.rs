//! Offline encryption maintenance commands (`rustydrive encryption ...`).
//!
//! These run while the server is stopped and hold the same data-directory lock
//! as the server and `restore`.

use std::fmt;
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use anyhow::{bail, Context};
use rusqlite::{params, Connection, OptionalExtension};

use crate::config::AppConfig;
use crate::services::backup;
use crate::services::crypto::{
    self, EncryptedFileWriter, FileEnvelopeHeader, MasterKey, KEK_CHECK_SETTING,
};

/// Prefix for temporary files created during migration.
const MIGRATE_TMP_PREFIX: &str = ".rustyfile_migrate_";

/// Files that are temporary or in flight and are not part of stored data.
fn is_temp_name(name: &str) -> bool {
    name.starts_with(".rustyfile_tmp_")
        || name.starts_with(".rustyfile_extract_")
        || name.starts_with(MIGRATE_TMP_PREFIX)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MigrateMode {
    Encrypt,
    Decrypt,
}

impl MigrateMode {
    pub fn parse(raw: &str) -> anyhow::Result<Self> {
        match raw {
            "encrypt" => Ok(Self::Encrypt),
            "decrypt" => Ok(Self::Decrypt),
            other => bail!("--mode must be 'encrypt' or 'decrypt', got '{other}'"),
        }
    }
}

#[derive(Debug, Default, Clone)]
pub struct DirStats {
    pub encrypted_files: u64,
    pub encrypted_plaintext_bytes: u64,
    pub encrypted_disk_bytes: u64,
    pub plaintext_files: u64,
    pub plaintext_bytes: u64,
}

impl DirStats {
    fn add(&mut self, other: &Self) {
        self.encrypted_files += other.encrypted_files;
        self.encrypted_plaintext_bytes += other.encrypted_plaintext_bytes;
        self.encrypted_disk_bytes += other.encrypted_disk_bytes;
        self.plaintext_files += other.plaintext_files;
        self.plaintext_bytes += other.plaintext_bytes;
    }
}

#[derive(Debug, Default, Clone)]
pub struct StatusReport {
    pub root: DirStats,
    pub versions: DirStats,
    pub trash: DirStats,
    pub thumbs: DirStats,
    pub hls: DirStats,
}

impl StatusReport {
    pub fn total(&self) -> DirStats {
        let mut total = DirStats::default();
        for stats in [
            &self.root,
            &self.versions,
            &self.trash,
            &self.thumbs,
            &self.hls,
        ] {
            total.add(stats);
        }
        total
    }
}

impl fmt::Display for StatusReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(f, "Encryption status:")?;
        for (label, stats) in [
            ("root", &self.root),
            ("versions", &self.versions),
            ("trash", &self.trash),
            ("thumbs", &self.thumbs),
            ("hls", &self.hls),
        ] {
            writeln!(
                f,
                "  {label}: encrypted {} files (plaintext {} bytes, on-disk {} bytes), plaintext {} files ({} bytes)",
                stats.encrypted_files,
                stats.encrypted_plaintext_bytes,
                stats.encrypted_disk_bytes,
                stats.plaintext_files,
                stats.plaintext_bytes
            )?;
        }
        let total = self.total();
        writeln!(
            f,
            "Total: encrypted {} files (plaintext {} bytes, on-disk {} bytes), plaintext {} files ({} bytes)",
            total.encrypted_files,
            total.encrypted_plaintext_bytes,
            total.encrypted_disk_bytes,
            total.plaintext_files,
            total.plaintext_bytes
        )
    }
}

#[derive(Debug, Default, Clone)]
pub struct MigrateReport {
    pub mode: String,
    pub processed: u64,
    pub skipped: u64,
    pub cache_entries_removed: u64,
}

impl fmt::Display for MigrateReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(
            f,
            "Migrate ({}): {} files processed, {} already in target state, {} cache entries cleared",
            self.mode, self.processed, self.skipped, self.cache_entries_removed
        )
    }
}

#[derive(Debug, Default, Clone)]
pub struct RotateReport {
    pub rotated: u64,
    pub skipped: u64,
}

impl fmt::Display for RotateReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(
            f,
            "Rotate key: {} encrypted files re-wrapped, {} plaintext files skipped",
            self.rotated, self.skipped
        )
    }
}

fn require_data_dir(config: &AppConfig) -> anyhow::Result<()> {
    let dir = Path::new(&config.data_dir);
    anyhow::ensure!(
        dir.is_dir(),
        "data directory {} does not exist",
        dir.display()
    );
    Ok(())
}

fn configured_key(config: &AppConfig) -> anyhow::Result<MasterKey> {
    match MasterKey::from_config(config) {
        Ok(Some(key)) => Ok(key),
        Ok(None) => bail!(
            "no encryption key configured: set encryption_key / encryption_key_file \
             or RUSTYDRIVE_ENCRYPTION_KEY"
        ),
        Err(e) => Err(anyhow::anyhow!("{e}")),
    }
}

/// Scans a directory tree, calling `visit` for every regular file (symlinks
/// and temporary files are skipped).
fn walk_files(
    dir: &Path,
    visit: &mut impl FnMut(&Path, &std::fs::Metadata) -> anyhow::Result<()>,
) -> anyhow::Result<()> {
    if !dir.exists() {
        return Ok(());
    }
    let mut stack = vec![dir.to_path_buf()];
    while let Some(current) = stack.pop() {
        let entries = match std::fs::read_dir(&current) {
            Ok(entries) => entries,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e).with_context(|| format!("reading {}", current.display())),
        };
        let mut paths: Vec<PathBuf> = entries.filter_map(|e| e.ok().map(|e| e.path())).collect();
        paths.sort();
        for path in paths {
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            let Ok(metadata) = std::fs::symlink_metadata(&path) else {
                continue;
            };
            if metadata.file_type().is_symlink() {
                continue;
            }
            if metadata.is_dir() {
                stack.push(path);
            } else if metadata.is_file() && !is_temp_name(name) {
                visit(&path, &metadata)?;
            }
        }
    }
    Ok(())
}

fn scan_stats(dir: &Path) -> anyhow::Result<DirStats> {
    let mut stats = DirStats::default();
    walk_files(dir, &mut |path, metadata| {
        if crypto::is_encrypted_file(path)? {
            stats.encrypted_files += 1;
            stats.encrypted_disk_bytes += metadata.len();
            let plaintext = crypto::plaintext_len(path, metadata).unwrap_or(metadata.len());
            stats.encrypted_plaintext_bytes += plaintext;
        } else {
            stats.plaintext_files += 1;
            stats.plaintext_bytes += metadata.len();
        }
        Ok(())
    })?;
    Ok(stats)
}

/// `rustyfile encryption status`
pub fn status(config: &AppConfig) -> anyhow::Result<StatusReport> {
    require_data_dir(config)?;
    let _lock = backup::lock_data_dir(Path::new(&config.data_dir))?;

    let root = Path::new(&config.root);
    let data_dir = Path::new(&config.data_dir);
    let cache_dir = Path::new(&config.cache_dir);
    Ok(StatusReport {
        root: scan_stats(root)?,
        versions: scan_stats(&data_dir.join("versions"))?,
        trash: scan_stats(&data_dir.join("trash"))?,
        thumbs: scan_stats(&cache_dir.join("thumbs"))?,
        hls: scan_stats(&cache_dir.join("hls"))?,
    })
}

fn create_temp_0600(path: &Path) -> std::io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(path)
}

fn preserve_metadata(tmp: &Path, source_meta: &std::fs::Metadata) -> std::io::Result<()> {
    let file = OpenOptions::new().write(true).open(tmp)?;
    if let Ok(modified) = source_meta.modified() {
        file.set_modified(modified)?;
    }
    file.sync_all()?;
    drop(file);
    std::fs::set_permissions(tmp, source_meta.permissions())?;
    Ok(())
}

fn encrypt_file_in_place(
    path: &Path,
    metadata: &std::fs::Metadata,
    key: &MasterKey,
) -> anyhow::Result<()> {
    let parent = path.parent().context("file has no parent directory")?;
    let tmp = parent.join(format!("{MIGRATE_TMP_PREFIX}{}", uuid::Uuid::new_v4()));
    let result = (|| -> anyhow::Result<()> {
        drop(create_temp_0600(&tmp)?);
        let mut reader = File::open(path)?;
        let mut writer = EncryptedFileWriter::create(&tmp, key)?;
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            let n = reader.read(&mut buf)?;
            if n == 0 {
                break;
            }
            writer.write_all(&buf[..n])?;
        }
        writer.finish()?;
        preserve_metadata(&tmp, metadata)?;
        std::fs::rename(&tmp, path)?;
        Ok(())
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result.with_context(|| format!("encrypting {}", path.display()))
}

fn decrypt_file_in_place(
    path: &Path,
    metadata: &std::fs::Metadata,
    key: &MasterKey,
) -> anyhow::Result<()> {
    let parent = path.parent().context("file has no parent directory")?;
    let tmp = parent.join(format!("{MIGRATE_TMP_PREFIX}{}", uuid::Uuid::new_v4()));
    let result = (|| -> anyhow::Result<()> {
        let mut reader = crypto::open_decrypted_reader(Some(key), path)?;
        let mut writer = create_temp_0600(&tmp)?;
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            let n = reader.read(&mut buf)?;
            if n == 0 {
                break;
            }
            writer.write_all(&buf[..n])?;
        }
        writer.flush()?;
        writer.sync_all()?;
        drop(writer);
        preserve_metadata(&tmp, metadata)?;
        std::fs::rename(&tmp, path)?;
        Ok(())
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result.with_context(|| format!("decrypting {}", path.display()))
}

/// Removes leftover migration temp files from an interrupted earlier run.
fn remove_stale_migrate_temps(dir: &Path) -> anyhow::Result<()> {
    if !dir.exists() {
        return Ok(());
    }
    let mut stack = vec![dir.to_path_buf()];
    while let Some(current) = stack.pop() {
        let entries = match std::fs::read_dir(&current) {
            Ok(entries) => entries,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e).with_context(|| format!("reading {}", current.display())),
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            let Ok(meta) = std::fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.file_type().is_symlink() {
                continue;
            }
            if meta.is_dir() {
                stack.push(path);
            } else if name.starts_with(MIGRATE_TMP_PREFIX) {
                let _ = std::fs::remove_file(&path);
            }
        }
    }
    Ok(())
}

fn clear_dir(dir: &Path) -> anyhow::Result<u64> {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Ok(0);
    };
    let mut removed = 0;
    for entry in entries.flatten() {
        let path = entry.path();
        let result = if path.is_dir() {
            std::fs::remove_dir_all(&path)
        } else {
            std::fs::remove_file(&path)
        };
        if result.is_ok() {
            removed += 1;
        }
    }
    Ok(removed)
}

/// `rustyfile encryption migrate --mode encrypt|decrypt`
pub fn migrate(config: &AppConfig, mode: MigrateMode) -> anyhow::Result<MigrateReport> {
    require_data_dir(config)?;
    let key = configured_key(config)?;
    let _lock = backup::lock_data_dir(Path::new(&config.data_dir))?;

    let root = Path::new(&config.root);
    let data_dir = Path::new(&config.data_dir);
    let cache_dir = Path::new(&config.cache_dir);
    let mut report = MigrateReport {
        mode: match mode {
            MigrateMode::Encrypt => "encrypt".into(),
            MigrateMode::Decrypt => "decrypt".into(),
        },
        ..Default::default()
    };

    for dir in [root, &data_dir.join("versions"), &data_dir.join("trash")] {
        remove_stale_migrate_temps(dir)?;
        let mut action: Vec<(PathBuf, std::fs::Metadata)> = Vec::new();
        walk_files(dir, &mut |path, metadata| {
            action.push((path.to_path_buf(), metadata.clone()));
            Ok(())
        })?;
        for (path, metadata) in action {
            let encrypted = crypto::is_encrypted_file(&path)?;
            match mode {
                MigrateMode::Encrypt => {
                    if encrypted {
                        report.skipped += 1;
                    } else {
                        encrypt_file_in_place(&path, &metadata, &key)?;
                        report.processed += 1;
                    }
                }
                MigrateMode::Decrypt => {
                    if encrypted {
                        decrypt_file_in_place(&path, &metadata, &key)?;
                        report.processed += 1;
                    } else {
                        report.skipped += 1;
                    }
                }
            }
        }
    }

    // Derived caches are regenerated on demand from the migrated files.
    report.cache_entries_removed += clear_dir(&cache_dir.join("thumbs"))?;
    report.cache_entries_removed += clear_dir(&cache_dir.join("hls"))?;

    Ok(report)
}

fn rotate_file_header(path: &Path, old_key: &MasterKey, new_key: &MasterKey) -> anyhow::Result<()> {
    let mut file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .with_context(|| format!("opening {}", path.display()))?;
    let mut header_bytes = [0u8; crypto::HEADER_LEN];
    file.read_exact(&mut header_bytes)
        .with_context(|| format!("reading header of {}", path.display()))?;
    let header = FileEnvelopeHeader::parse(&header_bytes)?;
    let dek = crypto::unwrap_header_dek(old_key, &header)?;
    let new_header = crypto::finalize_header(new_key, &header, &dek, header.plaintext_size)?;
    let bytes = new_header.to_bytes();
    file.seek(SeekFrom::Start(crypto::HEADER_AAD_LEN as u64))?;
    file.write_all(&bytes[crypto::HEADER_AAD_LEN..])?;
    file.sync_all()?;
    Ok(())
}

/// `rustyfile encryption rotate-key --old-key <...> --new-key <...>`
pub fn rotate_key(
    config: &AppConfig,
    old_key: Option<&str>,
    new_key: &str,
) -> anyhow::Result<RotateReport> {
    require_data_dir(config)?;
    let old_key = match old_key {
        Some(raw) => MasterKey::parse(raw).map_err(|e| anyhow::anyhow!("{e}"))?,
        None => configured_key(config)?,
    };
    let new_key = MasterKey::parse(new_key).map_err(|e| anyhow::anyhow!("{e}"))?;

    let db_path = config.db_path();
    anyhow::ensure!(
        db_path.is_file(),
        "database {} does not exist",
        db_path.display()
    );
    let _lock = backup::lock_data_dir(Path::new(&config.data_dir))?;

    let conn = Connection::open(&db_path)?;
    let stored: Option<Vec<u8>> = conn
        .query_row(
            "SELECT value FROM settings WHERE key = ?1",
            params![KEK_CHECK_SETTING],
            |row| row.get(0),
        )
        .optional()?;
    if let Some(token) = &stored {
        if token.as_slice() != old_key.kek_check() {
            bail!(
                "old key does not match encryption_kek_check stored in the database; \
                 pass the key the data directory was last rotated to"
            );
        }
    }

    let data_dir = Path::new(&config.data_dir);
    let cache_dir = Path::new(&config.cache_dir);
    let root = Path::new(&config.root);
    let dirs = [
        root,
        &data_dir.join("versions"),
        &data_dir.join("trash"),
        &cache_dir.join("thumbs"),
        &cache_dir.join("hls"),
    ];

    let mut report = RotateReport::default();
    for dir in dirs {
        let mut files: Vec<PathBuf> = Vec::new();
        walk_files(dir, &mut |path, _| {
            files.push(path.to_path_buf());
            Ok(())
        })?;
        for path in files {
            if crypto::is_encrypted_file(&path)? {
                rotate_file_header(&path, &old_key, &new_key)
                    .with_context(|| format!("rotating {}", path.display()))?;
                report.rotated += 1;
            } else {
                report.skipped += 1;
            }
        }
    }

    conn.execute(
        "INSERT OR REPLACE INTO settings (key, value) VALUES (?1, ?2)",
        params![KEK_CHECK_SETTING, new_key.kek_check().to_vec()],
    )?;
    Ok(report)
}
