//! Phase 6 tests: encryption status / migrate / rotate-key CLI and docs wiring.

use std::path::Path;
use std::process::Command;
use std::time::{Duration, UNIX_EPOCH};

use rustydrive::config::AppConfig;
use rustydrive::db;
use rustydrive::services::crypto::{self, MasterKey};
use rustydrive::services::encryption_cli::{self, MigrateMode};

fn hex_key(seed: u8) -> String {
    format!("{seed:02x}").repeat(32)
}

fn key(seed: u8) -> MasterKey {
    MasterKey::from_bytes([seed; 32])
}

struct Env {
    _root: tempfile::TempDir,
    _data: tempfile::TempDir,
    _cache: tempfile::TempDir,
    config: AppConfig,
}

async fn env(seed: u8) -> Env {
    let root = tempfile::tempdir().unwrap();
    let data = tempfile::tempdir().unwrap();
    let cache = tempfile::tempdir().unwrap();
    let config = AppConfig {
        root: root.path().to_string_lossy().into_owned(),
        data_dir: data.path().to_string_lossy().into_owned(),
        cache_dir: cache.path().to_string_lossy().into_owned(),
        encryption_enabled: true,
        encryption_key: Some(hex_key(seed)),
        ..AppConfig::default()
    };
    let pool = db::create_pool(&config).unwrap();
    db::run_migrations(&pool).await.unwrap();
    Env {
        _root: root,
        _data: data,
        _cache: cache,
        config,
    }
}

fn set_mtime(path: &Path) {
    let time = UNIX_EPOCH + Duration::from_secs(1_600_000_000);
    std::fs::OpenOptions::new()
        .write(true)
        .open(path)
        .unwrap()
        .set_modified(time)
        .unwrap();
}

fn mtime_secs(path: &Path) -> u64 {
    std::fs::metadata(path)
        .unwrap()
        .modified()
        .unwrap()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

#[cfg(unix)]
fn set_mode(path: &Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
}

#[cfg(unix)]
fn mode(path: &Path) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(path).unwrap().permissions().mode() & 0o777
}

#[tokio::test]
async fn status_and_migrate_roundtrip_preserving_metadata() {
    let env = env(0x55).await;
    let root = Path::new(&env.config.root);
    let versions = Path::new(&env.config.data_dir).join("versions");
    let trash = Path::new(&env.config.data_dir).join("trash");
    let thumbs = Path::new(&env.config.cache_dir).join("thumbs");
    let hls = Path::new(&env.config.cache_dir).join("hls");
    std::fs::create_dir_all(&versions).unwrap();
    std::fs::create_dir_all(&trash).unwrap();
    std::fs::create_dir_all(&thumbs).unwrap();
    std::fs::create_dir_all(&hls).unwrap();

    std::fs::write(root.join("alpha.txt"), b"alpha").unwrap();
    set_mtime(&root.join("alpha.txt"));
    #[cfg(unix)]
    set_mode(&root.join("alpha.txt"), 0o640);
    let some_hash = blake3::hash(b"version content").to_hex().to_string();
    std::fs::write(versions.join(&some_hash), b"version content").unwrap();
    set_mtime(&versions.join(&some_hash));
    #[cfg(unix)]
    set_mode(&versions.join(&some_hash), 0o600);
    std::fs::write(trash.join("uuid_note.txt"), b"trashed text").unwrap();
    std::fs::write(thumbs.join("thumb.jpg"), b"fake jpeg cache").unwrap();
    std::fs::write(hls.join("seg.ts"), b"fake ts cache").unwrap();

    let report = encryption_cli::status(&env.config).unwrap();
    assert_eq!(report.root.plaintext_files, 1);
    assert_eq!(report.root.plaintext_bytes, 5);
    assert_eq!(report.versions.plaintext_files, 1);
    assert_eq!(report.trash.plaintext_files, 1);
    assert_eq!(report.thumbs.plaintext_files, 1);
    assert_eq!(report.hls.plaintext_files, 1);
    assert_eq!(report.total().encrypted_files, 0);

    let encrypted = encryption_cli::migrate(&env.config, MigrateMode::Encrypt).unwrap();
    assert_eq!(encrypted.processed, 3);
    assert_eq!(encrypted.skipped, 0);
    assert_eq!(encrypted.cache_entries_removed, 2);
    assert!(std::fs::read_dir(&thumbs).unwrap().next().is_none());
    assert!(std::fs::read_dir(&hls).unwrap().next().is_none());

    for (path, expected) in [
        (root.join("alpha.txt"), b"alpha".as_slice()),
        (versions.join(&some_hash), b"version content".as_slice()),
        (trash.join("uuid_note.txt"), b"trashed text".as_slice()),
    ] {
        let raw = std::fs::read(&path).unwrap();
        assert_eq!(&raw[..8], b"RFENC1\0\0", "{}", path.display());
        let decrypted = crypto::decrypt_bytes(&key(0x55), &raw).unwrap();
        assert_eq!(decrypted, expected, "{}", path.display());
    }
    assert_eq!(mtime_secs(&root.join("alpha.txt")), 1_600_000_000);
    assert_eq!(mtime_secs(&versions.join(&some_hash)), 1_600_000_000);
    #[cfg(unix)]
    {
        assert_eq!(mode(&root.join("alpha.txt")), 0o640);
        assert_eq!(mode(&versions.join(&some_hash)), 0o600);
    }

    let after = encryption_cli::status(&env.config).unwrap();
    assert_eq!(after.root.encrypted_files, 1);
    assert_eq!(after.root.encrypted_plaintext_bytes, 5);
    assert_eq!(after.total().plaintext_files, 0);
    assert_eq!(after.total().encrypted_files, 3);

    // Idempotent second pass.
    let before = std::fs::read(root.join("alpha.txt")).unwrap();
    let again = encryption_cli::migrate(&env.config, MigrateMode::Encrypt).unwrap();
    assert_eq!(again.processed, 0);
    assert_eq!(again.skipped, 3);
    assert_eq!(std::fs::read(root.join("alpha.txt")).unwrap(), before);

    // Decrypt back to plaintext; hash-named version blob stays valid.
    let decrypted = encryption_cli::migrate(&env.config, MigrateMode::Decrypt).unwrap();
    assert_eq!(decrypted.processed, 3);
    assert_eq!(decrypted.skipped, 0);
    assert_eq!(std::fs::read(root.join("alpha.txt")).unwrap(), b"alpha");
    assert_eq!(
        std::fs::read(versions.join(&some_hash)).unwrap(),
        b"version content"
    );
    assert_eq!(
        std::fs::read(trash.join("uuid_note.txt")).unwrap(),
        b"trashed text"
    );
    assert_eq!(mtime_secs(&root.join("alpha.txt")), 1_600_000_000);
    #[cfg(unix)]
    assert_eq!(mode(&root.join("alpha.txt")), 0o640);

    let again = encryption_cli::migrate(&env.config, MigrateMode::Decrypt).unwrap();
    assert_eq!(again.processed, 0);
    assert_eq!(again.skipped, 3);
    assert_eq!(
        encryption_cli::status(&env.config)
            .unwrap()
            .total()
            .encrypted_files,
        0
    );
}

#[tokio::test]
async fn rotate_key_rewraps_headers_only_and_updates_check_token() {
    let env = env(0x66).await;
    let old = key(0x66);
    let new = key(0x77);
    let pool = db::create_pool(&env.config).unwrap();
    db::set_setting(&pool, crypto::KEK_CHECK_SETTING, &old.kek_check())
        .await
        .unwrap();

    let root = Path::new(&env.config.root);
    let versions = Path::new(&env.config.data_dir).join("versions");
    let trash = Path::new(&env.config.data_dir).join("trash");
    let thumbs = Path::new(&env.config.cache_dir).join("thumbs");
    let hls = Path::new(&env.config.cache_dir).join("hls").join("key0");
    for dir in [&versions, &trash, &thumbs, &hls] {
        std::fs::create_dir_all(dir).unwrap();
    }
    let plaintext: Vec<u8> = (0..70_000).map(|i| (i % 251) as u8).collect();
    let encrypted = crypto::encrypt_bytes(&old, &plaintext).unwrap();
    let files = [
        root.join("secret.bin"),
        versions.join("vhash"),
        trash.join("uuid_trashed.bin"),
        thumbs.join("thumb.jpg"),
        hls.join("0.ts"),
    ];
    for path in &files {
        std::fs::write(path, &encrypted).unwrap();
    }
    std::fs::write(root.join("plain.txt"), b"plain").unwrap();

    let before = std::fs::read(root.join("secret.bin")).unwrap();
    let rotated =
        encryption_cli::rotate_key(&env.config, Some(&hex_key(0x66)), &hex_key(0x77)).unwrap();
    assert_eq!(rotated.rotated, 5);
    assert_eq!(rotated.skipped, 1);

    let after = std::fs::read(root.join("secret.bin")).unwrap();
    assert_eq!(after.len(), before.len());
    assert_eq!(&after[..40], &before[..40], "header AAD bytes unchanged");
    assert_ne!(&after[40..112], &before[40..112], "DEK re-wrapped");
    assert_eq!(
        &after[112..],
        &before[112..],
        "payload chunks must not be rewritten"
    );
    assert_eq!(crypto::decrypt_bytes(&new, &after).unwrap(), plaintext);
    assert!(crypto::decrypt_bytes(&old, &after).is_err());
    for path in &files[1..] {
        let raw = std::fs::read(path).unwrap();
        assert_eq!(crypto::decrypt_bytes(&new, &raw).unwrap(), plaintext);
        assert!(crypto::decrypt_bytes(&old, &raw).is_err());
    }
    assert_eq!(std::fs::read(root.join("plain.txt")).unwrap(), b"plain");

    let stored = db::get_setting(&pool, crypto::KEK_CHECK_SETTING)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored, new.kek_check());

    // Wrong old key rejected before touching files; token unchanged.
    let before_wrong = std::fs::read(root.join("secret.bin")).unwrap();
    let err =
        encryption_cli::rotate_key(&env.config, Some(&hex_key(0x88)), &hex_key(0x99)).unwrap_err();
    assert!(err.to_string().contains("old key"), "{err}");
    assert_eq!(
        std::fs::read(root.join("secret.bin")).unwrap(),
        before_wrong
    );
    assert_eq!(
        db::get_setting(&pool, crypto::KEK_CHECK_SETTING)
            .await
            .unwrap()
            .unwrap(),
        new.kek_check()
    );
}

#[test]
fn cli_binary_status_migrate_and_rotate_key() {
    let root = tempfile::tempdir().unwrap();
    let data = tempfile::tempdir().unwrap();
    let cache = tempfile::tempdir().unwrap();
    std::fs::write(root.path().join("note.txt"), b"cli plaintext").unwrap();
    let bin = env!("CARGO_BIN_EXE_rustydrive");
    let base = |args: &[&str]| {
        let mut cmd = Command::new(bin);
        cmd.args(args)
            .current_dir(root.path())
            .env("RUSTYDRIVE_ROOT", root.path())
            .env("RUSTYDRIVE_DATA_DIR", data.path())
            .env("RUSTYDRIVE_CACHE_DIR", cache.path())
            .env("RUSTYDRIVE_LOG_LEVEL", "error")
            .env_remove("RUSTYDRIVE_ENCRYPTION_ENABLED")
            .env_remove("RUSTYDRIVE_ENCRYPTION_KEY")
            .env_remove("RUSTYDRIVE_ENCRYPTION_KEY_FILE")
            .env_remove("RUSTYFILE_ENCRYPTION_ENABLED")
            .env_remove("RUSTYFILE_ENCRYPTION_KEY")
            .env_remove("RUSTYFILE_ENCRYPTION_KEY_FILE");
        cmd
    };

    // status
    let out = base(&["encryption", "status"]).output().unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("Encryption status"), "{stdout}");
    assert!(stdout.contains("plaintext 1 files (13 bytes)"), "{stdout}");

    // migrate --mode encrypt with configured key
    let old_hex = hex_key(0x31);
    let out = base(&["encryption", "migrate", "--mode", "encrypt"])
        .env("RUSTYDRIVE_ENCRYPTION_ENABLED", "true")
        .env("RUSTYDRIVE_ENCRYPTION_KEY", &old_hex)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("Migrate (encrypt)"), "{stdout}");
    let raw = std::fs::read(root.path().join("note.txt")).unwrap();
    assert_eq!(&raw[..8], b"RFENC1\0\0");

    // invalid mode
    let out = base(&["encryption", "migrate", "--mode", "bogus"])
        .env("RUSTYDRIVE_ENCRYPTION_KEY", &old_hex)
        .output()
        .unwrap();
    assert!(!out.status.success());

    // rotate-key needs a database with the check token.
    let conn = rusqlite::Connection::open(data.path().join("rustyfile.db")).unwrap();
    conn.execute(
        "CREATE TABLE settings (key TEXT PRIMARY KEY, value BLOB NOT NULL)",
        [],
    )
    .unwrap();
    let old = key(0x31);
    let new_hex = hex_key(0x41);
    let new = key(0x41);
    conn.execute(
        "INSERT INTO settings (key, value) VALUES (?1, ?2)",
        rusqlite::params![crypto::KEK_CHECK_SETTING, old.kek_check().to_vec()],
    )
    .unwrap();
    drop(conn);

    let out = base(&[
        "encryption",
        "rotate-key",
        "--old-key",
        &old_hex,
        "--new-key",
        &new_hex,
    ])
    .output()
    .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("Rotate key: 1 encrypted files"), "{stdout}");
    let raw = std::fs::read(root.path().join("note.txt")).unwrap();
    assert_eq!(crypto::decrypt_bytes(&new, &raw).unwrap(), b"cli plaintext");
    let conn = rusqlite::Connection::open(data.path().join("rustyfile.db")).unwrap();
    let stored: Vec<u8> = conn
        .query_row(
            "SELECT value FROM settings WHERE key = ?1",
            [crypto::KEK_CHECK_SETTING],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(stored, new.kek_check());
}
