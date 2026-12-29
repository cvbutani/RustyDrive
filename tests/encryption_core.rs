//! Phase 1 crypto core tests: RFENC1 format, tamper detection, streaming
//! reads, and key management / config validation.

use std::io::Write;

use rustydrive::config::AppConfig;
use rustydrive::db;
use rustydrive::services::crypto::{
    self, CryptoError, EncryptedFileWriter, FileEnvelopeHeader, MasterKey, StorageCrypto,
    CHUNK_SIZE, HEADER_LEN, MAGIC, TAG_LEN,
};
use tokio::io::AsyncReadExt;

fn key(seed: u8) -> MasterKey {
    MasterKey::from_bytes([seed; 32])
}

fn hex_key(seed: u8) -> String {
    format!("{seed:02x}").repeat(32)
}

#[test]
fn header_roundtrips() {
    let header = FileEnvelopeHeader::new([1u8; 16], 123_456, [2u8; 24], [3u8; 48]);
    let bytes = header.to_bytes();
    assert_eq!(bytes.len(), HEADER_LEN);
    assert_eq!(&bytes[0..8], &MAGIC);
    assert_eq!(bytes[8], 1);
    assert_eq!(bytes[9], 1);
    assert_eq!(
        u32::from_le_bytes(bytes[10..14].try_into().unwrap()),
        65_536
    );
    let parsed = FileEnvelopeHeader::parse(&bytes).unwrap();
    assert_eq!(parsed, header);
    assert!(parsed.aad().eq(&bytes[..40]));
}

#[test]
fn header_rejects_bad_fields() {
    let mut bytes = FileEnvelopeHeader::new([1u8; 16], 0, [2u8; 24], [3u8; 48]).to_bytes();
    bytes[0] = b'X';
    assert!(FileEnvelopeHeader::parse(&bytes).is_err());

    let mut bytes = FileEnvelopeHeader::new([1u8; 16], 0, [2u8; 24], [3u8; 48]).to_bytes();
    bytes[8] = 2;
    assert!(FileEnvelopeHeader::parse(&bytes).is_err());

    let mut bytes = FileEnvelopeHeader::new([1u8; 16], 0, [2u8; 24], [3u8; 48]).to_bytes();
    bytes[9] = 2;
    assert!(FileEnvelopeHeader::parse(&bytes).is_err());

    let mut bytes = FileEnvelopeHeader::new([1u8; 16], 0, [2u8; 24], [3u8; 48]).to_bytes();
    bytes[10..14].copy_from_slice(&32_768u32.to_le_bytes());
    assert!(FileEnvelopeHeader::parse(&bytes).is_err());

    let mut bytes = FileEnvelopeHeader::new([1u8; 16], 0, [2u8; 24], [3u8; 48]).to_bytes();
    bytes[14] = 1;
    assert!(FileEnvelopeHeader::parse(&bytes).is_err());
}

#[test]
fn roundtrip_sizes_and_exact_layout() {
    let master = key(1);
    for size in [
        0usize,
        1,
        100,
        CHUNK_SIZE - 1,
        CHUNK_SIZE,
        CHUNK_SIZE + 1,
        200_000,
    ] {
        let plaintext: Vec<u8> = (0..size).map(|i| (i % 251) as u8).collect();
        let encrypted = crypto::encrypt_bytes(&master, &plaintext).unwrap();
        assert_eq!(&encrypted[..8], &MAGIC);
        assert_eq!(
            encrypted.len() as u64,
            crypto::expected_encrypted_len(size as u64)
        );
        if size == 0 {
            assert_eq!(encrypted.len(), HEADER_LEN);
        }
        let decrypted = crypto::decrypt_bytes(&master, &encrypted).unwrap();
        assert_eq!(decrypted, plaintext, "size {size}");
    }
}

#[test]
fn full_chunk_boundary_is_a_single_chunk() {
    let master = key(2);
    let plaintext = vec![7u8; CHUNK_SIZE];
    let encrypted = crypto::encrypt_bytes(&master, &plaintext).unwrap();
    // 112 header + 64 KiB plaintext + one tag: num_chunks = ceil(65536/65536).
    assert_eq!(encrypted.len(), HEADER_LEN + CHUNK_SIZE + TAG_LEN);
    let decrypted = crypto::decrypt_bytes(&master, &encrypted).unwrap();
    assert_eq!(decrypted, plaintext);
}

#[test]
fn tampering_with_header_bytes_is_rejected() {
    let master = key(3);
    let plaintext = vec![9u8; 1000];
    let encrypted = crypto::encrypt_bytes(&master, &plaintext).unwrap();
    for offset in [0usize, 8, 9, 10, 14, 16, 32, 40, 64, 111] {
        let mut tampered = encrypted.clone();
        tampered[offset] ^= 0x01;
        assert!(
            crypto::decrypt_bytes(&master, &tampered).is_err(),
            "offset {offset} should fail"
        );
    }
}

#[test]
fn wrong_key_is_rejected() {
    let encrypted = crypto::encrypt_bytes(&key(4), b"secret").unwrap();
    assert!(matches!(
        crypto::decrypt_bytes(&key(5), &encrypted),
        Err(CryptoError::AuthenticationFailed(_))
    ));
}

#[test]
fn truncation_and_trailing_garbage_are_rejected() {
    let master = key(6);
    let plaintext = vec![1u8; CHUNK_SIZE + 10];
    let encrypted = crypto::encrypt_bytes(&master, &plaintext).unwrap();

    for cut in [1usize, 10, 20, encrypted.len() - HEADER_LEN] {
        let truncated = &encrypted[..encrypted.len() - cut];
        assert!(
            crypto::decrypt_bytes(&master, truncated).is_err(),
            "truncating {cut} bytes should fail"
        );
    }

    let mut extended = encrypted.clone();
    extended.push(0);
    assert!(matches!(
        crypto::decrypt_bytes(&master, &extended),
        Err(CryptoError::LengthMismatch { .. })
    ));

    // Zero-byte file with trailing garbage.
    let empty = crypto::encrypt_bytes(&master, b"").unwrap();
    let mut extended = empty.clone();
    extended.push(0);
    assert!(matches!(
        crypto::decrypt_bytes(&master, &extended),
        Err(CryptoError::LengthMismatch { .. })
    ));
}

#[test]
fn chunk_reordering_and_cross_file_splicing_fail() {
    let master = key(7);
    let a = vec![0xAAu8; CHUNK_SIZE + 100];
    let b = vec![0xBBu8; CHUNK_SIZE + 100];
    let ea = crypto::encrypt_bytes(&master, &a).unwrap();
    let eb = crypto::encrypt_bytes(&master, &b).unwrap();

    // Swap the two chunks of file A.
    let first_len = CHUNK_SIZE + TAG_LEN;
    let mut swapped = Vec::new();
    swapped.extend_from_slice(&ea[..HEADER_LEN]);
    swapped.extend_from_slice(&ea[HEADER_LEN + first_len..]);
    swapped.extend_from_slice(&ea[HEADER_LEN..HEADER_LEN + first_len]);
    assert!(crypto::decrypt_bytes(&master, &swapped).is_err());

    // Header from A with chunk from B.
    let mut spliced = Vec::new();
    spliced.extend_from_slice(&ea[..HEADER_LEN]);
    spliced.extend_from_slice(&eb[HEADER_LEN..]);
    assert!(crypto::decrypt_bytes(&master, &spliced).is_err());

    // Truncated last chunk flagged as last via header size mismatch.
    let mut header = ea[..HEADER_LEN].to_vec();
    header[32..40].copy_from_slice(&(100u64).to_le_bytes());
    let mut confused = header;
    confused.extend_from_slice(&ea[HEADER_LEN + first_len..]);
    assert!(crypto::decrypt_bytes(&master, &confused).is_err());
}

#[test]
fn plaintext_len_helpers() {
    let dir = tempfile::tempdir().unwrap();
    let plain_path = dir.path().join("plain.bin");
    std::fs::write(&plain_path, b"hello world").unwrap();
    assert!(!crypto::is_encrypted_file(&plain_path).unwrap());
    let meta = std::fs::metadata(&plain_path).unwrap();
    assert_eq!(crypto::plaintext_len(&plain_path, &meta).unwrap(), 11);
    assert_eq!(
        crypto::plaintext_len_blocking(&plain_path, &meta).unwrap(),
        11
    );

    let enc_path = dir.path().join("enc.bin");
    let plaintext = vec![5u8; 70_000];
    let encrypted = crypto::encrypt_bytes(&key(8), &plaintext).unwrap();
    std::fs::write(&enc_path, &encrypted).unwrap();
    assert!(crypto::is_encrypted_file(&enc_path).unwrap());
    let meta = std::fs::metadata(&enc_path).unwrap();
    assert_eq!(meta.len(), encrypted.len() as u64);
    assert_eq!(crypto::plaintext_len(&enc_path, &meta).unwrap(), 70_000);
    assert_eq!(
        crypto::plaintext_len_blocking(&enc_path, &meta).unwrap(),
        70_000
    );

    let empty_path = dir.path().join("empty.enc");
    std::fs::write(&empty_path, crypto::encrypt_bytes(&key(8), b"").unwrap()).unwrap();
    let meta = std::fs::metadata(&empty_path).unwrap();
    assert_eq!(crypto::plaintext_len(&empty_path, &meta).unwrap(), 0);
    assert_eq!(meta.len(), HEADER_LEN as u64);

    // Truncated RFENC1 header reports an error rather than a bogus size.
    let bad_path = dir.path().join("bad.enc");
    std::fs::write(&bad_path, &MAGIC[..8]).unwrap();
    let meta = std::fs::metadata(&bad_path).unwrap();
    assert!(crypto::plaintext_len(&bad_path, &meta).is_err());
}

#[test]
fn writer_matches_streaming_chunks() {
    let dir = tempfile::tempdir().unwrap();
    let master = key(9);
    let plaintext: Vec<u8> = (0..(2 * CHUNK_SIZE + 123))
        .map(|i| (i % 199) as u8)
        .collect();
    let path = dir.path().join("out.enc");

    let mut writer = EncryptedFileWriter::create(&path, &master).unwrap();
    // Exercise odd write sizes that straddle chunk boundaries.
    for piece in plaintext.chunks(1000) {
        writer.write_all(piece).unwrap();
    }
    writer.finish().unwrap();

    let raw = std::fs::read(&path).unwrap();
    assert_eq!(&raw[..8], &MAGIC);
    assert_eq!(
        raw.len() as u64,
        crypto::expected_encrypted_len(plaintext.len() as u64)
    );
    let decrypted = crypto::decrypt_bytes(&master, &raw).unwrap();
    assert_eq!(decrypted, plaintext);

    // Zero-byte writer yields exactly a header.
    let empty_path = dir.path().join("empty.enc");
    let writer = EncryptedFileWriter::create(&empty_path, &master).unwrap();
    writer.finish().unwrap();
    let raw = std::fs::read(&empty_path).unwrap();
    assert_eq!(raw.len(), HEADER_LEN);
    assert_eq!(crypto::decrypt_bytes(&master, &raw).unwrap(), b"");
}

async fn read_range(
    crypto: &StorageCrypto,
    path: &std::path::Path,
    range: Option<std::ops::RangeInclusive<u64>>,
) -> Result<Vec<u8>, CryptoError> {
    let mut reader = crypto.open_decrypted_stream(path, range).await?;
    let mut out = Vec::new();
    reader.read_to_end(&mut out).await?;
    Ok(out)
}

#[tokio::test]
async fn stream_reads_encrypted_full_and_ranges() {
    let dir = tempfile::tempdir().unwrap();
    let master = key(10);
    let ctx = StorageCrypto::new(true, Some(master.clone()));
    let plaintext: Vec<u8> = (0..(2 * CHUNK_SIZE + 777))
        .map(|i| ((i * 31) % 251) as u8)
        .collect();
    let path = dir.path().join("data.enc");
    std::fs::write(&path, crypto::encrypt_bytes(&master, &plaintext).unwrap()).unwrap();

    let all = read_range(&ctx, &path, None).await.unwrap();
    assert_eq!(all, plaintext);

    let n = plaintext.len() as u64;
    let ranges = [
        (0u64, 0u64),
        (0, 10),
        (0, CHUNK_SIZE as u64 - 1),
        (CHUNK_SIZE as u64 - 5, CHUNK_SIZE as u64 + 5),
        (CHUNK_SIZE as u64, CHUNK_SIZE as u64 + 64),
        (CHUNK_SIZE as u64 + 1, 2 * CHUNK_SIZE as u64 - 1),
        (2 * CHUNK_SIZE as u64, 2 * CHUNK_SIZE as u64 + 100),
        (n - 1, n - 1),
        (n - 300, n - 1),
        (123, n - 123),
    ];
    for (start, end) in ranges {
        let got = read_range(&ctx, &path, Some(start..=end)).await.unwrap();
        assert_eq!(
            got,
            &plaintext[start as usize..=end as usize],
            "range {start}..={end}"
        );
    }

    // Out-of-bounds ranges are rejected.
    assert!(matches!(
        read_range(&ctx, &path, Some(n..=n)).await,
        Err(CryptoError::InvalidRange)
    ));
    let (bad_start, bad_end) = (5u64, 3u64);
    assert!(matches!(
        read_range(&ctx, &path, Some(bad_start..=bad_end)).await,
        Err(CryptoError::InvalidRange)
    ));
}

#[tokio::test]
async fn stream_reads_zero_byte_encrypted_file() {
    let dir = tempfile::tempdir().unwrap();
    let master = key(11);
    let ctx = StorageCrypto::new(true, Some(master.clone()));
    let path = dir.path().join("empty.enc");
    std::fs::write(&path, crypto::encrypt_bytes(&master, b"").unwrap()).unwrap();
    assert_eq!(read_range(&ctx, &path, None).await.unwrap(), b"");
    assert!(matches!(
        read_range(&ctx, &path, Some(0..=0)).await,
        Err(CryptoError::InvalidRange)
    ));
}

#[tokio::test]
async fn stream_passes_plaintext_files_through() {
    let dir = tempfile::tempdir().unwrap();
    let ctx = StorageCrypto::disabled();
    let path = dir.path().join("plain.txt");
    std::fs::write(&path, b"hello plaintext world").unwrap();
    assert_eq!(
        read_range(&ctx, &path, None).await.unwrap(),
        b"hello plaintext world"
    );
    assert_eq!(
        read_range(&ctx, &path, Some(6..=14)).await.unwrap(),
        b"plaintext"
    );
    assert!(matches!(
        read_range(&ctx, &path, Some(0..=99)).await,
        Err(CryptoError::InvalidRange)
    ));

    let short = dir.path().join("short.txt");
    std::fs::write(&short, b"hi").unwrap();
    assert_eq!(read_range(&ctx, &short, None).await.unwrap(), b"hi");
}

#[tokio::test]
async fn stream_rejects_tampered_encrypted_files() {
    let dir = tempfile::tempdir().unwrap();
    let master = key(12);
    let ctx = StorageCrypto::new(true, Some(master.clone()));
    let plaintext = vec![3u8; CHUNK_SIZE + 50];
    let encrypted = crypto::encrypt_bytes(&master, &plaintext).unwrap();

    let truncated = dir.path().join("trunc.enc");
    std::fs::write(&truncated, &encrypted[..encrypted.len() - 1]).unwrap();
    assert!(matches!(
        ctx.open_decrypted_stream(&truncated, None).await,
        Err(CryptoError::LengthMismatch { .. })
    ));

    let trailing = dir.path().join("trail.enc");
    let mut extended = encrypted.clone();
    extended.push(0);
    std::fs::write(&trailing, &extended).unwrap();
    assert!(matches!(
        ctx.open_decrypted_stream(&trailing, None).await,
        Err(CryptoError::LengthMismatch { .. })
    ));

    let bad_header = dir.path().join("badhdr.enc");
    let mut tampered = encrypted.clone();
    tampered[20] ^= 1;
    std::fs::write(&bad_header, &tampered).unwrap();
    assert!(matches!(
        ctx.open_decrypted_stream(&bad_header, None).await,
        Err(CryptoError::AuthenticationFailed(_))
    ));

    // Wrong key at runtime also fails header authentication.
    let wrong_ctx = StorageCrypto::new(true, Some(key(13)));
    let good = dir.path().join("good.enc");
    std::fs::write(&good, &encrypted).unwrap();
    assert!(matches!(
        wrong_ctx.open_decrypted_stream(&good, None).await,
        Err(CryptoError::AuthenticationFailed(_))
    ));

    // Missing key cannot read encrypted files.
    let keyless = StorageCrypto::disabled();
    assert!(matches!(
        keyless.open_decrypted_stream(&good, None).await,
        Err(CryptoError::MissingKey)
    ));
}

#[tokio::test]
async fn stream_reports_tampered_chunk_mid_read() {
    let dir = tempfile::tempdir().unwrap();
    let master = key(14);
    let ctx = StorageCrypto::new(true, Some(master.clone()));
    let plaintext: Vec<u8> = (0..(CHUNK_SIZE * 2)).map(|i| (i % 251) as u8).collect();
    let mut encrypted = crypto::encrypt_bytes(&master, &plaintext).unwrap();
    // Corrupt a byte inside the second chunk's ciphertext.
    let idx = HEADER_LEN + CHUNK_SIZE + TAG_LEN + 10;
    encrypted[idx] ^= 0xFF;
    let path = dir.path().join("mid.enc");
    std::fs::write(&path, &encrypted).unwrap();

    let mut reader = ctx.open_decrypted_stream(&path, None).await.unwrap();
    let mut out = Vec::new();
    let err = reader.read_to_end(&mut out).await.unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
}

#[test]
fn key_parsing_accepts_hex_and_base64() {
    let bytes = [0xABu8; 32];
    let hex = "ab".repeat(32);
    let k = MasterKey::parse(&hex).unwrap();
    assert_eq!(k.as_bytes(), &bytes);

    use base64::Engine as _;
    let b64 = base64::engine::general_purpose::STANDARD.encode(bytes);
    assert_eq!(b64.len(), 44);
    let k = MasterKey::parse(&b64).unwrap();
    assert_eq!(k.as_bytes(), &bytes);

    assert!(MasterKey::parse("zz").is_err());
    assert!(MasterKey::parse(&"ab".repeat(31)).is_err());
    assert!(MasterKey::parse(&"ab".repeat(33)).is_err());

    let token_a = key(1).kek_check();
    let token_b = key(2).kek_check();
    assert_ne!(token_a, token_b);
    assert_eq!(token_a, key(1).kek_check());
}

#[test]
fn writer_roundtrip_via_runtime_context() {
    let dir = tempfile::tempdir().unwrap();
    let master = key(15);
    let ctx = StorageCrypto::new(true, Some(master.clone()));
    let path = dir.path().join("ctx.enc");
    crypto::write_encrypted_file(&path, &master, b"context bytes").unwrap();
    let decoded = ctx.decrypt_bytes(&std::fs::read(&path).unwrap()).unwrap();
    assert_eq!(decoded, b"context bytes");
    let encrypted = ctx.encrypt_bytes(b"again").unwrap();
    assert_eq!(ctx.decrypt_bytes(&encrypted).unwrap(), b"again");
}

fn sqlite_backed_config() -> (tempfile::TempDir, AppConfig) {
    let dir = tempfile::tempdir().unwrap();
    let config = AppConfig {
        data_dir: dir.path().to_string_lossy().into_owned(),
        cache_dir: dir.path().join("cache").to_string_lossy().into_owned(),
        ..AppConfig::default()
    };
    (dir, config)
}

async fn init_crypto(
    config: &AppConfig,
) -> (
    deadpool_sqlite::Pool,
    anyhow::Result<std::sync::Arc<StorageCrypto>>,
) {
    if !std::path::Path::new(&config.data_dir).exists() {
        std::fs::create_dir_all(&config.data_dir).unwrap();
    }
    let pool = db::create_pool(config).unwrap();
    db::run_migrations(&pool).await.unwrap();
    let result = StorageCrypto::initialize(&pool, config).await;
    (pool, result)
}

#[tokio::test]
async fn initialize_stores_and_verifies_kek_check() {
    let dir = tempfile::tempdir().unwrap();
    let mut config = AppConfig {
        data_dir: dir.path().join("data").to_string_lossy().into_owned(),
        cache_dir: dir.path().join("cache").to_string_lossy().into_owned(),
        encryption_enabled: true,
        encryption_key: Some(hex_key(21)),
        ..AppConfig::default()
    };

    let (pool, result) = init_crypto(&config).await;
    let crypto = result.unwrap();
    assert!(crypto.enabled());
    assert!(crypto.has_key());

    let stored = db::get_setting(&pool, crypto::KEK_CHECK_SETTING)
        .await
        .unwrap()
        .expect("kek check token should be stored");
    assert_eq!(stored.len(), 32);
    assert_eq!(stored, MasterKey::parse(&hex_key(21)).unwrap().kek_check());

    // Same key on restart succeeds.
    let again = StorageCrypto::initialize(&pool, &config).await.unwrap();
    assert!(again.enabled());

    // Wrong key on restart fails fast.
    config.encryption_key = Some(hex_key(22));
    let err = StorageCrypto::initialize(&pool, &config).await.unwrap_err();
    assert!(err.to_string().contains("mismatch"), "{err}");

    // Key supplied while disabled still verifies against the stored token.
    config.encryption_enabled = false;
    let err = StorageCrypto::initialize(&pool, &config).await.unwrap_err();
    assert!(err.to_string().contains("mismatch"), "{err}");
    config.encryption_key = Some(hex_key(21));
    let disabled = StorageCrypto::initialize(&pool, &config).await.unwrap();
    assert!(!disabled.enabled());
    assert!(disabled.has_key());
}

#[tokio::test]
async fn initialize_rejects_missing_invalid_and_conflicting_keys() {
    // Enabled with no key.
    let (_dir, config) = sqlite_backed_config();
    let mut cfg = config.clone();
    cfg.encryption_enabled = true;
    cfg.encryption_key = None;
    cfg.encryption_key_file = None;
    let (_pool, result) = init_crypto(&cfg).await;
    assert!(result.unwrap_err().to_string().contains("requires"));

    // Invalid key string.
    let (_dir2, mut cfg) = sqlite_backed_config();
    cfg.encryption_enabled = true;
    cfg.encryption_key = Some("not-hex".into());
    let (_pool, result) = init_crypto(&cfg).await;
    assert!(result.is_err());

    // Both key and key file.
    let (_dir3, mut cfg) = sqlite_backed_config();
    cfg.encryption_enabled = true;
    cfg.encryption_key = Some(hex_key(23));
    cfg.encryption_key_file = Some("/tmp/key".into());
    let (_pool, result) = init_crypto(&cfg).await;
    assert!(result.unwrap_err().to_string().contains("both"));
}

#[tokio::test]
async fn initialize_loads_key_file_and_disabled_stores_no_token() {
    let (dir, mut config) = sqlite_backed_config();
    let key_path = dir.path().join("key.txt");
    let mut f = std::fs::File::create(&key_path).unwrap();
    f.write_all(hex_key(24).as_bytes()).unwrap();
    f.write_all(b"\n").unwrap();
    drop(f);

    config.encryption_enabled = true;
    config.encryption_key_file = Some(key_path.to_string_lossy().into_owned());
    let (pool, result) = init_crypto(&config).await;
    let crypto = result.unwrap();
    assert!(crypto.enabled());
    assert!(db::get_setting(&pool, crypto::KEK_CHECK_SETTING)
        .await
        .unwrap()
        .is_some());

    // Disabled with no key leaves no token behind.
    let dir2 = tempfile::tempdir().unwrap();
    let config2 = AppConfig {
        data_dir: dir2.path().join("data").to_string_lossy().into_owned(),
        cache_dir: dir2.path().join("cache").to_string_lossy().into_owned(),
        ..AppConfig::default()
    };
    let (pool2, result2) = init_crypto(&config2).await;
    let disabled = result2.unwrap();
    assert!(!disabled.enabled());
    assert!(!disabled.has_key());
    assert!(db::get_setting(&pool2, crypto::KEK_CHECK_SETTING)
        .await
        .unwrap()
        .is_none());
}
