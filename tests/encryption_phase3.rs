//! Phase 3 tests: encrypted TUS uploads, copy_tree, WebDAV, and archives.

mod helpers;

use std::io::{Cursor, Read, Write};
use std::path::{Path, PathBuf};

use base64::Engine;
use helpers::TestApp;
use reqwest::StatusCode;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use zip::ZipArchive;

fn test_key_hex() -> String {
    "22".repeat(32)
}

async fn encrypted_app() -> TestApp {
    TestApp::spawn_with(|config| {
        config.encryption_enabled = true;
        config.encryption_key = Some(test_key_hex());
    })
    .await
}

fn pattern(len: usize, salt: u8) -> Vec<u8> {
    (0..len)
        .map(|i| ((i.wrapping_mul(37) + salt as usize) % 251) as u8)
        .collect()
}

async fn put_file(app: &TestApp, token: &str, path: &str, body: &[u8]) -> reqwest::Response {
    app.client
        .put(app.url(&format!("/api/fs/{path}")))
        .bearer_auth(token)
        .body(body.to_vec())
        .send()
        .await
        .expect("PUT failed")
}

async fn download(app: &TestApp, token: &str, path: &str) -> reqwest::Response {
    app.client
        .get(app.url(&format!("/api/fs/download/{path}")))
        .bearer_auth(token)
        .send()
        .await
        .expect("GET failed")
}

fn b64(bytes: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

async fn tus_post(app: &TestApp, token: &str, length: usize, filename: &str) -> reqwest::Response {
    let metadata = format!("filename {}", b64(filename.as_bytes()));
    app.client
        .post(app.url("/api/tus"))
        .bearer_auth(token)
        .header("Upload-Length", length.to_string())
        .header("Upload-Metadata", metadata)
        .header("Tus-Resumable", "1.0.0")
        .send()
        .await
        .unwrap()
}

async fn tus_patch(
    app: &TestApp,
    token: &str,
    url: &str,
    offset: usize,
    body: Vec<u8>,
    checksum: Option<String>,
) -> reqwest::Response {
    let mut req = app
        .client
        .patch(app.url(url))
        .bearer_auth(token)
        .header("Upload-Offset", offset.to_string())
        .header("Content-Type", "application/offset+octet-stream")
        .header("Tus-Resumable", "1.0.0");
    if let Some(checksum) = checksum {
        req = req.header("Upload-Checksum", checksum);
    }
    req.body(body).send().await.unwrap()
}

async fn tus_head_offset(app: &TestApp, token: &str, url: &str) -> u64 {
    let resp = app
        .client
        .head(app.url(url))
        .bearer_auth(token)
        .header("Tus-Resumable", "1.0.0")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    resp.headers()["upload-offset"]
        .to_str()
        .unwrap()
        .parse()
        .unwrap()
}

fn uploads_dir(app: &TestApp) -> PathBuf {
    app.data_dir.path().join("cache").join("uploads")
}

fn files_in(dir: &Path) -> Vec<PathBuf> {
    std::fs::read_dir(dir)
        .map(|entries| {
            entries
                .flatten()
                .map(|e| e.path())
                .filter(|p| p.is_file())
                .collect()
        })
        .unwrap_or_default()
}

fn assert_no_plaintext(dir: &Path, needle: &[u8]) {
    for file in files_in(dir) {
        let bytes = std::fs::read(&file).unwrap();
        let leaked = bytes.windows(needle.len()).any(|window| window == needle);
        assert!(
            !leaked,
            "plaintext leaked into staging file {}",
            file.display()
        );
    }
}

#[tokio::test]
async fn encrypted_tus_resumes_across_chunks_and_finalizes() {
    let app = encrypted_app().await;
    let token = app.create_admin().await;
    let marker = b"TUS-ENCRYPTED-SECRET-PATTERN";
    let unit: &[u8] = b"TUS-ENCRYPTED-SECRET-PATTERN-0123456789\n";
    let plaintext: Vec<u8> = unit.iter().cycle().take(150_000).copied().collect();

    let resp = tus_post(&app, &token, plaintext.len(), "tus.bin").await;
    assert_eq!(resp.status(), StatusCode::CREATED);
    let url = resp.headers()["location"].to_str().unwrap().to_string();
    let id = url.rsplit('/').next().unwrap().to_string();

    let uploads = uploads_dir(&app);
    let staging = uploads.join(&id);
    let tail = uploads.join(format!("{id}.tail"));

    // Header placeholder exists immediately and carries no plaintext.
    let stage_bytes = std::fs::read(&staging).unwrap();
    assert_eq!(stage_bytes.len(), 112);
    assert_eq!(&stage_bytes[..8], b"RFENC1\0\0");
    assert_eq!(&stage_bytes[32..40], &0u64.to_le_bytes());
    assert_no_plaintext(&uploads, &marker[..20]);

    // PATCH 1: 50_000 bytes (fits in the encrypted tail file).
    let r = tus_patch(&app, &token, &url, 0, plaintext[..50_000].to_vec(), None).await;
    assert_eq!(r.status(), StatusCode::NO_CONTENT);
    assert_eq!(tus_head_offset(&app, &token, &url).await, 50_000);
    assert_eq!(std::fs::read(&staging).unwrap().len(), 112);
    let tail_bytes = std::fs::read(&tail).unwrap();
    assert_eq!(tail_bytes.len(), 24 + 50_000 + 16);
    assert_no_plaintext(&uploads, &marker[..20]);

    // PATCH 2: 30_000 bytes; pushes a full 64 KiB chunk into staging.
    let r = tus_patch(
        &app,
        &token,
        &url,
        50_000,
        plaintext[50_000..80_000].to_vec(),
        None,
    )
    .await;
    assert_eq!(r.status(), StatusCode::NO_CONTENT);
    assert_eq!(tus_head_offset(&app, &token, &url).await, 80_000);
    let stage_bytes = std::fs::read(&staging).unwrap();
    assert_eq!(stage_bytes.len(), 112 + 65_536 + 16);
    assert_eq!(
        &stage_bytes[32..40],
        &0u64.to_le_bytes(),
        "header stays a placeholder until completion"
    );
    let tail_bytes = std::fs::read(&tail).unwrap();
    assert_eq!(tail_bytes.len(), 24 + 14_464 + 16);
    assert_no_plaintext(&uploads, &marker[..20]);

    // PATCH 3: remaining bytes, finalizes and moves into root.
    let r = tus_patch(
        &app,
        &token,
        &url,
        80_000,
        plaintext[80_000..].to_vec(),
        None,
    )
    .await;
    assert_eq!(r.status(), StatusCode::NO_CONTENT);

    let final_path = app.root_dir.path().join("tus.bin");
    let raw = std::fs::read(&final_path).unwrap();
    assert_eq!(&raw[..8], b"RFENC1\0\0");
    assert_eq!(
        &raw[32..40],
        &(plaintext.len() as u64).to_le_bytes(),
        "final header carries plaintext_size"
    );
    assert_eq!(
        raw.len() as u64,
        rustydrive::services::crypto::expected_encrypted_len(plaintext.len() as u64)
    );
    assert!(files_in(&uploads).is_empty(), "staging/tail cleaned up");

    let resp = download(&app, &token, "tus.bin").await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.bytes().await.unwrap().as_ref(), plaintext.as_slice());
}

#[tokio::test]
async fn encrypted_tus_checksum_failure_rolls_back_and_zero_byte_completes() {
    let app = encrypted_app().await;
    let token = app.create_admin().await;

    let resp = tus_post(&app, &token, 10, "rollback.bin").await;
    let url = resp.headers()["location"].to_str().unwrap().to_string();

    let bad = format!("sha256 {}", b64(&[0u8; 32]));
    let r = tus_patch(&app, &token, &url, 0, b"01234".to_vec(), Some(bad)).await;
    assert_eq!(r.status().as_u16(), 460);
    assert_eq!(tus_head_offset(&app, &token, &url).await, 0);
    assert!(!app.root_dir.path().join("rollback.bin").exists());

    let good_digest = b64(&Sha256::digest(b"01234"));
    let r = tus_patch(
        &app,
        &token,
        &url,
        0,
        b"01234".to_vec(),
        Some(format!("sha256 {good_digest}")),
    )
    .await;
    assert_eq!(r.status(), StatusCode::NO_CONTENT);
    let r = tus_patch(&app, &token, &url, 5, b"67890".to_vec(), None).await;
    assert_eq!(r.status(), StatusCode::NO_CONTENT);
    let resp = download(&app, &token, "rollback.bin").await;
    assert_eq!(resp.bytes().await.unwrap().as_ref(), b"0123467890");

    // Zero-byte encrypted TUS upload completes at creation with a 112-byte
    // header and no chunks.
    let resp = tus_post(&app, &token, 0, "empty-tus.bin").await;
    assert_eq!(resp.status(), StatusCode::CREATED);
    let raw = std::fs::read(app.root_dir.path().join("empty-tus.bin")).unwrap();
    assert_eq!(raw.len(), 112);
    assert_eq!(&raw[..8], b"RFENC1\0\0");
    let resp = download(&app, &token, "empty-tus.bin").await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.bytes().await.unwrap().len(), 0);
}

async fn ops_copy(app: &TestApp, token: &str, paths: &[&str], dest: &str) -> Vec<Value> {
    let resp = app
        .client
        .post(app.url("/api/ops/copy"))
        .bearer_auth(token)
        .json(&json!({ "paths": paths, "destination": dest }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body: Value = resp.json().await.unwrap();
    body["results"].as_array().unwrap().clone()
}

#[tokio::test]
async fn encrypted_copy_getsfresh_file_ids_and_plaintext_limit() {
    let app = encrypted_app().await;
    let token = app.create_admin().await;
    let content = pattern(70_000, 5);
    assert_eq!(
        put_file(&app, &token, "docs/a.bin", &content)
            .await
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        put_file(&app, &token, "docs/b.txt", b"small file")
            .await
            .status(),
        StatusCode::OK
    );
    std::fs::create_dir_all(app.root_dir.path().join("out")).unwrap();

    let results = ops_copy(&app, &token, &["docs"], "out").await;
    assert_eq!(results[0]["status"], 201, "{results:?}");

    let src = std::fs::read(app.root_dir.path().join("docs/a.bin")).unwrap();
    let dst = std::fs::read(app.root_dir.path().join("out/docs/a.bin")).unwrap();
    assert_eq!(&dst[..8], b"RFENC1\0\0");
    assert_ne!(&src[16..32], &dst[16..32], "copy must use a fresh file_id");
    assert_ne!(
        &src[40..112],
        &dst[40..112],
        "copy must re-wrap a fresh DEK"
    );

    let resp = download(&app, &token, "out/docs/a.bin").await;
    assert_eq!(resp.bytes().await.unwrap().as_ref(), content.as_slice());
    let resp = download(&app, &token, "out/docs/b.txt").await;
    assert_eq!(resp.bytes().await.unwrap().as_ref(), b"small file");

    // max_file_bytes applies to plaintext size, not on-disk ciphertext.
    let limited = TestApp::spawn_with(|config| {
        config.encryption_enabled = true;
        config.encryption_key = Some(test_key_hex());
        config.max_file_bytes = 5;
    })
    .await;
    let token = limited.create_admin().await;
    assert_eq!(
        put_file(&limited, &token, "small.bin", b"12345")
            .await
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        put_file(&limited, &token, "big.bin", b"123456")
            .await
            .status(),
        StatusCode::OK
    );
    std::fs::create_dir_all(limited.root_dir.path().join("out")).unwrap();
    let results = ops_copy(&limited, &token, &["small.bin", "big.bin"], "out").await;
    assert_eq!(results[0]["status"], 201, "{results:?}");
    assert_eq!(results[1]["status"], 400, "{results:?}");
    assert!(!limited.root_dir.path().join("out/big.bin").exists());
}

async fn dav_token(app: &TestApp, jwt: &str) -> String {
    let body: Value = app
        .client
        .post(app.url("/api/tokens"))
        .bearer_auth(jwt)
        .json(&json!({ "name": "dav", "password": "supersecure1" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    body["token"].as_str().unwrap().to_string()
}

#[tokio::test]
async fn webdav_put_get_range_and_propfind_work_with_encryption() {
    let app = TestApp::spawn_with(|config| {
        config.dav_enabled = true;
        config.encryption_enabled = true;
        config.encryption_key = Some(test_key_hex());
    })
    .await;
    let jwt = app.create_admin().await;
    let token = dav_token(&app, &jwt).await;
    let content = pattern(140_000, 9);

    let put = app
        .client
        .put(app.url("/dav/video.bin"))
        .basic_auth("me", Some(&token))
        .body(content.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(put.status(), StatusCode::CREATED);
    let put_etag = put.headers()["etag"].to_str().unwrap().to_string();

    let raw = std::fs::read(app.root_dir.path().join("video.bin")).unwrap();
    assert_eq!(&raw[..8], b"RFENC1\0\0");
    assert_eq!(
        raw.len() as u64,
        rustydrive::services::crypto::expected_encrypted_len(content.len() as u64)
    );

    let get = app
        .client
        .get(app.url("/dav/video.bin"))
        .basic_auth("me", Some(&token))
        .send()
        .await
        .unwrap();
    assert_eq!(get.status(), StatusCode::OK);
    assert_eq!(get.headers()["content-length"], content.len().to_string());
    assert_eq!(get.headers()["etag"].to_str().unwrap(), put_etag);
    assert_eq!(get.bytes().await.unwrap().as_ref(), content.as_slice());

    let range = app
        .client
        .get(app.url("/dav/video.bin"))
        .basic_auth("me", Some(&token))
        .header("Range", "bytes=65530-65550")
        .send()
        .await
        .unwrap();
    assert_eq!(range.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(
        range.bytes().await.unwrap().as_ref(),
        &content[65_530..=65_550]
    );

    let propfind = app
        .client
        .request(
            reqwest::Method::from_bytes(b"PROPFIND").unwrap(),
            app.url("/dav/"),
        )
        .basic_auth("me", Some(&token))
        .header("Depth", "1")
        .send()
        .await
        .unwrap();
    assert_eq!(propfind.status().as_u16(), 207);
    let xml = propfind.text().await.unwrap();
    assert!(
        xml.contains(&format!(
            "<D:getcontentlength>{}</D:getcontentlength>",
            content.len()
        )),
        "{xml}"
    );
}

#[tokio::test]
async fn encrypted_archives_stream_and_extract() {
    let app = encrypted_app().await;
    let token = app.create_admin().await;
    let alpha = b"alpha encrypted archive content";
    let beta = pattern(70_000, 13);
    assert_eq!(
        put_file(&app, &token, "docs/alpha.txt", alpha)
            .await
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        put_file(&app, &token, "docs/beta.bin", &beta)
            .await
            .status(),
        StatusCode::OK
    );

    // Server-side ZIP download decrypts entries on the fly.
    let resp = app
        .client
        .get(app.url("/api/archive/download?path=docs"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = resp.bytes().await.unwrap().to_vec();
    let mut archive = ZipArchive::new(Cursor::new(bytes)).unwrap();
    let mut entries: Vec<String> = (0..archive.len())
        .map(|i| archive.by_index(i).unwrap().name().unwrap().into_owned())
        .filter(|name| !name.ends_with('/'))
        .collect();
    entries.sort();
    assert_eq!(entries, ["docs/alpha.txt", "docs/beta.bin"]);
    let mut out = Vec::new();
    archive
        .by_name("docs/beta.bin")
        .unwrap()
        .read_to_end(&mut out)
        .unwrap();
    assert_eq!(out, beta);
    let mut out = Vec::new();
    archive
        .by_name("docs/alpha.txt")
        .unwrap()
        .read_to_end(&mut out)
        .unwrap();
    assert_eq!(out, alpha);

    // Upload an encrypted ZIP and extract it; extracted files are encrypted.
    let mut zip_bytes = Vec::new();
    {
        let mut writer = zip::ZipWriter::new(Cursor::new(&mut zip_bytes));
        writer
            .start_file("pack/hello.txt", zip::write::SimpleFileOptions::default())
            .unwrap();
        writer.write_all(b"from encrypted zip").unwrap();
        writer.finish().unwrap();
    }
    assert_eq!(
        put_file(&app, &token, "pack.zip", &zip_bytes)
            .await
            .status(),
        StatusCode::OK
    );
    let resp = app
        .client
        .post(app.url("/api/archive/extract"))
        .bearer_auth(&token)
        .json(&json!({ "path": "pack.zip", "dest": "unpacked" }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let raw = std::fs::read(app.root_dir.path().join("unpacked/pack/hello.txt")).unwrap();
    assert_eq!(&raw[..8], b"RFENC1\0\0");
    let resp = download(&app, &token, "unpacked/pack/hello.txt").await;
    assert_eq!(resp.bytes().await.unwrap().as_ref(), b"from encrypted zip");

    // Encrypted tar.gz extraction.
    let mut tar_gz = Vec::new();
    {
        let encoder = flate2::write::GzEncoder::new(&mut tar_gz, flate2::Compression::default());
        let mut builder = tar::Builder::new(encoder);
        let data = b"from encrypted tar";
        let mut header = tar::Header::new_gnu();
        header.set_size(data.len() as u64);
        header.set_mode(0o644);
        header.set_cksum();
        builder
            .append_data(&mut header, "tarred/file.txt", data.as_slice())
            .unwrap();
        builder.into_inner().unwrap().finish().unwrap();
    }
    assert_eq!(
        put_file(&app, &token, "bundle.tar.gz", &tar_gz)
            .await
            .status(),
        StatusCode::OK
    );
    let resp = app
        .client
        .post(app.url("/api/archive/extract"))
        .bearer_auth(&token)
        .json(&json!({ "path": "bundle.tar.gz", "dest": "unpacked-tar" }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let raw = std::fs::read(app.root_dir.path().join("unpacked-tar/tarred/file.txt")).unwrap();
    assert_eq!(&raw[..8], b"RFENC1\0\0");
    let resp = download(&app, &token, "unpacked-tar/tarred/file.txt").await;
    assert_eq!(resp.bytes().await.unwrap().as_ref(), b"from encrypted tar");
}

#[tokio::test]
async fn public_folder_share_zip_decrypts_encrypted_entries() {
    let app = encrypted_app().await;
    let admin = app.create_admin().await;
    let alpha = b"shared encrypted alpha".to_vec();
    let beta = pattern(70_000, 21);
    assert_eq!(
        put_file(&app, &admin, "docs/alpha.txt", &alpha)
            .await
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        put_file(&app, &admin, "docs/beta.bin", &beta)
            .await
            .status(),
        StatusCode::OK
    );
    let created = app
        .client
        .post(app.url("/api/shares"))
        .bearer_auth(&admin)
        .json(&json!({ "path": "docs" }))
        .send()
        .await
        .unwrap();
    assert_eq!(created.status(), StatusCode::CREATED);
    let share: Value = created.json().await.unwrap();
    let token = share["token"].as_str().unwrap();

    let resp = app
        .client
        .get(app.url(&format!("/api/public/shares/{token}/download")))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = resp.bytes().await.unwrap().to_vec();
    let mut archive = ZipArchive::new(Cursor::new(bytes)).unwrap();
    let mut out = Vec::new();
    archive
        .by_name("docs/beta.bin")
        .unwrap()
        .read_to_end(&mut out)
        .unwrap();
    assert_eq!(out, beta);
    let mut out = Vec::new();
    archive
        .by_name("docs/alpha.txt")
        .unwrap()
        .read_to_end(&mut out)
        .unwrap();
    assert_eq!(out, alpha);
}
