//! Phase 4 tests: encrypted versions, trash, search index, extraction, OCR,
//! and watcher re-indexing.

mod helpers;

use std::fmt::Write as _;
use std::io::{Cursor, Write};
use std::path::Path;
use std::time::Duration;

use helpers::TestApp;
use reqwest::StatusCode;
use serde_json::{json, Value};

use rustydrive::services::access::Scope;
use rustydrive::services::crypto::{self, MasterKey};
use rustydrive::services::ocr::OcrWorker;
use rustydrive::services::search_index::{SearchIndex, SearchQuery, SearchScope};

fn test_key_hex() -> String {
    "33".repeat(32)
}

fn master_key() -> MasterKey {
    MasterKey::parse(&test_key_hex()).unwrap()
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
        .map(|i| ((i.wrapping_mul(41) + salt as usize) % 251) as u8)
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

async fn list_versions(app: &TestApp, token: &str, path: &str) -> Vec<Value> {
    let resp = app
        .client
        .get(app.url(&format!("/api/versions?path={path}")))
        .bearer_auth(token)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body: Value = resp.json().await.unwrap();
    body["versions"].as_array().cloned().unwrap_or_default()
}

#[tokio::test]
async fn encrypted_versions_snapshot_download_restore_and_dedup() {
    let app = encrypted_app().await;
    let token = app.create_admin().await;

    assert_eq!(
        put_file(&app, &token, "v.txt", b"first content")
            .await
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        put_file(&app, &token, "v.txt", b"second content")
            .await
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        put_file(&app, &token, "v.txt", b"third content")
            .await
            .status(),
        StatusCode::OK
    );

    // Stored blobs are encrypted, content-addressed by plaintext hash.
    let versions_dir = app.data_dir.path().join("versions");
    let blobs: Vec<_> = std::fs::read_dir(&versions_dir)
        .unwrap()
        .flatten()
        .filter(|e| e.file_type().unwrap().is_file())
        .collect();
    assert_eq!(blobs.len(), 2);
    for blob in &blobs {
        let raw = std::fs::read(blob.path()).unwrap();
        assert_eq!(&raw[..8], b"RFENC1\0\0", "{:?}", blob.file_name());
    }
    let first_hash = blake3::hash(b"first content").to_hex().to_string();
    assert!(
        versions_dir.join(&first_hash).exists(),
        "blob named by plaintext hash"
    );
    let raw = std::fs::read(versions_dir.join(&first_hash)).unwrap();
    assert_eq!(
        raw.len() as u64,
        crypto::expected_encrypted_len(b"first content".len() as u64)
    );

    let versions = list_versions(&app, &token, "v.txt").await;
    assert_eq!(versions.len(), 2);

    // Download returns plaintext with plaintext Content-Length.
    let latest_id = versions[0]["id"].as_i64().unwrap();
    let resp = app
        .client
        .get(app.url(&format!("/api/versions/{latest_id}/download")))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.headers()["content-length"],
        "second content".len().to_string()
    );
    assert_eq!(resp.bytes().await.unwrap().as_ref(), b"second content");

    // Restore writes an encrypted file on disk.
    let restore = app
        .client
        .post(app.url(&format!("/api/versions/{latest_id}/restore")))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap();
    assert_eq!(restore.status(), StatusCode::OK);
    let raw = std::fs::read(app.root_dir.path().join("v.txt")).unwrap();
    assert_eq!(&raw[..8], b"RFENC1\0\0");
    let resp = download(&app, &token, "v.txt").await;
    assert_eq!(resp.bytes().await.unwrap().as_ref(), b"second content");

    // Dedup: saving identical plaintext creates no extra version.
    assert_eq!(
        put_file(&app, &token, "same.txt", b"identical plaintext")
            .await
            .status(),
        StatusCode::OK
    );
    let count_before = list_versions(&app, &token, "same.txt").await.len();
    assert_eq!(
        put_file(&app, &token, "same.txt", b"identical plaintext")
            .await
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        list_versions(&app, &token, "same.txt").await.len(),
        count_before,
        "identical plaintext must not create a version"
    );
}

async fn list_trash(app: &TestApp, token: &str) -> Vec<Value> {
    let resp = app
        .client
        .get(app.url("/api/trash"))
        .bearer_auth(token)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body: Value = resp.json().await.unwrap();
    body["entries"].as_array().cloned().unwrap_or_default()
}

#[tokio::test]
async fn encrypted_trash_preserves_ciphertext_and_plaintext_sizes() {
    let app = encrypted_app().await;
    let admin = app.create_admin().await;
    let content = pattern(70_000, 3);
    assert_eq!(
        put_file(&app, &admin, "docs/big.bin", &content)
            .await
            .status(),
        StatusCode::OK
    );

    let del = app
        .client
        .delete(app.url("/api/fs/docs"))
        .bearer_auth(&admin)
        .send()
        .await
        .unwrap();
    assert_eq!(del.status(), StatusCode::OK);

    let entries = list_trash(&app, &admin).await;
    let entry = entries
        .iter()
        .find(|e| e["original_path"] == "docs")
        .expect("trashed folder listed");
    let id = entry["id"].as_i64().unwrap();
    let trash_root = app.data_dir.path().join("trash");
    let trashed_item = std::fs::read_dir(&trash_root)
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let trashed_file = if trashed_item.is_dir() {
        trashed_item.join("big.bin")
    } else {
        trashed_item
    };
    let trashed_meta = std::fs::metadata(&trashed_file).unwrap();
    assert_eq!(
        crypto::plaintext_len(&trashed_file, &trashed_meta).unwrap(),
        70_000
    );
    let trashed_raw = std::fs::read(&trashed_file).unwrap();
    assert_eq!(&trashed_raw[..8], b"RFENC1\0\0");

    let restore = app
        .client
        .post(app.url(&format!("/api/trash/{id}/restore")))
        .bearer_auth(&admin)
        .send()
        .await
        .unwrap();
    assert_eq!(restore.status(), StatusCode::OK);
    let raw = std::fs::read(app.root_dir.path().join("docs/big.bin")).unwrap();
    assert_eq!(&raw[..8], b"RFENC1\0\0");
    let resp = download(&app, &admin, "docs/big.bin").await;
    assert_eq!(resp.bytes().await.unwrap().as_ref(), content.as_slice());

    // File-level trash records plaintext size, not ciphertext size.
    assert_eq!(
        put_file(&app, &admin, "solo.bin", &content).await.status(),
        StatusCode::OK
    );
    assert_eq!(
        app.client
            .delete(app.url("/api/fs/solo.bin"))
            .bearer_auth(&admin)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    let entries = list_trash(&app, &admin).await;
    let solo = entries
        .iter()
        .find(|e| e["original_path"] == "solo.bin")
        .unwrap();
    assert_eq!(solo["size_bytes"], 70_000);

    // Quota: a 70_000-byte plaintext file fills a 70_000-byte quota even
    // though its ciphertext is larger; deleting and restoring succeeds.
    let created = app
        .client
        .post(app.url("/api/users"))
        .bearer_auth(&admin)
        .json(&json!({ "username": "bob", "password": "supersecure1" }))
        .send()
        .await
        .unwrap();
    assert_eq!(created.status(), StatusCode::CREATED);
    let user: Value = created.json().await.unwrap();
    let uid = user["id"].as_i64().unwrap();
    let patched = app
        .client
        .patch(app.url(&format!("/api/users/{uid}")))
        .bearer_auth(&admin)
        .json(&json!({ "quota_bytes": 70_000 }))
        .send()
        .await
        .unwrap();
    assert_eq!(patched.status(), StatusCode::OK);
    let login = app
        .client
        .post(app.url("/api/auth/login"))
        .json(&json!({ "username": "bob", "password": "supersecure1" }))
        .send()
        .await
        .unwrap();
    let cookie = login.headers()["set-cookie"].to_str().unwrap();
    let bob = cookie
        .split(';')
        .next()
        .unwrap()
        .split_once('=')
        .unwrap()
        .1
        .to_string();
    assert_eq!(
        put_file(&app, &bob, "quota.bin", &content).await.status(),
        StatusCode::OK
    );
    assert_eq!(
        app.client
            .delete(app.url("/api/fs/quota.bin"))
            .bearer_auth(&bob)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    let bob_entry = list_trash(&app, &bob)
        .await
        .into_iter()
        .find(|e| e["original_path"] == "quota.bin")
        .unwrap();
    let bob_id = bob_entry["id"].as_i64().unwrap();
    let restore = app
        .client
        .post(app.url(&format!("/api/trash/{bob_id}/restore")))
        .bearer_auth(&bob)
        .send()
        .await
        .unwrap();
    assert_eq!(restore.status(), StatusCode::OK);
}

fn build_pdf(text: &str) -> Vec<u8> {
    let content = format!("BT /F1 24 Tf 72 720 Td ({text}) Tj ET");
    let objects = [
        "<< /Type /Catalog /Pages 2 0 R >>".to_string(),
        "<< /Type /Pages /Kids [3 0 R] /Count 1 >>".to_string(),
        "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>".to_string(),
        format!("<< /Length {} >>\nstream\n{content}\nendstream", content.len()),
        "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>".to_string(),
    ];
    let mut pdf = String::from("%PDF-1.4\n");
    let mut offsets = Vec::new();
    for (i, object) in objects.iter().enumerate() {
        offsets.push(pdf.len());
        write!(pdf, "{} 0 obj\n{}\nendobj\n", i + 1, object).unwrap();
    }
    let xref_offset = pdf.len();
    write!(pdf, "xref\n0 {}\n0000000000 65535 f \n", objects.len() + 1).unwrap();
    for offset in offsets {
        writeln!(pdf, "{offset:010} 00000 n ").unwrap();
    }
    write!(
        pdf,
        "trailer << /Size {} /Root 1 0 R >>\nstartxref\n{xref_offset}\n%%EOF\n",
        objects.len() + 1
    )
    .unwrap();
    pdf.into_bytes()
}

fn build_docx(text: &str) -> Vec<u8> {
    let mut bytes = Vec::new();
    {
        let mut writer = zip::ZipWriter::new(Cursor::new(&mut bytes));
        writer
            .start_file(
                "word/document.xml",
                zip::write::SimpleFileOptions::default(),
            )
            .unwrap();
        writer
            .write_all(
                format!("<w:document><w:body><w:p><w:t>{text}</w:t></w:p></w:body></w:document>")
                    .as_bytes(),
            )
            .unwrap();
        writer.finish().unwrap();
    }
    bytes
}

async fn content_search(app: &TestApp, token: &str, q: &str) -> Vec<Value> {
    let resp = app
        .client
        .get(app.url(&format!("/api/fs/search?q={q}&scope=content")))
        .bearer_auth(token)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body: Value = resp.json().await.unwrap();
    body["results"].as_array().cloned().unwrap_or_default()
}

async fn index_size(app: &TestApp, path: &str) -> i64 {
    let path = path.to_string();
    let conn = app.db.get().await.unwrap();
    conn.interact(move |conn| {
        conn.query_row(
            "SELECT size FROM file_index WHERE path = ?1",
            [path],
            |row| row.get(0),
        )
    })
    .await
    .unwrap()
    .unwrap()
}

#[tokio::test]
async fn encrypted_files_are_content_indexed_and_extracted() {
    let app = encrypted_app().await;
    let token = app.create_admin().await;
    let text = "the secret xylophone marimba lives here";
    let docx_text = "quantum burrito recipe";
    let pdf_text = "nebula gazelle pdfwords";

    assert_eq!(
        put_file(&app, &token, "notes/secret.txt", text.as_bytes())
            .await
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        put_file(&app, &token, "notes/memo.docx", &build_docx(docx_text))
            .await
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        put_file(&app, &token, "notes/scan.pdf", &build_pdf(pdf_text))
            .await
            .status(),
        StatusCode::OK
    );
    for path in ["notes/secret.txt", "notes/memo.docx", "notes/scan.pdf"] {
        let raw = std::fs::read(app.root_dir.path().join(path)).unwrap();
        assert_eq!(&raw[..8], b"RFENC1\0\0", "{path}");
    }

    app.reindex().await;

    for (term, path) in [
        ("xylophone", "notes/secret.txt"),
        ("burrito", "notes/memo.docx"),
    ] {
        let results = content_search(&app, &token, term).await;
        let paths: Vec<&str> = results
            .iter()
            .map(|r| r["path"].as_str().unwrap())
            .collect();
        assert_eq!(paths, [path], "term {term}");
    }
    assert_eq!(
        index_size(&app, "notes/secret.txt").await,
        text.len() as i64
    );
    assert_eq!(
        index_size(&app, "notes/scan.pdf").await,
        build_pdf(pdf_text).len() as i64
    );
}

fn script(dir: &Path, name: &str, unix: &str, windows: &str) -> std::ffi::OsString {
    if cfg!(windows) {
        let path = dir.join(format!("{name}.cmd"));
        std::fs::write(&path, format!("@echo off\r\n{windows}\r\n")).unwrap();
        path.into()
    } else {
        let path = dir.join(name);
        std::fs::write(&path, format!("#!/bin/sh\n{unix}\n")).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        path.into()
    }
}

#[tokio::test]
async fn encrypted_images_are_ocred_via_ephemeral_plaintext_copy() {
    let app = TestApp::spawn_with(|config| {
        config.encryption_enabled = true;
        config.encryption_key = Some(test_key_hex());
        config.ocr_enabled = true;
    })
    .await;
    let _token = app.create_admin().await;

    // Fake tesseract/pdftoppm that always report "zebra".
    let scripts_dir = app.data_dir.path().join("scripts");
    std::fs::create_dir_all(&scripts_dir).unwrap();
    let tesseract = script(
        &scripts_dir,
        "tesseract",
        "echo zebra invoice",
        "echo zebra invoice",
    );
    let pdftoppm = script(
        &scripts_dir,
        "pdftoppm",
        r#"for a; do last=$a; done; : > "$last-1.png""#,
        "for %%a in (%*) do set last=%%~a\r\necho x> \"%last%-1.png\"",
    );
    let worker = OcrWorker::from_config(
        &app.state.config,
        app.db.clone(),
        app.state.canonical_root.clone(),
    )
    .unwrap()
    .with_master_key(app.state.crypto.master_key().cloned())
    .with_programs(tesseract, pdftoppm);

    let png = b"\x89PNG\r\n\x1a\nnot really a png";
    crypto::write_encrypted_file(app.root_dir.path().join("receipt.png"), &master_key(), png)
        .unwrap();
    crypto::write_encrypted_file(
        app.root_dir.path().join("scan.pdf"),
        &master_key(),
        b"%PDF-1.4 no text layer",
    )
    .unwrap();
    let raw = std::fs::read(app.root_dir.path().join("receipt.png")).unwrap();
    assert_eq!(&raw[..8], b"RFENC1\0\0");

    app.reindex().await;
    let query = SearchQuery {
        q: "zebra".into(),
        scope: SearchScope::Content,
        file_type: None,
        min_size: None,
        max_size: None,
        after: None,
        before: None,
        path: None,
        tag: None,
        limit: 50,
        offset: 0,
    };
    let owner = Scope::new("", "Shared".into());
    assert!(app
        .search_indexer
        .search(query.clone(), &owner)
        .await
        .unwrap()
        .results
        .is_empty());

    assert_eq!(worker.process_pending().await.unwrap(), 2);
    let mut paths: Vec<String> = app
        .search_indexer
        .search(query, &owner)
        .await
        .unwrap()
        .results
        .into_iter()
        .map(|h| h.entry.path)
        .collect();
    paths.sort();
    assert_eq!(paths, ["receipt.png", "scan.pdf"]);

    // Temp per-file work dirs are cleaned up; no plaintext copies remain.
    let work = app.data_dir.path().join("cache").join("ocr");
    let leftovers = std::fs::read_dir(&work).map(|d| d.count()).unwrap_or(0);
    assert_eq!(leftovers, 0, "OCR ephemeral work dirs must be removed");
}

#[tokio::test]
async fn watcher_indexes_newly_written_encrypted_files() {
    let app = encrypted_app().await;
    let _token = app.create_admin().await;
    let dir = app.root_dir.path().join("watch");
    std::fs::create_dir_all(&dir).unwrap();
    crypto::write_encrypted_file(
        dir.join("note.txt"),
        &master_key(),
        b"the platypus watches encrypted files",
    )
    .unwrap();
    let raw = std::fs::read(dir.join("note.txt")).unwrap();
    assert_eq!(&raw[..8], b"RFENC1\0\0");

    let query = SearchQuery {
        q: "platypus".into(),
        scope: SearchScope::Content,
        file_type: None,
        min_size: None,
        max_size: None,
        after: None,
        before: None,
        path: None,
        tag: None,
        limit: 50,
        offset: 0,
    };
    let owner = Scope::new("", "Shared".into());
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    loop {
        let results = app
            .search_indexer
            .search(query.clone(), &owner)
            .await
            .unwrap()
            .results;
        if results.iter().any(|h| h.entry.path == "watch/note.txt") {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "watcher did not index encrypted file in time"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}
