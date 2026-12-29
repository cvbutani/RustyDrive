//! Phase 2 tests: encrypted core file I/O, downloads/ranges, quotas, stats,
//! hybrid reads, and public shares.

mod helpers;

use helpers::TestApp;
use reqwest::StatusCode;
use serde_json::{json, Value};

fn test_key_hex() -> String {
    "11".repeat(32)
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
        .map(|i| ((i.wrapping_mul(31) + salt as usize) % 251) as u8)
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

fn etag_of(resp: &reqwest::Response) -> String {
    resp.headers()
        .get("etag")
        .expect("missing etag")
        .to_str()
        .unwrap()
        .to_string()
}

#[tokio::test]
async fn encrypted_save_writes_ciphertext_and_serves_plaintext_ranges() {
    let app = encrypted_app().await;
    let token = app.create_admin().await;
    let plaintext = pattern(140_000, 3);

    let save = put_file(&app, &token, "docs/secret.bin", &plaintext).await;
    assert_eq!(save.status(), StatusCode::OK);
    let save_etag = etag_of(&save);
    drop(save);

    let disk_path = app.root_dir.path().join("docs").join("secret.bin");
    let raw = std::fs::read(&disk_path).unwrap();
    assert_eq!(&raw[..8], b"RFENC1\0\0", "file on disk must be RFENC1");
    assert_eq!(
        raw.len() as u64,
        rustydrive::services::crypto::expected_encrypted_len(plaintext.len() as u64)
    );
    assert_ne!(raw, plaintext);

    // Full download returns exact plaintext with plaintext Content-Length/ETag.
    let resp = app
        .client
        .get(app.url("/api/fs/download/docs/secret.bin"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.headers()["content-length"].to_str().unwrap(),
        plaintext.len().to_string()
    );
    assert_eq!(etag_of(&resp), save_etag);
    assert_eq!(resp.bytes().await.unwrap().as_ref(), plaintext.as_slice());

    // Arbitrary ranges across chunk boundaries and suffix ranges.
    let ranges: [(u64, u64); 5] = [
        (0, 10),
        (65_530, 65_550),
        (65_536, 65_536),
        (130_000, 139_999),
        (140_000 - 100, 140_000 - 1),
    ];
    for (start, end) in ranges {
        let resp = app
            .client
            .get(app.url("/api/fs/download/docs/secret.bin"))
            .bearer_auth(&token)
            .header("Range", format!("bytes={start}-{end}"))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::PARTIAL_CONTENT, "{start}-{end}");
        assert_eq!(
            resp.headers()["content-range"].to_str().unwrap(),
            format!("bytes {start}-{end}/{}", plaintext.len())
        );
        assert_eq!(
            resp.headers()["content-length"].to_str().unwrap(),
            (end - start + 1).to_string()
        );
        let body = resp.bytes().await.unwrap();
        assert_eq!(
            body.as_ref(),
            &plaintext[start as usize..=end as usize],
            "range {start}-{end}"
        );
    }

    // Suffix range.
    let resp = app
        .client
        .get(app.url("/api/fs/download/docs/secret.bin"))
        .bearer_auth(&token)
        .header("Range", "bytes=-50")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(
        resp.bytes().await.unwrap().as_ref(),
        &plaintext[plaintext.len() - 50..]
    );

    // Invalid range past plaintext end reports plaintext size.
    let resp = app
        .client
        .get(app.url("/api/fs/download/docs/secret.bin"))
        .bearer_auth(&token)
        .header("Range", format!("bytes={}-", plaintext.len()))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::RANGE_NOT_SATISFIABLE);
    assert_eq!(
        resp.headers()["content-range"].to_str().unwrap(),
        format!("bytes */{}", plaintext.len())
    );
}

#[tokio::test]
async fn etag_preconditions_listing_content_and_stats_use_plaintext() {
    let app = encrypted_app().await;
    let token = app.create_admin().await;
    let text = "searchable encrypted text preview ".repeat(4_000); // > 64 KiB chunk
    let save = put_file(&app, &token, "notes/big.txt", text.as_bytes()).await;
    assert_eq!(save.status(), StatusCode::OK);
    let etag = etag_of(&save);
    drop(save);

    // Listing reports plaintext size.
    let listing: Value = app
        .client
        .get(app.url("/api/fs/notes"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let item = listing["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|i| i["name"] == "big.txt")
        .expect("big.txt listed");
    assert_eq!(item["size"], text.len() as u64);

    // File info reports plaintext size, decrypted content, and matching ETag.
    let info: Value = app
        .client
        .get(app.url("/api/fs/notes/big.txt?content=true"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(info["size"], text.len() as u64);
    assert_eq!(info["etag"], etag);
    assert_eq!(info["content"], text);

    // Download conditional: ETag from save/info valid for If-None-Match.
    let resp = app
        .client
        .get(app.url("/api/fs/download/notes/big.txt"))
        .bearer_auth(&token)
        .header("If-None-Match", &etag)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::NOT_MODIFIED);

    // If-Match with current ETag succeeds; stale ETag fails with 412.
    let updated = "updated encrypted content";
    let save2 = app
        .client
        .put(app.url("/api/fs/notes/big.txt"))
        .bearer_auth(&token)
        .header("If-Match", &etag)
        .body(updated)
        .send()
        .await
        .unwrap();
    assert_eq!(save2.status(), StatusCode::OK);
    let etag2 = etag_of(&save2);
    assert_ne!(etag2, etag);

    let stale = app
        .client
        .put(app.url("/api/fs/notes/big.txt"))
        .bearer_auth(&token)
        .header("If-Match", &etag)
        .body("should fail".to_string())
        .send()
        .await
        .unwrap();
    assert_eq!(stale.status(), StatusCode::PRECONDITION_FAILED);

    // System stats report plaintext bytes.
    let stats: Value = app
        .client
        .get(app.url("/api/system/stats"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(stats["files"], 1);
    assert_eq!(stats["total_bytes"], updated.len() as u64);
}

#[tokio::test]
async fn hybrid_plaintext_files_remain_readable() {
    let app = encrypted_app().await;
    let token = app.create_admin().await;
    let legacy = b"legacy plaintext bytes on disk";

    // Plaintext file placed on disk directly (pre-encryption data).
    app.write_file("legacy.txt", legacy);
    // Encrypted file alongside it.
    let encrypted = b"freshly encrypted content".to_vec();
    assert_eq!(
        put_file(&app, &token, "fresh.txt", &encrypted)
            .await
            .status(),
        StatusCode::OK
    );

    let listing: Value = app
        .client
        .get(app.url("/api/fs"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let items = listing["items"].as_array().unwrap();
    let legacy_item = items.iter().find(|i| i["name"] == "legacy.txt").unwrap();
    let fresh_item = items.iter().find(|i| i["name"] == "fresh.txt").unwrap();
    assert_eq!(legacy_item["size"], legacy.len() as u64);
    assert_eq!(fresh_item["size"], encrypted.len() as u64);

    // Full and range downloads of the plaintext file pass through.
    let resp = app
        .client
        .get(app.url("/api/fs/download/legacy.txt"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.bytes().await.unwrap().as_ref(), legacy);

    let resp = app
        .client
        .get(app.url("/api/fs/download/legacy.txt"))
        .bearer_auth(&token)
        .header("Range", "bytes=7-15")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(resp.bytes().await.unwrap().as_ref(), &legacy[7..=15]);

    // Text preview works for both plaintext and encrypted files.
    for (path, expected) in [
        ("legacy.txt", std::str::from_utf8(legacy).unwrap()),
        ("fresh.txt", "freshly encrypted content"),
    ] {
        let info: Value = app
            .client
            .get(app.url(&format!("/api/fs/{path}?content=true")))
            .bearer_auth(&token)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(info["content"], expected, "{path}");
    }
}

#[tokio::test]
async fn quota_counts_plaintext_not_ciphertext() {
    let app = encrypted_app().await;
    let admin = app.create_admin().await;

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
    let user_id = user["id"].as_i64().unwrap();

    let patched = app
        .client
        .patch(app.url(&format!("/api/users/{user_id}")))
        .bearer_auth(&admin)
        .json(&json!({ "quota_bytes": 20 }))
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

    // Exactly 20 plaintext bytes fit despite the ~147-byte encrypted envelope.
    let full = vec![7u8; 20];
    let resp = put_file(&app, &bob, "one.bin", &full).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let conn = app.db.get().await.unwrap();
    let home: String = conn
        .interact(move |conn| {
            conn.query_row("SELECT home FROM users WHERE id = ?1", [user_id], |row| {
                row.get(0)
            })
        })
        .await
        .unwrap()
        .unwrap();
    drop(conn);
    let raw = std::fs::read(app.root_dir.path().join(home).join("one.bin")).unwrap();
    assert!(raw.len() > 20, "ciphertext must be larger than plaintext");
    assert_eq!(&raw[..8], b"RFENC1\0\0");

    let over = put_file(&app, &bob, "two.bin", b"x").await;
    assert_eq!(over.status(), StatusCode::INSUFFICIENT_STORAGE);

    let disc: Value = app
        .client
        .get(app.url("/api/system/disk"))
        .bearer_auth(&bob)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(disc["disk_total_bytes"], 20);
    assert_eq!(disc["disk_free_bytes"], 0);
}

#[tokio::test]
async fn public_share_serves_encrypted_file_and_folder_listing() {
    let app = encrypted_app().await;
    let admin = app.create_admin().await;

    let alpha = pattern(70_000, 11);
    let beta = b"bravo encrypted".to_vec();
    assert_eq!(
        put_file(&app, &admin, "docs/alpha.bin", &alpha)
            .await
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        put_file(&app, &admin, "docs/sub/beta.txt", &beta)
            .await
            .status(),
        StatusCode::OK
    );

    // File share: describe reports plaintext size; download decrypts.
    let created = app
        .client
        .post(app.url("/api/shares"))
        .bearer_auth(&admin)
        .json(&json!({ "path": "docs/alpha.bin" }))
        .send()
        .await
        .unwrap();
    assert_eq!(created.status(), StatusCode::CREATED);
    let share: Value = created.json().await.unwrap();
    let file_token = share["token"].as_str().unwrap().to_string();

    let info: Value = app
        .client
        .get(app.url(&format!("/api/public/shares/{file_token}")))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(info["size"], alpha.len() as u64);

    let resp = app
        .client
        .get(app.url(&format!("/api/public/shares/{file_token}/download")))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.bytes().await.unwrap().as_ref(), alpha.as_slice());

    // Folder share: listing sizes are plaintext; nested download decrypts.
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
    let folder_token = share["token"].as_str().unwrap().to_string();

    let listing: Value = app
        .client
        .get(app.url(&format!("/api/public/shares/{folder_token}/files")))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let items = listing["items"].as_array().unwrap();
    let alpha_item = items.iter().find(|i| i["name"] == "alpha.bin").unwrap();
    assert_eq!(alpha_item["size"], alpha.len() as u64);

    let resp = app
        .client
        .get(app.url(&format!(
            "/api/public/shares/{folder_token}/download?path=sub/beta.txt"
        )))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.bytes().await.unwrap().as_ref(), beta.as_slice());
}

#[tokio::test]
async fn zero_byte_encrypted_upload_roundtrips() {
    let app = encrypted_app().await;
    let token = app.create_admin().await;

    let save = put_file(&app, &token, "empty.bin", b"").await;
    assert_eq!(save.status(), StatusCode::OK);

    let raw = std::fs::read(app.root_dir.path().join("empty.bin")).unwrap();
    assert_eq!(raw.len(), 112);
    assert_eq!(&raw[..8], b"RFENC1\0\0");

    let resp = app
        .client
        .get(app.url("/api/fs/download/empty.bin"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.headers()["content-length"].to_str().unwrap(), "0");
    assert_eq!(resp.bytes().await.unwrap().len(), 0);

    let info: Value = app
        .client
        .get(app.url("/api/fs/empty.bin"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(info["size"], 0);
}
