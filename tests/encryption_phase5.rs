//! Phase 5 tests: encrypted thumbnail and HLS caches, decrypted source inputs,
//! and ephemeral plaintext cleanup.

mod helpers;

use std::io::Cursor;
use std::path::Path;

use helpers::TestApp;
use image::{Rgb, RgbImage};
use reqwest::StatusCode;

use rustydrive::services::crypto::{self, MasterKey};

fn test_key_hex() -> String {
    "44".repeat(32)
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

fn png_bytes() -> Vec<u8> {
    let img = RgbImage::from_pixel(200, 100, Rgb([200, 30, 30]));
    let mut cursor = Cursor::new(Vec::new());
    image::DynamicImage::ImageRgb8(img)
        .write_to(&mut cursor, image::ImageFormat::Png)
        .unwrap();
    cursor.into_inner()
}

fn has_ffmpeg() -> bool {
    ["ffmpeg", "ffprobe"].iter().all(|tool| {
        std::process::Command::new(tool)
            .arg("-version")
            .output()
            .is_ok_and(|o| o.status.success())
    })
}

fn make_video(path: &Path) -> bool {
    std::process::Command::new("ffmpeg")
        .args([
            "-v",
            "error",
            "-y",
            "-f",
            "lavfi",
            "-i",
            "testsrc=d=2:s=128x72",
        ])
        .args(["-c:v", "libx264", "-pix_fmt", "yuv420p"])
        .arg(path)
        .status()
        .is_ok_and(|s| s.success())
}

fn collect_files(dir: &Path) -> Vec<std::path::PathBuf> {
    let mut out = Vec::new();
    let Ok(entries) = std::fs::read_dir(dir) else {
        return out;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            out.extend(collect_files(&path));
        } else if path.is_file() {
            out.push(path);
        }
    }
    out
}

#[tokio::test]
async fn encrypted_image_thumbnail_is_cached_encrypted_and_decrypted_on_serve() {
    let app = encrypted_app().await;
    let token = app.create_admin().await;
    let png = png_bytes();

    let put = app
        .client
        .put(app.url("/api/fs/pic.png"))
        .bearer_auth(&token)
        .body(png.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(put.status(), StatusCode::OK);
    let raw_source = std::fs::read(app.root_dir.path().join("pic.png")).unwrap();
    assert_eq!(&raw_source[..8], b"RFENC1\0\0");

    let resp = app
        .client
        .get(app.url("/api/thumbs/pic.png?size=128"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let content_length: u64 = resp.headers()["content-length"]
        .to_str()
        .unwrap()
        .parse()
        .unwrap();
    let body = resp.bytes().await.unwrap();
    assert_eq!(body.len() as u64, content_length);
    let img = image::load_from_memory(&body).expect("thumbnail JPEG decodes");
    assert!(img.width().max(img.height()) <= 128);

    // Cached thumbnail on disk is RFENC1, not JPEG.
    let thumb_files = collect_files(&app.data_dir.path().join("cache").join("thumbs"));
    assert_eq!(thumb_files.len(), 1);
    let raw_thumb = std::fs::read(&thumb_files[0]).unwrap();
    assert_eq!(&raw_thumb[..8], b"RFENC1\0\0");
    assert_ne!(&raw_thumb[..3], &[0xFF, 0xD8, 0xFF]);

    // A plaintext (hybrid) image is also thumbnailed; its cache is encrypted.
    let legacy_png = {
        let img = RgbImage::from_pixel(120, 60, Rgb([10, 200, 10]));
        let mut cursor = Cursor::new(Vec::new());
        image::DynamicImage::ImageRgb8(img)
            .write_to(&mut cursor, image::ImageFormat::Png)
            .unwrap();
        cursor.into_inner()
    };
    app.write_file("legacy.png", &legacy_png);
    let resp = app
        .client
        .get(app.url("/api/thumbs/legacy.png?size=128"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = resp.bytes().await.unwrap();
    assert!(image::load_from_memory(&body).is_ok());
    for file in collect_files(&app.data_dir.path().join("cache").join("thumbs")) {
        let raw = std::fs::read(&file).unwrap();
        assert_eq!(&raw[..8], b"RFENC1\0\0", "{}", file.display());
    }
}

#[tokio::test]
async fn encrypted_video_thumbnail_decrypts_via_ephemeral_temp_file() {
    if !has_ffmpeg() {
        eprintln!("skipped: ffmpeg is not installed");
        return;
    }
    let app = encrypted_app().await;
    let token = app.create_admin().await;
    let plain = tempfile::tempdir().unwrap();
    let video = plain.path().join("clip.mp4");
    assert!(make_video(&video));
    let video_bytes = std::fs::read(&video).unwrap();
    crypto::write_encrypted_file(
        app.root_dir.path().join("clip.mp4"),
        &master_key(),
        &video_bytes,
    )
    .unwrap();
    let raw = std::fs::read(app.root_dir.path().join("clip.mp4")).unwrap();
    assert_eq!(&raw[..8], b"RFENC1\0\0");

    let resp = app
        .client
        .get(app.url("/api/thumbs/clip.mp4?size=128"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = resp.bytes().await.unwrap();
    let img = image::load_from_memory(&body).expect("video thumbnail decodes");
    assert_eq!((img.width(), img.height()), (128, 72));

    let files = collect_files(&app.data_dir.path().join("cache").join("thumbs"));
    assert_eq!(files.len(), 1);
    let raw_thumb = std::fs::read(&files[0]).unwrap();
    assert_eq!(&raw_thumb[..8], b"RFENC1\0\0");
}

#[tokio::test]
async fn encrypted_hls_segments_use_private_staging_and_decrypt_on_serve() {
    if !has_ffmpeg() {
        eprintln!("skipped: ffmpeg is not installed");
        return;
    }
    let app = encrypted_app().await;
    let token = app.create_admin().await;
    let plain = tempfile::tempdir().unwrap();
    let video = plain.path().join("clip.mp4");
    assert!(make_video(&video));
    let video_bytes = std::fs::read(&video).unwrap();
    crypto::write_encrypted_file(
        app.root_dir.path().join("clip.mp4"),
        &master_key(),
        &video_bytes,
    )
    .unwrap();

    let playlist = app
        .client
        .get(app.url("/api/hls/playlist/clip.mp4"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap();
    assert_eq!(playlist.status(), StatusCode::OK);
    let m3u8 = playlist.text().await.unwrap();
    let segment_line = m3u8
        .lines()
        .find(|l| l.starts_with("/api/hls/segment/"))
        .expect("playlist has a segment URL");
    let source_key = segment_line
        .trim_start_matches("/api/hls/segment/")
        .split('/')
        .next()
        .unwrap()
        .to_string();

    let segment = app
        .client
        .get(app.url(segment_line))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap();
    assert_eq!(segment.status(), StatusCode::OK);
    assert_eq!(
        segment.headers()["content-type"].to_str().unwrap(),
        "video/mp2t"
    );
    let content_length: u64 = segment.headers()["content-length"]
        .to_str()
        .unwrap()
        .parse()
        .unwrap();
    let body = segment.bytes().await.unwrap();
    assert_eq!(body.len() as u64, content_length);
    assert_eq!(body[0], 0x47, "MPEG-TS sync byte");

    // Cached .ts segment on disk is RFENC1; no plaintext temp files remain in
    // the cache directory.
    let key_dir = app
        .data_dir
        .path()
        .join("cache")
        .join("hls")
        .join(&source_key);
    let cached = collect_files(&key_dir);
    assert_eq!(cached.len(), 1, "{cached:?}");
    let raw = std::fs::read(&cached[0]).unwrap();
    assert_eq!(&raw[..8], b"RFENC1\0\0");
    assert_ne!(raw.as_slice(), body.as_ref());
    assert!(raw.len() > body.len());
    for file in collect_files(&app.data_dir.path().join("cache").join("hls")) {
        assert!(
            !file.file_name().unwrap().to_string_lossy().starts_with('.'),
            "leftover temp file: {}",
            file.display()
        );
        let raw = std::fs::read(&file).unwrap();
        assert_eq!(&raw[..8], b"RFENC1\0\0");
    }
}
