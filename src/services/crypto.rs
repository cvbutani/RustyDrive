//! `RFENC1` at-rest encryption: envelope header, chunked XChaCha20-Poly1305
//! AEAD, and streaming encrypt/decrypt helpers.

use std::fmt;
use std::io::{Read, Seek, SeekFrom, Write};
use std::ops::RangeInclusive;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{Key, XChaCha20Poly1305, XNonce};
use rand::rngs::OsRng;
use rand::RngCore;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncSeekExt, ReadBuf};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::config::AppConfig;
use crate::db;

/// File magic: `RFENC1` followed by two NUL bytes.
pub const MAGIC: [u8; 8] = *b"RFENC1\0\0";
/// Fixed header length in bytes.
pub const HEADER_LEN: usize = 112;
/// Bytes `0..40` of the header are authenticated as AAD for the wrapped DEK.
pub const HEADER_AAD_LEN: usize = 40;
/// Plaintext bytes per AEAD chunk.
pub const CHUNK_SIZE: usize = 65_536;
/// Poly1305 authentication tag length.
pub const TAG_LEN: usize = 16;
/// Data encryption key length.
pub const DEK_LEN: usize = 32;
/// Master key (KEK) length.
pub const KEY_LEN: usize = 32;
/// XChaCha20-Poly1305 nonce length.
pub const NONCE_LEN: usize = 24;
/// Wrapped DEK length: 32-byte ciphertext plus 16-byte tag.
pub const WRAPPED_DEK_LEN: usize = DEK_LEN + TAG_LEN;
/// Settings key holding the KEK verification token.
pub const KEK_CHECK_SETTING: &str = "encryption_kek_check";
/// Domain string used for the KEK verification token.
pub const KEK_CHECK_CONTEXT: &[u8] = b"rustyfile-kek-check-v1";

const ENVELOPE_VERSION: u8 = 1;
const ENVELOPE_CIPHER_XCHACHA20_POLY1305: u8 = 1;

/// Errors raised by the storage crypto module.
#[derive(Debug, thiserror::Error)]
pub enum CryptoError {
    #[error("invalid encryption key: {0}")]
    InvalidKey(String),
    #[error("encryption key not configured")]
    MissingKey,
    #[error("encryption is not enabled")]
    Disabled,
    #[error("invalid RFENC1 header: {0}")]
    InvalidHeader(String),
    #[error("encrypted file length mismatch: expected {expected} bytes, found {actual}")]
    LengthMismatch { expected: u64, actual: u64 },
    #[error("authentication failed: {0}")]
    AuthenticationFailed(String),
    #[error("invalid range")]
    InvalidRange,
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

impl From<CryptoError> for std::io::Error {
    fn from(err: CryptoError) -> Self {
        match err {
            CryptoError::Io(e) => e,
            CryptoError::InvalidRange => {
                Self::new(std::io::ErrorKind::InvalidInput, err.to_string())
            }
            other => Self::new(std::io::ErrorKind::InvalidData, other.to_string()),
        }
    }
}

/// 256-bit operator-provided master key (KEK). Zeroized on drop.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct MasterKey([u8; KEY_LEN]);

impl Clone for MasterKey {
    fn clone(&self) -> Self {
        Self(self.0)
    }
}

impl fmt::Debug for MasterKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MasterKey([REDACTED])")
    }
}

impl MasterKey {
    pub fn from_bytes(bytes: [u8; KEY_LEN]) -> Self {
        Self(bytes)
    }

    pub fn from_slice(bytes: &[u8]) -> Result<Self, CryptoError> {
        let arr: [u8; KEY_LEN] = bytes.try_into().map_err(|_| {
            CryptoError::InvalidKey(format!("expected {KEY_LEN} bytes, got {}", bytes.len()))
        })?;
        Ok(Self(arr))
    }

    /// Parses a 64-character hex or 44-character base64 32-byte key.
    pub fn parse(input: &str) -> Result<Self, CryptoError> {
        let trimmed = input.trim();
        let decoded = if trimmed.len() == KEY_LEN * 2
            && trimmed.is_ascii()
            && trimmed.bytes().all(|b| b.is_ascii_hexdigit())
        {
            decode_hex(trimmed)
                .ok_or_else(|| CryptoError::InvalidKey("malformed hex key".into()))?
        } else {
            use base64::Engine as _;
            let std_decoded = base64::engine::general_purpose::STANDARD
                .decode(trimmed)
                .or_else(|_| base64::engine::general_purpose::STANDARD_NO_PAD.decode(trimmed));
            std_decoded.map_err(|_| {
                CryptoError::InvalidKey(
                    "key must be 64 hex characters or 44 base64 characters".into(),
                )
            })?
        };
        if decoded.len() != KEY_LEN {
            return Err(CryptoError::InvalidKey(format!(
                "decoded key must be {KEY_LEN} bytes, got {}",
                decoded.len()
            )));
        }
        let mut arr = [0u8; KEY_LEN];
        arr.copy_from_slice(&decoded);
        let mut decoded = decoded;
        decoded.zeroize();
        Ok(Self(arr))
    }

    /// Loads the key from `config.encryption_key` or `config.encryption_key_file`.
    pub fn from_config(config: &AppConfig) -> Result<Option<Self>, CryptoError> {
        if config.encryption_key.is_some() && config.encryption_key_file.is_some() {
            return Err(CryptoError::InvalidKey(
                "encryption_key and encryption_key_file cannot both be set".into(),
            ));
        }
        if let Some(raw) = &config.encryption_key {
            return Self::parse(raw).map(Some);
        }
        if let Some(path) = &config.encryption_key_file {
            warn_if_permissive_keyfile(Path::new(path));
            let contents = std::fs::read_to_string(path).map_err(|e| {
                CryptoError::InvalidKey(format!("cannot read encryption key file {path}: {e}"))
            })?;
            return Self::parse(&contents).map(Some);
        }
        Ok(None)
    }

    pub fn as_bytes(&self) -> &[u8; KEY_LEN] {
        &self.0
    }

    /// Verification token stored in SQLite `settings` on first enablement.
    pub fn kek_check(&self) -> [u8; 32] {
        *blake3::keyed_hash(&self.0, KEK_CHECK_CONTEXT).as_bytes()
    }

    fn cipher(&self) -> XChaCha20Poly1305 {
        XChaCha20Poly1305::new(Key::from_slice(&self.0))
    }
}

fn decode_hex(s: &str) -> Option<Vec<u8>> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok())
        .collect()
}

#[cfg(unix)]
fn warn_if_permissive_keyfile(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    if let Ok(meta) = std::fs::metadata(path) {
        let mode = meta.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            tracing::warn!(
                path = %path.display(),
                mode = format!("{mode:o}"),
                "Encryption key file permissions are looser than 0600"
            );
        }
    }
}

#[cfg(not(unix))]
fn warn_if_permissive_keyfile(_path: &Path) {}

/// Fixed 112-byte `RFENC1` header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileEnvelopeHeader {
    pub version: u8,
    pub cipher: u8,
    pub chunk_size: u32,
    pub flags: u16,
    pub file_id: [u8; 16],
    pub plaintext_size: u64,
    pub wrapped_dek_nonce: [u8; NONCE_LEN],
    pub wrapped_dek_ct: [u8; WRAPPED_DEK_LEN],
}

impl FileEnvelopeHeader {
    pub fn new(
        file_id: [u8; 16],
        plaintext_size: u64,
        wrapped_dek_nonce: [u8; NONCE_LEN],
        wrapped_dek_ct: [u8; WRAPPED_DEK_LEN],
    ) -> Self {
        Self {
            version: ENVELOPE_VERSION,
            cipher: ENVELOPE_CIPHER_XCHACHA20_POLY1305,
            chunk_size: CHUNK_SIZE as u32,
            flags: 0,
            file_id,
            plaintext_size,
            wrapped_dek_nonce,
            wrapped_dek_ct,
        }
    }

    /// Parses and validates a full 112-byte header.
    pub fn parse(bytes: &[u8; HEADER_LEN]) -> Result<Self, CryptoError> {
        if bytes[0..8] != MAGIC {
            return Err(CryptoError::InvalidHeader("bad magic".into()));
        }
        let version = bytes[8];
        if version != ENVELOPE_VERSION {
            return Err(CryptoError::InvalidHeader(format!(
                "unsupported version {version}"
            )));
        }
        let cipher = bytes[9];
        if cipher != ENVELOPE_CIPHER_XCHACHA20_POLY1305 {
            return Err(CryptoError::InvalidHeader(format!(
                "unsupported cipher {cipher}"
            )));
        }
        let chunk_size = u32::from_le_bytes(bytes[10..14].try_into().expect("4 bytes"));
        if chunk_size as usize != CHUNK_SIZE {
            return Err(CryptoError::InvalidHeader(format!(
                "unsupported chunk size {chunk_size}"
            )));
        }
        let flags = u16::from_le_bytes(bytes[14..16].try_into().expect("2 bytes"));
        if flags != 0 {
            return Err(CryptoError::InvalidHeader(format!(
                "unsupported flags {flags:#x}"
            )));
        }
        let mut file_id = [0u8; 16];
        file_id.copy_from_slice(&bytes[16..32]);
        let plaintext_size = u64::from_le_bytes(bytes[32..40].try_into().expect("8 bytes"));
        let mut wrapped_dek_nonce = [0u8; NONCE_LEN];
        wrapped_dek_nonce.copy_from_slice(&bytes[40..64]);
        let mut wrapped_dek_ct = [0u8; WRAPPED_DEK_LEN];
        wrapped_dek_ct.copy_from_slice(&bytes[64..112]);

        Ok(Self {
            version,
            cipher,
            chunk_size,
            flags,
            file_id,
            plaintext_size,
            wrapped_dek_nonce,
            wrapped_dek_ct,
        })
    }

    pub fn to_bytes(&self) -> [u8; HEADER_LEN] {
        let mut out = [0u8; HEADER_LEN];
        out[0..8].copy_from_slice(&MAGIC);
        out[8] = self.version;
        out[9] = self.cipher;
        out[10..14].copy_from_slice(&self.chunk_size.to_le_bytes());
        out[14..16].copy_from_slice(&self.flags.to_le_bytes());
        out[16..32].copy_from_slice(&self.file_id);
        out[32..40].copy_from_slice(&self.plaintext_size.to_le_bytes());
        out[40..64].copy_from_slice(&self.wrapped_dek_nonce);
        out[64..112].copy_from_slice(&self.wrapped_dek_ct);
        out
    }

    /// Bytes `0..40`, authenticated as AAD when wrapping/unwrapping the DEK.
    pub fn aad(&self) -> [u8; HEADER_AAD_LEN] {
        let bytes = self.to_bytes();
        let mut aad = [0u8; HEADER_AAD_LEN];
        aad.copy_from_slice(&bytes[..HEADER_AAD_LEN]);
        aad
    }
}

/// Expected on-disk size of an encrypted file with `plaintext_size` bytes.
pub fn expected_encrypted_len(plaintext_size: u64) -> u64 {
    if plaintext_size == 0 {
        return HEADER_LEN as u64;
    }
    let chunk_size = CHUNK_SIZE as u64;
    let num_chunks = plaintext_size.div_ceil(chunk_size);
    HEADER_LEN as u64 + plaintext_size + num_chunks * TAG_LEN as u64
}

fn validate_file_len(header: &FileEnvelopeHeader, actual: u64) -> Result<(), CryptoError> {
    let expected = expected_encrypted_len(header.plaintext_size);
    if actual != expected {
        return Err(CryptoError::LengthMismatch { expected, actual });
    }
    Ok(())
}

/// Wraps a 32-byte DEK under `master_key` with XChaCha20-Poly1305.
/// `aad` must be the header bytes `0..40`.
pub fn wrap_dek(
    master_key: &MasterKey,
    dek: &[u8; DEK_LEN],
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
) -> Result<[u8; WRAPPED_DEK_LEN], CryptoError> {
    let cipher = master_key.cipher();
    let ct = cipher
        .encrypt(
            XNonce::from_slice(nonce),
            Payload {
                msg: dek.as_slice(),
                aad,
            },
        )
        .map_err(|_| CryptoError::AuthenticationFailed("failed to wrap DEK".into()))?;
    let arr: [u8; WRAPPED_DEK_LEN] = ct
        .try_into()
        .map_err(|_| CryptoError::AuthenticationFailed("unexpected wrapped DEK length".into()))?;
    Ok(arr)
}

/// Unwraps a 32-byte DEK; `aad` must be the header bytes `0..40`.
pub fn unwrap_dek(
    master_key: &MasterKey,
    nonce: &[u8; NONCE_LEN],
    wrapped: &[u8; WRAPPED_DEK_LEN],
    aad: &[u8],
) -> Result<Zeroizing<[u8; DEK_LEN]>, CryptoError> {
    let cipher = master_key.cipher();
    let mut pt = cipher
        .decrypt(
            XNonce::from_slice(nonce),
            Payload {
                msg: wrapped.as_slice(),
                aad,
            },
        )
        .map_err(|_| CryptoError::AuthenticationFailed("failed to unwrap DEK".into()))?;
    if pt.len() != DEK_LEN {
        pt.zeroize();
        return Err(CryptoError::AuthenticationFailed(
            "unwrapped DEK has wrong length".into(),
        ));
    }
    let mut arr = [0u8; DEK_LEN];
    arr.copy_from_slice(&pt);
    pt.zeroize();
    Ok(Zeroizing::new(arr))
}

fn random_bytes<const N: usize>() -> [u8; N] {
    let mut out = [0u8; N];
    OsRng.fill_bytes(&mut out);
    out
}

fn chunk_nonce(chunk_index: u64, is_last: bool) -> [u8; NONCE_LEN] {
    let mut nonce = [0u8; NONCE_LEN];
    nonce[..8].copy_from_slice(&chunk_index.to_le_bytes());
    nonce[8] = u8::from(is_last);
    nonce
}

fn chunk_aad(file_id: &[u8; 16], chunk_index: u64, is_last: bool) -> [u8; 25] {
    let mut aad = [0u8; 25];
    aad[..16].copy_from_slice(file_id);
    aad[16..24].copy_from_slice(&chunk_index.to_le_bytes());
    aad[24] = u8::from(is_last);
    aad
}

fn encrypt_chunk(
    dek: &[u8; DEK_LEN],
    file_id: &[u8; 16],
    chunk_index: u64,
    is_last: bool,
    plaintext: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let cipher = XChaCha20Poly1305::new(Key::from_slice(dek));
    cipher
        .encrypt(
            XNonce::from_slice(&chunk_nonce(chunk_index, is_last)),
            Payload {
                msg: plaintext,
                aad: &chunk_aad(file_id, chunk_index, is_last),
            },
        )
        .map_err(|_| CryptoError::AuthenticationFailed("failed to encrypt chunk".into()))
}

fn decrypt_chunk(
    dek: &[u8; DEK_LEN],
    file_id: &[u8; 16],
    chunk_index: u64,
    is_last: bool,
    ciphertext: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let cipher = XChaCha20Poly1305::new(Key::from_slice(dek));
    cipher
        .decrypt(
            XNonce::from_slice(&chunk_nonce(chunk_index, is_last)),
            Payload {
                msg: ciphertext,
                aad: &chunk_aad(file_id, chunk_index, is_last),
            },
        )
        .map_err(|_| {
            CryptoError::AuthenticationFailed(format!("chunk {chunk_index} failed authentication"))
        })
}

fn build_header(
    master_key: &MasterKey,
    file_id: [u8; 16],
    plaintext_size: u64,
    dek: &[u8; DEK_LEN],
) -> Result<FileEnvelopeHeader, CryptoError> {
    let nonce: [u8; NONCE_LEN] = random_bytes();
    let mut header =
        FileEnvelopeHeader::new(file_id, plaintext_size, nonce, [0u8; WRAPPED_DEK_LEN]);
    let aad = header.aad();
    header.wrapped_dek_ct = wrap_dek(master_key, dek, &nonce, &aad)?;
    Ok(header)
}

/// Encrypts a plaintext buffer into a complete `RFENC1` file image.
pub fn encrypt_bytes(master_key: &MasterKey, plaintext: &[u8]) -> Result<Vec<u8>, CryptoError> {
    let file_id: [u8; 16] = random_bytes();
    let dek = Zeroizing::new(random_bytes::<DEK_LEN>());
    let plaintext_size = plaintext.len() as u64;
    let header = build_header(master_key, file_id, plaintext_size, &dek)?;

    let mut out = Vec::with_capacity(expected_encrypted_len(plaintext_size) as usize);
    out.extend_from_slice(&header.to_bytes());
    if !plaintext.is_empty() {
        let num_chunks = plaintext.chunks(CHUNK_SIZE).len();
        for (i, chunk) in plaintext.chunks(CHUNK_SIZE).enumerate() {
            let ct = encrypt_chunk(&dek, &file_id, i as u64, i + 1 == num_chunks, chunk)?;
            out.extend_from_slice(&ct);
        }
    }
    Ok(out)
}

fn parse_header_slice(data: &[u8]) -> Result<FileEnvelopeHeader, CryptoError> {
    if data.len() < HEADER_LEN {
        return Err(CryptoError::InvalidHeader("truncated header".into()));
    }
    let bytes: &[u8; HEADER_LEN] = data[..HEADER_LEN]
        .try_into()
        .expect("slice has HEADER_LEN bytes");
    FileEnvelopeHeader::parse(bytes)
}

/// Decrypts a complete `RFENC1` file image back to plaintext.
pub fn decrypt_bytes(master_key: &MasterKey, data: &[u8]) -> Result<Vec<u8>, CryptoError> {
    let header = parse_header_slice(data)?;
    validate_file_len(&header, data.len() as u64)?;
    let aad = header.aad();
    let dek = unwrap_dek(
        master_key,
        &header.wrapped_dek_nonce,
        &header.wrapped_dek_ct,
        &aad,
    )?;

    let plaintext_size = header.plaintext_size;
    if plaintext_size == 0 {
        return Ok(Vec::new());
    }

    let chunk_size = CHUNK_SIZE as u64;
    let num_chunks = plaintext_size.div_ceil(chunk_size);
    let mut out = Vec::with_capacity(plaintext_size as usize);
    let mut offset = HEADER_LEN;
    for idx in 0..num_chunks {
        let is_last = idx + 1 == num_chunks;
        let chunk_plain_len = if is_last {
            plaintext_size - idx * chunk_size
        } else {
            chunk_size
        };
        let ct_len = chunk_plain_len as usize + TAG_LEN;
        let end = offset + ct_len;
        let ct = data.get(offset..end).ok_or(CryptoError::LengthMismatch {
            expected: expected_encrypted_len(plaintext_size),
            actual: data.len() as u64,
        })?;
        let pt = decrypt_chunk(&dek, &header.file_id, idx, is_last, ct)?;
        out.extend_from_slice(&pt);
        offset = end;
    }
    if out.len() as u64 != plaintext_size {
        return Err(CryptoError::AuthenticationFailed(
            "decrypted length does not match header".into(),
        ));
    }
    Ok(out)
}

/// Returns whether a path starts with the `RFENC1` magic bytes.
pub fn is_encrypted_file(path: &Path) -> std::io::Result<bool> {
    let mut file = std::fs::File::open(path)?;
    let mut magic = [0u8; MAGIC.len()];
    let mut read = 0;
    while read < magic.len() {
        let n = file.read(&mut magic[read..])?;
        if n == 0 {
            break;
        }
        read += n;
    }
    Ok(read == magic.len() && magic == MAGIC)
}

fn read_plaintext_len(path: &Path, meta: &std::fs::Metadata) -> std::io::Result<u64> {
    if meta.len() < MAGIC.len() as u64 {
        return Ok(meta.len());
    }
    let mut file = std::fs::File::open(path)?;
    let mut header = [0u8; HEADER_LEN];
    let magic_len = MAGIC.len();
    file.read_exact(&mut header[..magic_len])?;
    if header[..magic_len] != MAGIC {
        return Ok(meta.len());
    }
    if let Err(e) = file.read_exact(&mut header[magic_len..]) {
        if e.kind() == std::io::ErrorKind::UnexpectedEof {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "truncated RFENC1 header",
            ));
        }
        return Err(e);
    }
    let parsed = FileEnvelopeHeader::parse(&header)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string()))?;
    Ok(parsed.plaintext_size)
}

/// Plaintext size of a file: `meta.len()` for plaintext files, or the header
/// `plaintext_size` for `RFENC1` files.
pub fn plaintext_len(path: &Path, meta: &std::fs::Metadata) -> std::io::Result<u64> {
    read_plaintext_len(path, meta)
}

/// Sync variant for `spawn_blocking` walkers.
pub fn plaintext_len_blocking(path: &Path, meta: &std::fs::Metadata) -> std::io::Result<u64> {
    read_plaintext_len(path, meta)
}

/// Streaming `RFENC1` writer. Chunks are encrypted as they fill; the final
/// header (with `plaintext_size` authenticated as AAD) is written on `finish`.
pub struct EncryptedFileWriter {
    file: std::fs::File,
    master_key: MasterKey,
    dek: Zeroizing<[u8; DEK_LEN]>,
    file_id: [u8; 16],
    buffer: Vec<u8>,
    chunk_index: u64,
    plaintext_size: u64,
}

impl Drop for EncryptedFileWriter {
    fn drop(&mut self) {
        self.buffer.zeroize();
    }
}

impl EncryptedFileWriter {
    /// Creates (or truncates) `path` and writes a placeholder header.
    pub fn create(path: impl AsRef<Path>, master_key: &MasterKey) -> Result<Self, CryptoError> {
        let mut file = std::fs::File::create(path)?;
        file.write_all(&[0u8; HEADER_LEN])?;
        Ok(Self {
            file,
            master_key: master_key.clone(),
            dek: Zeroizing::new(random_bytes::<DEK_LEN>()),
            file_id: random_bytes(),
            buffer: Vec::with_capacity(CHUNK_SIZE),
            chunk_index: 0,
            plaintext_size: 0,
        })
    }

    fn flush_chunk(&mut self, is_last: bool) -> Result<(), CryptoError> {
        let ct = encrypt_chunk(
            &self.dek,
            &self.file_id,
            self.chunk_index,
            is_last,
            &self.buffer,
        )?;
        self.file.write_all(&ct)?;
        self.plaintext_size += self.buffer.len() as u64;
        self.chunk_index += 1;
        self.buffer.zeroize();
        self.buffer.clear();
        Ok(())
    }

    /// Buffers plaintext, flushing encrypted full chunks as more data arrives.
    pub fn write_all(&mut self, mut data: &[u8]) -> Result<(), CryptoError> {
        while !data.is_empty() {
            if self.buffer.len() == CHUNK_SIZE {
                self.flush_chunk(false)?;
            }
            let space = CHUNK_SIZE - self.buffer.len();
            let take = space.min(data.len());
            self.buffer.extend_from_slice(&data[..take]);
            data = &data[take..];
        }
        Ok(())
    }

    /// Flushes the final chunk, writes the authenticated header, and flushes
    /// the file. The caller renames the temp path into place.
    pub fn finish(mut self) -> Result<(), CryptoError> {
        if !self.buffer.is_empty() {
            self.flush_chunk(true)?;
        }
        let header = build_header(
            &self.master_key,
            self.file_id,
            self.plaintext_size,
            &self.dek,
        )?;
        self.file.seek(SeekFrom::Start(0))?;
        self.file.write_all(&header.to_bytes())?;
        self.file.flush()?;
        Ok(())
    }
}

/// Random per-file identifier, exposed for callers that pre-compute headers
/// (e.g. resumable uploads).
pub fn random_file_id() -> [u8; 16] {
    random_bytes()
}

/// Random 32-byte data encryption key.
pub fn random_dek() -> Zeroizing<[u8; DEK_LEN]> {
    Zeroizing::new(random_bytes())
}

/// Writes `plaintext` to `path` as an `RFENC1` file (truncates existing).
pub fn write_encrypted_file(
    path: impl AsRef<Path>,
    master_key: &MasterKey,
    plaintext: &[u8],
) -> Result<(), CryptoError> {
    let mut writer = EncryptedFileWriter::create(path, master_key)?;
    writer.write_all(plaintext)?;
    writer.finish()
}

// ── Resumable-upload (TUS) staging helpers ───────────────────────────────────

/// Last byte of a tail-buffer nonce; distinct from chunk nonces (whose bytes
/// after index 9 are zero).
pub const TAIL_NONCE_DOMAIN: u8 = 0x01;
const TAIL_NONCE_PREFIX_LEN: usize = NONCE_LEN - 1;
const TAIL_AAD_SUFFIX: &[u8] = b"RFENC1-TAIL-V1";

/// Builds a placeholder staging header (`plaintext_size = 0`) and a fresh DEK
/// wrapped under `master_key` with header bytes `0..40` as AAD.
pub fn create_staging_header(
    master_key: &MasterKey,
) -> Result<(FileEnvelopeHeader, Zeroizing<[u8; DEK_LEN]>), CryptoError> {
    let file_id: [u8; 16] = random_bytes();
    let dek = Zeroizing::new(random_bytes::<DEK_LEN>());
    let header = build_header(master_key, file_id, 0, &dek)?;
    Ok((header, dek))
}

/// Unwraps the per-upload DEK from a staging header using bytes `0..40` as AAD.
pub fn unwrap_header_dek(
    master_key: &MasterKey,
    header: &FileEnvelopeHeader,
) -> Result<Zeroizing<[u8; DEK_LEN]>, CryptoError> {
    let aad = header.aad();
    unwrap_dek(
        master_key,
        &header.wrapped_dek_nonce,
        &header.wrapped_dek_ct,
        &aad,
    )
}

/// Re-wraps `dek` for a completed upload: writes the final `plaintext_size`
/// and authenticates the final header bytes `0..40` as AAD.
pub fn finalize_header(
    master_key: &MasterKey,
    header: &FileEnvelopeHeader,
    dek: &[u8; DEK_LEN],
    plaintext_size: u64,
) -> Result<FileEnvelopeHeader, CryptoError> {
    build_header(master_key, header.file_id, plaintext_size, dek)
}

/// Encrypts one chunk with a caller-supplied DEK (for resumable staging).
pub fn encrypt_chunk_with_dek(
    dek: &[u8; DEK_LEN],
    file_id: &[u8; 16],
    chunk_index: u64,
    is_last: bool,
    plaintext: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    encrypt_chunk(dek, file_id, chunk_index, is_last, plaintext)
}

fn tail_aad(file_id: &[u8; 16]) -> [u8; 16 + TAIL_AAD_SUFFIX.len()] {
    let mut aad = [0u8; 16 + TAIL_AAD_SUFFIX.len()];
    aad[..16].copy_from_slice(file_id);
    aad[16..].copy_from_slice(TAIL_AAD_SUFFIX);
    aad
}

/// Encrypts a TUS partial-chunk tail buffer. Record layout: 24-byte nonce
/// (random prefix, `nonce[23] = TAIL_NONCE_DOMAIN`) followed by ciphertext+tag.
pub fn encrypt_tail(
    dek: &[u8; DEK_LEN],
    file_id: &[u8; 16],
    plaintext: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let mut nonce = [0u8; NONCE_LEN];
    let prefix: [u8; TAIL_NONCE_PREFIX_LEN] = random_bytes();
    nonce[..TAIL_NONCE_PREFIX_LEN].copy_from_slice(&prefix);
    nonce[NONCE_LEN - 1] = TAIL_NONCE_DOMAIN;
    let cipher = XChaCha20Poly1305::new(Key::from_slice(dek));
    let ct = cipher
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: plaintext,
                aad: &tail_aad(file_id),
            },
        )
        .map_err(|_| CryptoError::AuthenticationFailed("failed to encrypt tail".into()))?;
    let mut out = Vec::with_capacity(NONCE_LEN + ct.len());
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ct);
    Ok(out)
}

/// Decrypts a tail record produced by [`encrypt_tail`].
pub fn decrypt_tail(
    dek: &[u8; DEK_LEN],
    file_id: &[u8; 16],
    record: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    if record.len() < NONCE_LEN + TAG_LEN {
        return Err(CryptoError::AuthenticationFailed(
            "tail record is too short".into(),
        ));
    }
    let nonce = &record[..NONCE_LEN];
    if nonce[NONCE_LEN - 1] != TAIL_NONCE_DOMAIN {
        return Err(CryptoError::AuthenticationFailed(
            "tail record has wrong nonce domain".into(),
        ));
    }
    let ct = &record[NONCE_LEN..];
    let cipher = XChaCha20Poly1305::new(Key::from_slice(dek));
    cipher
        .decrypt(
            XNonce::from_slice(nonce),
            Payload {
                msg: ct,
                aad: &tail_aad(file_id),
            },
        )
        .map_err(|_| CryptoError::AuthenticationFailed("tail failed authentication".into()))
}

/// Runtime encryption context attached to `AppState`.
#[derive(Default)]
pub struct StorageCrypto {
    enabled: bool,
    master_key: Option<MasterKey>,
}

impl fmt::Debug for StorageCrypto {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StorageCrypto")
            .field("enabled", &self.enabled)
            .field("has_key", &self.master_key.is_some())
            .finish()
    }
}

impl StorageCrypto {
    pub fn new(enabled: bool, master_key: Option<MasterKey>) -> Self {
        Self {
            enabled,
            master_key,
        }
    }

    pub fn disabled() -> Self {
        Self::default()
    }

    /// Validates config, loads the key, and verifies/initializes the KEK check
    /// token stored in SQLite `settings`.
    pub async fn initialize(
        pool: &deadpool_sqlite::Pool,
        config: &AppConfig,
    ) -> anyhow::Result<Arc<Self>> {
        if config.encryption_key.is_some() && config.encryption_key_file.is_some() {
            anyhow::bail!("encryption_key and encryption_key_file cannot both be set");
        }
        let master_key = MasterKey::from_config(config).map_err(|e| anyhow::anyhow!("{e}"))?;
        if config.encryption_enabled && master_key.is_none() {
            anyhow::bail!("encryption_enabled requires encryption_key or encryption_key_file");
        }
        if !config.encryption_enabled && master_key.is_some() {
            tracing::warn!(
                "Encryption is disabled but an encryption key is configured; existing RFENC1 files remain readable."
            );
        }
        let Some(master_key) = master_key else {
            return Ok(Arc::new(Self::disabled()));
        };

        let token = master_key.kek_check();
        match db::get_setting(pool, KEK_CHECK_SETTING).await? {
            Some(stored) => {
                if stored.as_slice() != token {
                    anyhow::bail!(
                        "encryption key does not match the key this data directory was initialized with (encryption_kek_check mismatch). \
                         If you restored a database snapshot taken before `rustydrive encryption rotate-key`, \
                         the snapshot carries an old encryption_kek_check token: restore a snapshot taken after the rotation, \
                         or re-run rotate-key from the snapshot's key to the current key."
                    );
                }
            }
            None => {
                if config.encryption_enabled {
                    db::set_setting(pool, KEK_CHECK_SETTING, &token).await?;
                    tracing::info!("Stored encryption_kek_check token for this data directory");
                }
            }
        }

        Ok(Arc::new(Self {
            enabled: config.encryption_enabled,
            master_key: Some(master_key),
        }))
    }

    pub fn enabled(&self) -> bool {
        self.enabled
    }

    pub fn master_key(&self) -> Option<&MasterKey> {
        self.master_key.as_ref()
    }

    pub fn has_key(&self) -> bool {
        self.master_key.is_some()
    }

    pub fn encrypt_bytes(&self, plaintext: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let key = self.master_key.as_ref().ok_or(CryptoError::Disabled)?;
        encrypt_bytes(key, plaintext)
    }

    pub fn decrypt_bytes(&self, data: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let key = self.master_key.as_ref().ok_or(CryptoError::MissingKey)?;
        decrypt_bytes(key, data)
    }

    /// Opens a decrypted stream over all or part of `path`.
    pub async fn open_decrypted_stream(
        &self,
        path: impl AsRef<Path>,
        range: Option<RangeInclusive<u64>>,
    ) -> Result<DecryptedRangeReader, CryptoError> {
        open_decrypted_stream(self, path, range).await
    }
}

type ChunkSender = tokio::sync::mpsc::Sender<Result<Vec<u8>, CryptoError>>;

/// Async plaintext stream over a file or an `RFENC1` file range.
pub struct DecryptedRangeReader {
    rx: tokio::sync::mpsc::Receiver<Result<Vec<u8>, CryptoError>>,
    current: Vec<u8>,
    pos: usize,
    done: bool,
}

impl AsyncRead for DecryptedRangeReader {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        loop {
            if self.pos < self.current.len() {
                let n = (self.current.len() - self.pos).min(buf.remaining());
                buf.put_slice(&self.current[self.pos..self.pos + n]);
                self.pos += n;
                return Poll::Ready(Ok(()));
            }
            if self.done {
                return Poll::Ready(Ok(()));
            }
            match self.rx.poll_recv(cx) {
                Poll::Ready(Some(Ok(data))) => {
                    self.current = data;
                    self.pos = 0;
                    if self.current.is_empty() {
                        continue;
                    }
                }
                Poll::Ready(Some(Err(e))) => {
                    self.done = true;
                    return Poll::Ready(Err(e.into()));
                }
                Poll::Ready(None) => {
                    self.done = true;
                    return Poll::Ready(Ok(()));
                }
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

const STREAM_CHANNEL_CAPACITY: usize = 4;

/// Opens a decrypted stream over a plaintext or `RFENC1` file. Plaintext
/// files pass through transparently. For encrypted files, the header and
/// exact file length are validated before the first byte is returned.
pub async fn open_decrypted_stream(
    crypto: &StorageCrypto,
    path: impl AsRef<Path>,
    range: Option<RangeInclusive<u64>>,
) -> Result<DecryptedRangeReader, CryptoError> {
    let mut file = tokio::fs::File::open(path.as_ref()).await?;
    let file_len = file.metadata().await?.len();

    if file_len < MAGIC.len() as u64 {
        return spawn_plain_reader(file, file_len, range);
    }

    let mut magic = [0u8; MAGIC.len()];
    file.read_exact(&mut magic).await?;
    if magic != MAGIC {
        return spawn_plain_reader(file, file_len, range);
    }

    let mut header_bytes = [0u8; HEADER_LEN];
    header_bytes[..MAGIC.len()].copy_from_slice(&magic);
    if let Err(e) = file.read_exact(&mut header_bytes[MAGIC.len()..]).await {
        if e.kind() == std::io::ErrorKind::UnexpectedEof {
            return Err(CryptoError::InvalidHeader("truncated header".into()));
        }
        return Err(CryptoError::Io(e));
    }
    let header = FileEnvelopeHeader::parse(&header_bytes)?;
    validate_file_len(&header, file_len)?;

    let master_key = crypto.master_key().ok_or(CryptoError::MissingKey)?;
    let aad = header.aad();
    let dek = unwrap_dek(
        master_key,
        &header.wrapped_dek_nonce,
        &header.wrapped_dek_ct,
        &aad,
    )?;

    let plaintext_size = header.plaintext_size;
    let (start, end_exclusive) = match range {
        None => (0u64, plaintext_size),
        Some(r) => {
            let start = *r.start();
            let end = *r.end();
            if plaintext_size == 0 || start > end || end >= plaintext_size {
                return Err(CryptoError::InvalidRange);
            }
            (start, end + 1)
        }
    };

    let (tx, rx) = tokio::sync::mpsc::channel(STREAM_CHANNEL_CAPACITY);
    if start < end_exclusive {
        let chunk_size = header.chunk_size as u64;
        let first_chunk = start / chunk_size;
        let offset = HEADER_LEN as u64 + first_chunk * (chunk_size + TAG_LEN as u64);
        file.seek(SeekFrom::Start(offset)).await?;
        let file_id = header.file_id;
        tokio::spawn(async move {
            if let Err(err) = produce_encrypted(
                file,
                dek,
                file_id,
                chunk_size,
                plaintext_size,
                first_chunk,
                start,
                end_exclusive,
                tx,
            )
            .await
            {
                tracing::debug!("encrypted stream producer ended with error: {err}");
            }
        });
    }

    Ok(DecryptedRangeReader {
        rx,
        current: Vec::new(),
        pos: 0,
        done: false,
    })
}

fn spawn_plain_reader(
    mut file: tokio::fs::File,
    file_len: u64,
    range: Option<RangeInclusive<u64>>,
) -> Result<DecryptedRangeReader, CryptoError> {
    let (start, len) = match range {
        None => (0u64, file_len),
        Some(r) => {
            let start = *r.start();
            let end = *r.end();
            if file_len == 0 || start > end || end >= file_len {
                return Err(CryptoError::InvalidRange);
            }
            (start, end - start + 1)
        }
    };
    let (tx, rx) = tokio::sync::mpsc::channel(STREAM_CHANNEL_CAPACITY);
    tokio::spawn(async move {
        if let Err(err) = produce_plain(&mut file, start, len, &tx).await {
            let _ = tx.send(Err(err)).await;
        }
    });
    Ok(DecryptedRangeReader {
        rx,
        current: Vec::new(),
        pos: 0,
        done: false,
    })
}

async fn produce_plain(
    file: &mut tokio::fs::File,
    start: u64,
    len: u64,
    tx: &ChunkSender,
) -> Result<(), CryptoError> {
    file.seek(SeekFrom::Start(start)).await?;
    let mut remaining = len;
    let mut buf = vec![0u8; CHUNK_SIZE];
    while remaining > 0 {
        let to_read = remaining.min(buf.len() as u64) as usize;
        let n = file.read(&mut buf[..to_read]).await?;
        if n == 0 {
            break;
        }
        if tx.send(Ok(buf[..n].to_vec())).await.is_err() {
            return Ok(());
        }
        remaining -= n as u64;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn produce_encrypted(
    mut file: tokio::fs::File,
    dek: Zeroizing<[u8; DEK_LEN]>,
    file_id: [u8; 16],
    chunk_size: u64,
    plaintext_size: u64,
    first_chunk: u64,
    start: u64,
    end_exclusive: u64,
    tx: ChunkSender,
) -> Result<(), CryptoError> {
    let num_chunks = plaintext_size.div_ceil(chunk_size);
    let mut idx = first_chunk;
    while idx < num_chunks {
        let chunk_plain_start = idx * chunk_size;
        if chunk_plain_start >= end_exclusive {
            break;
        }
        let is_last = idx + 1 == num_chunks;
        let chunk_plain_len = if is_last {
            plaintext_size - chunk_plain_start
        } else {
            chunk_size
        };
        let chunk_plain_end = chunk_plain_start + chunk_plain_len;
        if chunk_plain_end <= start {
            idx += 1;
            continue;
        }
        let ct_len = chunk_plain_len as usize + TAG_LEN;
        let mut ct = vec![0u8; ct_len];
        if let Err(e) = file.read_exact(&mut ct).await {
            let err = if e.kind() == std::io::ErrorKind::UnexpectedEof {
                CryptoError::AuthenticationFailed(format!("chunk {idx} is truncated"))
            } else {
                CryptoError::Io(e)
            };
            let _ = tx.send(Err(err)).await;
            return Ok(());
        }
        let pt = match decrypt_chunk(&dek, &file_id, idx, is_last, &ct) {
            Ok(pt) => pt,
            Err(e) => {
                let _ = tx.send(Err(e)).await;
                return Ok(());
            }
        };
        let a = start.saturating_sub(chunk_plain_start) as usize;
        let b = (end_exclusive.min(chunk_plain_end) - chunk_plain_start) as usize;
        if a < b && tx.send(Ok(pt[a..b].to_vec())).await.is_err() {
            return Ok(());
        }
        idx += 1;
    }
    Ok(())
}

/// Private (0700) temporary directory removed on drop. Used for ephemeral
/// plaintext inputs and outputs handed to external tools such as ffmpeg.
pub struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    pub fn new(prefix: &str) -> std::io::Result<Self> {
        let path =
            std::env::temp_dir().join(format!("{prefix}{}", uuid::Uuid::new_v4().as_hyphenated()));
        std::fs::create_dir(&path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700))?;
        }
        Ok(Self { path })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

/// Streams the plaintext of `source` (decrypted when `RFENC1`, passthrough
/// otherwise) into `dest_dir/file_name` with owner-only permissions.
pub fn decrypt_file_to_temp(
    master_key: Option<&MasterKey>,
    source: &Path,
    dest_dir: &Path,
    file_name: &str,
) -> Result<PathBuf, CryptoError> {
    let dest = dest_dir.join(file_name);
    let mut reader = open_decrypted_reader(master_key, source)?;
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts.open(&dest)?;
    std::io::copy(&mut reader, &mut file)?;
    file.sync_all()?;
    Ok(dest)
}

/// Synchronous decrypted file reader, for `spawn_blocking` callers such as
/// archive streaming, extraction, and directory copies. Plaintext files pass
/// through transparently; `RFENC1` files are validated on open and decrypted
/// chunk by chunk.
pub enum DecryptedReader {
    Plain(std::fs::File),
    Encrypted(EncryptedReadState),
}

pub struct EncryptedReadState {
    file: std::fs::File,
    dek: Zeroizing<[u8; DEK_LEN]>,
    file_id: [u8; 16],
    plaintext_size: u64,
    num_chunks: u64,
    next_chunk: u64,
    chunk_buf: Vec<u8>,
    pos: usize,
}

/// Opens a blocking decrypted reader over a plaintext or `RFENC1` file.
pub fn open_decrypted_reader(
    master_key: Option<&MasterKey>,
    path: impl AsRef<Path>,
) -> Result<DecryptedReader, CryptoError> {
    let path = path.as_ref();
    let mut file = std::fs::File::open(path)?;
    let file_len = file.metadata()?.len();
    if file_len < MAGIC.len() as u64 {
        file.seek(SeekFrom::Start(0))?;
        return Ok(DecryptedReader::Plain(file));
    }
    let mut header_bytes = [0u8; HEADER_LEN];
    file.read_exact(&mut header_bytes[..MAGIC.len()])?;
    if header_bytes[..MAGIC.len()] != MAGIC {
        file.seek(SeekFrom::Start(0))?;
        return Ok(DecryptedReader::Plain(file));
    }
    if let Err(e) = file.read_exact(&mut header_bytes[MAGIC.len()..]) {
        if e.kind() == std::io::ErrorKind::UnexpectedEof {
            return Err(CryptoError::InvalidHeader("truncated header".into()));
        }
        return Err(CryptoError::Io(e));
    }
    let header = FileEnvelopeHeader::parse(&header_bytes)?;
    validate_file_len(&header, file_len)?;
    let key = master_key.ok_or(CryptoError::MissingKey)?;
    let aad = header.aad();
    let dek = unwrap_dek(key, &header.wrapped_dek_nonce, &header.wrapped_dek_ct, &aad)?;
    let num_chunks = if header.plaintext_size == 0 {
        0
    } else {
        header.plaintext_size.div_ceil(CHUNK_SIZE as u64)
    };
    Ok(DecryptedReader::Encrypted(EncryptedReadState {
        file,
        dek,
        file_id: header.file_id,
        plaintext_size: header.plaintext_size,
        num_chunks,
        next_chunk: 0,
        chunk_buf: Vec::new(),
        pos: 0,
    }))
}

impl std::io::Read for DecryptedReader {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self {
            Self::Plain(file) => file.read(buf),
            Self::Encrypted(state) => {
                if buf.is_empty() {
                    return Ok(0);
                }
                loop {
                    if state.pos < state.chunk_buf.len() {
                        let n = (state.chunk_buf.len() - state.pos).min(buf.len());
                        buf[..n].copy_from_slice(&state.chunk_buf[state.pos..state.pos + n]);
                        state.pos += n;
                        return Ok(n);
                    }
                    if state.next_chunk >= state.num_chunks {
                        return Ok(0);
                    }
                    let idx = state.next_chunk;
                    let is_last = idx + 1 == state.num_chunks;
                    let chunk_plain_start = idx * CHUNK_SIZE as u64;
                    let chunk_plain_len = if is_last {
                        state.plaintext_size - chunk_plain_start
                    } else {
                        CHUNK_SIZE as u64
                    };
                    let mut ct = vec![0u8; chunk_plain_len as usize + TAG_LEN];
                    if let Err(e) = state.file.read_exact(&mut ct) {
                        return Err(if e.kind() == std::io::ErrorKind::UnexpectedEof {
                            std::io::Error::new(
                                std::io::ErrorKind::InvalidData,
                                format!("chunk {idx} is truncated"),
                            )
                        } else {
                            e
                        });
                    }
                    let pt = decrypt_chunk(&state.dek, &state.file_id, idx, is_last, &ct).map_err(
                        |e| std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string()),
                    )?;
                    state.chunk_buf = pt;
                    state.pos = 0;
                    state.next_chunk += 1;
                }
            }
        }
    }
}
