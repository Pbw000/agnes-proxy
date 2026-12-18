//! Secret storage: the master key, AEAD sealing of upstream API keys, the
//! admin password tag and the session-signing key.
//!
//! Built on the vendored `llm_auth` crate:
//! * `mac::seal` / `mac::open` — ChaCha20-Poly1305 (encrypt + authenticate);
//! * `mac::Mac` — keyed HMAC-SHA256 tag for the admin password, so a stolen
//!   database cannot be attacked offline without the master key;
//! * `jwt` — HS512 session tokens.
//!
//! The master key comes from `AGNES_PROXY_MASTER_KEY` (64 hex) or from
//! `<data_dir>/master.key`, generated on first start with mode `0600`.

use llm_auth::mac::{self, Mac, SealError};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};

pub struct Crypto {
    master: [u8; 32],
    pw_mac: Mac,
    jwt_secret: [u8; 32],
}

#[derive(Debug, thiserror::Error)]
pub enum CryptoError {
    #[error("AGNES_PROXY_MASTER_KEY must be 64 hex characters")]
    BadEnvKey,
    #[error("master key file {path} must contain 64 hex characters")]
    BadKeyFile { path: PathBuf },
    #[error("create data directory {path}")]
    CreateDir {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("read master key {path}")]
    ReadKey {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("write master key {path}")]
    WriteKey {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("seal upstream key")]
    Seal(#[source] SealError),
    #[error("open upstream key")]
    Open(#[source] SealError),
    #[error("sealed key is not valid hex")]
    BadBlob,
    #[error("sealed key is not UTF-8")]
    BadPlaintext,
}

impl Crypto {
    pub fn load(data_dir: &Path) -> Result<Self, CryptoError> {
        let master = match std::env::var("AGNES_PROXY_MASTER_KEY") {
            Ok(v) => parse_hex32(v.trim()).ok_or(CryptoError::BadEnvKey)?,
            Err(_) => load_or_create_master(data_dir)?,
        };

        let mut h = Sha256::new();
        h.update(master);
        h.update(b"jwt-session");
        let jwt_secret: [u8; 32] = h.finalize().into();

        Ok(Self {
            master,
            pw_mac: Mac::new(&master).derive("admin-password"),
            jwt_secret,
        })
    }

    /// Encrypt a secret to a hex blob.
    pub fn seal(&self, plaintext: &str) -> Result<String, CryptoError> {
        mac::seal(&self.master, plaintext.as_bytes())
            .map(hex::encode)
            .map_err(CryptoError::Seal)
    }

    /// Decrypt a blob produced by [`seal`](Self::seal).
    pub fn open(&self, blob_hex: &str) -> Result<String, CryptoError> {
        let blob = hex::decode(blob_hex).map_err(|_| CryptoError::BadBlob)?;
        let bytes = mac::open(&self.master, &blob).map_err(CryptoError::Open)?;
        String::from_utf8(bytes).map_err(|_| CryptoError::BadPlaintext)
    }

    pub fn admin_tag(&self, password: &str) -> String {
        hex::encode(self.pw_mac.sign(password.as_bytes()).as_bytes())
    }

    pub fn verify_admin(&self, password: &str, tag_hex: &str) -> bool {
        match hex::decode(tag_hex) {
            Ok(tag) => self.pw_mac.verify(password.as_bytes(), &tag).is_ok(),
            Err(_) => false,
        }
    }

    pub fn jwt_secret(&self) -> &[u8] {
        &self.jwt_secret
    }
}

fn load_or_create_master(data_dir: &Path) -> Result<[u8; 32], CryptoError> {
    std::fs::create_dir_all(data_dir).map_err(|source| CryptoError::CreateDir {
        path: data_dir.to_path_buf(),
        source,
    })?;
    let path = data_dir.join("master.key");
    if path.exists() {
        let text = std::fs::read_to_string(&path).map_err(|source| CryptoError::ReadKey {
            path: path.clone(),
            source,
        })?;
        return parse_hex32(text.trim()).ok_or(CryptoError::BadKeyFile { path });
    }
    let key: [u8; 32] = rand::random();
    std::fs::write(&path, hex::encode(key)).map_err(|source| CryptoError::WriteKey {
        path: path.clone(),
        source,
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
    }
    eprintln!(
        "[crypto] generated master key at {} (back it up)",
        path.display()
    );
    Ok(key)
}

fn parse_hex32(s: &str) -> Option<[u8; 32]> {
    hex::decode(s).ok()?.try_into().ok()
}
