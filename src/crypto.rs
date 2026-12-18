//! Secret storage: master key, AEAD sealing of upstream API keys, admin
//! password tags and the JWT signing key.
//!
//! Built on the vendored `llm_auth` crate:
//!   * `mac::seal` / `mac::open` — ChaCha20-Poly1305 (encrypt + authenticate)
//!   * `mac::Mac` — keyed HMAC-SHA256 tag for the admin password (a stolen DB
//!     cannot be attacked offline without the master key)
//!   * `jwt` — HS512 session tokens
//!
//! The master key comes from `AGNES_PROXY_MASTER_KEY` (64 hex chars) or from
//! `<data_dir>/master.key`, generated on first start.

use llm_auth::mac::{self, Mac};
use sha2::{Digest, Sha256};
use std::path::Path;

pub struct Crypto {
    master: [u8; 32],
    pw_mac: Mac,
    jwt_secret: [u8; 32],
}

impl Crypto {
    pub fn load(data_dir: &str) -> Result<Self, String> {
        let master = match std::env::var("AGNES_PROXY_MASTER_KEY") {
            Ok(v) => parse_hex32(v.trim()).ok_or("AGNES_PROXY_MASTER_KEY must be 64 hex chars")?,
            Err(_) => {
                std::fs::create_dir_all(data_dir)
                    .map_err(|e| format!("create data dir {data_dir}: {e}"))?;
                let path = format!("{data_dir}/master.key");
                if Path::new(&path).exists() {
                    let text =
                        std::fs::read_to_string(&path).map_err(|e| format!("read {path}: {e}"))?;
                    parse_hex32(text.trim())
                        .ok_or_else(|| format!("{path} must be 64 hex chars"))?
                } else {
                    let k: [u8; 32] = rand::random();
                    std::fs::write(&path, hex::encode(k))
                        .map_err(|e| format!("write {path}: {e}"))?;
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::PermissionsExt;
                        let _ =
                            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
                    }
                    eprintln!(
                        "[crypto] generated master key at {path} (back it up; losing it loses all stored keys)"
                    );
                    k
                }
            }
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
    pub fn seal(&self, plaintext: &str) -> Result<String, String> {
        mac::seal(&self.master, plaintext.as_bytes())
            .map(hex::encode)
            .map_err(|e| e.to_string())
    }

    /// Decrypt a blob produced by [`seal`].
    pub fn open(&self, blob_hex: &str) -> Result<String, String> {
        let blob = hex::decode(blob_hex).map_err(|e| format!("bad blob: {e}"))?;
        let bytes = mac::open(&self.master, &blob).map_err(|e| e.to_string())?;
        String::from_utf8(bytes).map_err(|e| format!("bad plaintext: {e}"))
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

fn parse_hex32(s: &str) -> Option<[u8; 32]> {
    let v = hex::decode(s).ok()?;
    v.try_into().ok()
}
