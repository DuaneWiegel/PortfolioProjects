use std::fs;
use std::path::Path;

use argon2::{Algorithm, Argon2, Params, Version};
use telekilo_crypto::aead;
use zeroize::{Zeroize, Zeroizing};

use crate::{ClientError, Result};

pub const MAGIC: &[u8; 5] = b"TKLV1";
pub const SALT_LEN: usize = 16;
pub const NONCE_LEN: usize = 24;
pub const HEADER_LEN: usize = MAGIC.len() + SALT_LEN + NONCE_LEN;

#[derive(Clone)]
pub struct KdfParams {
    pub memory_kib: u32,
    pub iterations: u32,
    pub parallelism: u32,
}

impl Default for KdfParams {
    fn default() -> Self {
        Self {
            memory_kib: 19_456,
            iterations: 2,
            parallelism: 1,
        }
    }
}

impl KdfParams {
    pub fn fast_for_tests() -> Self {
        Self {
            memory_kib: 64,
            iterations: 1,
            parallelism: 1,
        }
    }
}

pub struct Vault {
    key: [u8; 32],
}

impl Drop for Vault {
    fn drop(&mut self) {
        self.key.zeroize();
    }
}

fn derive_key(passphrase: &str, salt: &[u8; SALT_LEN], params: &KdfParams) -> Result<[u8; 32]> {
    let argon_params = Params::new(
        params.memory_kib,
        params.iterations,
        params.parallelism,
        Some(32),
    )
    .map_err(|_| ClientError::Vault("invalid kdf params"))?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, argon_params);
    let mut key = [0u8; 32];
    argon
        .hash_password_into(passphrase.as_bytes(), salt, &mut key)
        .map_err(|_| ClientError::Vault("key derivation failed"))?;
    Ok(key)
}

impl Vault {
    pub fn seal_new(passphrase: &str, plaintext: &[u8], params: &KdfParams) -> Result<Vec<u8>> {
        let salt = telekilo_crypto::random_bytes::<SALT_LEN>();
        let key = derive_key(passphrase, &salt, params)?;
        let nonce = telekilo_crypto::random_bytes::<NONCE_LEN>();
        let mut ad = Vec::with_capacity(MAGIC.len() + SALT_LEN);
        ad.extend_from_slice(MAGIC);
        ad.extend_from_slice(&salt);
        let ct = aead::seal_with_nonce(&key, &nonce, &ad, plaintext)?;
        let mut out = Vec::with_capacity(HEADER_LEN + ct.len());
        out.extend_from_slice(MAGIC);
        out.extend_from_slice(&salt);
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&ct);
        Ok(out)
    }

    pub fn open(passphrase: &str, file: &[u8], params: &KdfParams) -> Result<Zeroizing<Vec<u8>>> {
        if file.len() < HEADER_LEN || &file[..5] != MAGIC {
            return Err(ClientError::Vault("not a telekilo vault"));
        }
        let mut salt = [0u8; SALT_LEN];
        salt.copy_from_slice(&file[5..5 + SALT_LEN]);
        let mut nonce = [0u8; NONCE_LEN];
        nonce.copy_from_slice(&file[5 + SALT_LEN..HEADER_LEN]);
        let mut ad = Vec::with_capacity(MAGIC.len() + SALT_LEN);
        ad.extend_from_slice(MAGIC);
        ad.extend_from_slice(&salt);
        let key = derive_key(passphrase, &salt, params)?;
        let plain = aead::open(&key, &ad, &file[HEADER_LEN..])?;
        Ok(Zeroizing::new(plain))
    }

    pub fn write(
        path: &Path,
        passphrase: &str,
        plaintext: &[u8],
        params: &KdfParams,
    ) -> Result<()> {
        let sealed = Self::seal_new(passphrase, plaintext, params)?;
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|e| ClientError::Io(e.to_string()))?;
        }
        let tmp = path.with_extension("tmp");
        fs::write(&tmp, &sealed).map_err(|e| ClientError::Io(e.to_string()))?;
        set_private(&tmp)?;
        fs::rename(&tmp, path).map_err(|e| ClientError::Io(e.to_string()))?;
        Ok(())
    }

    pub fn read(path: &Path, passphrase: &str, params: &KdfParams) -> Result<Zeroizing<Vec<u8>>> {
        let bytes = fs::read(path).map_err(|e| ClientError::Io(e.to_string()))?;
        Self::open(passphrase, &bytes, params)
    }
}

#[cfg(unix)]
fn set_private(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let mut perms = fs::metadata(path)
        .map_err(|e| ClientError::Io(e.to_string()))?
        .permissions();
    perms.set_mode(0o600);
    fs::set_permissions(path, perms).map_err(|e| ClientError::Io(e.to_string()))
}

#[cfg(not(unix))]
fn set_private(_path: &Path) -> Result<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vault_round_trip() {
        let params = KdfParams::fast_for_tests();
        let sealed = Vault::seal_new("correct horse", b"secret state", &params).unwrap();
        let plain = Vault::open("correct horse", &sealed, &params).unwrap();
        assert_eq!(&plain[..], b"secret state");
    }

    #[test]
    fn wrong_passphrase_fails() {
        let params = KdfParams::fast_for_tests();
        let sealed = Vault::seal_new("right", b"x", &params).unwrap();
        assert!(Vault::open("wrong", &sealed, &params).is_err());
    }

    #[test]
    fn tampered_vault_fails() {
        let params = KdfParams::fast_for_tests();
        let mut sealed = Vault::seal_new("pass", b"state", &params).unwrap();
        let last = sealed.len() - 1;
        sealed[last] ^= 0x01;
        assert!(Vault::open("pass", &sealed, &params).is_err());
        let mut bad_magic = sealed;
        bad_magic[0] = b'X';
        assert!(Vault::open("pass", &bad_magic, &params).is_err());
    }

    #[test]
    fn file_round_trip_sets_private_permissions() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.tkv");
        let params = KdfParams::fast_for_tests();
        Vault::write(&path, "pw", b"store", &params).unwrap();
        let read = Vault::read(&path, "pw", &params).unwrap();
        assert_eq!(&read[..], b"store");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
    }
}
