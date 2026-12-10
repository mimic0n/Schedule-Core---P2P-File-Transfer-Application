//! Local Ed25519 identity and SQLCipher DB key management with OS keyring
//! and Argon2id + XChaCha20-Poly1305 encrypted file fallback (SPEC §6.1, §9.4).

use std::collections::BTreeMap;
use std::fmt;
use std::path::{Path, PathBuf};

use argon2::Argon2;
use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use ed25519_dalek::{SigningKey, VerifyingKey};
use rand::Rng;
use shared::ids::{PeerId, short_peer_id};
use zeroize::Zeroizing;

use crate::error::IdentityError;

/// Default service namespace used in OS keyring entries.
pub const KEYRING_SERVICE: &str = "rustp2p-desktop";

/// Account key for the 32-byte Ed25519 identity secret seed.
pub const ACCOUNT_IDENTITY_SEED: &str = "identity_ed25519_seed";

/// Account key for the 32-byte SQLCipher database encryption key.
pub const ACCOUNT_DB_KEY: &str = "sqlcipher_db_key";

const KEYFILE_MAGIC: &[u8; 6] = b"RP2PK1";
const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 24;
const KEY_LEN: usize = 32;

/// Abstraction over OS keyring or encrypted fallback storage so unit tests
/// can inject an in-memory mock keyring cleanly.
pub trait SecretStore: Send + Sync {
    /// Retrieves a secret by `(service, account)`, returning `Ok(None)` if not present.
    fn get_secret(
        &self,
        service: &str,
        account: &str,
    ) -> Result<Option<Zeroizing<Vec<u8>>>, IdentityError>;

    /// Persists a secret under `(service, account)`.
    fn set_secret(&self, service: &str, account: &str, secret: &[u8]) -> Result<(), IdentityError>;

    /// Deletes a secret under `(service, account)` if present.
    fn delete_secret(&self, service: &str, account: &str) -> Result<(), IdentityError>;
}

/// OS-native keyring backend (Windows Credential Manager, macOS Keychain, Linux Secret Service).
#[derive(Debug, Default, Clone, Copy)]
pub struct OsKeyringStore;

impl SecretStore for OsKeyringStore {
    fn get_secret(
        &self,
        service: &str,
        account: &str,
    ) -> Result<Option<Zeroizing<Vec<u8>>>, IdentityError> {
        let entry = keyring::Entry::new(service, account)
            .map_err(|e| IdentityError::Keyring(e.to_string()))?;
        match entry.get_secret() {
            Ok(bytes) => Ok(Some(Zeroizing::new(bytes))),
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(e) => Err(IdentityError::Keyring(e.to_string())),
        }
    }

    fn set_secret(&self, service: &str, account: &str, secret: &[u8]) -> Result<(), IdentityError> {
        let entry = keyring::Entry::new(service, account)
            .map_err(|e| IdentityError::Keyring(e.to_string()))?;
        entry
            .set_secret(secret)
            .map_err(|e| IdentityError::Keyring(e.to_string()))
    }

    fn delete_secret(&self, service: &str, account: &str) -> Result<(), IdentityError> {
        let entry = keyring::Entry::new(service, account)
            .map_err(|e| IdentityError::Keyring(e.to_string()))?;
        match entry.delete_credential() {
            Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
            Err(e) => Err(IdentityError::Keyring(e.to_string())),
        }
    }
}

/// Passphrase-encrypted file fallback when OS keyring is unavailable (SPEC §9.4).
///
/// Format: `b"RP2PK1" || salt (16B) || nonce (24B) || XChaCha20-Poly1305(postcard(map))`.
/// Key derivation: Argon2id with random 16-byte salt per write.
pub struct EncryptedFileSecretStore {
    path: PathBuf,
    passphrase: Zeroizing<String>,
}

impl fmt::Debug for EncryptedFileSecretStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EncryptedFileSecretStore")
            .field("path", &self.path)
            .field("passphrase", &"[REDACTED]")
            .finish()
    }
}

impl EncryptedFileSecretStore {
    /// Creates a fallback encrypted file store at `path` protected by `passphrase`.
    #[must_use]
    pub fn new(path: impl Into<PathBuf>, passphrase: impl Into<String>) -> Self {
        tracing::warn!(
            "using encrypted file fallback secret store because OS keyring is unavailable"
        );
        Self {
            path: path.into(),
            passphrase: Zeroizing::new(passphrase.into()),
        }
    }

    fn read_map(&self) -> Result<BTreeMap<(String, String), Vec<u8>>, IdentityError> {
        if !self.path.exists() {
            return Ok(BTreeMap::new());
        }
        let raw = std::fs::read(&self.path)?;
        let header_len = KEYFILE_MAGIC.len() + SALT_LEN + NONCE_LEN;
        if raw.len() <= header_len || &raw[..KEYFILE_MAGIC.len()] != KEYFILE_MAGIC {
            return Err(IdentityError::InvalidKeyFileFormat);
        }

        let salt = &raw[KEYFILE_MAGIC.len()..KEYFILE_MAGIC.len() + SALT_LEN];
        let nonce_start = KEYFILE_MAGIC.len() + SALT_LEN;
        let nonce_bytes = &raw[nonce_start..header_len];
        let ciphertext = &raw[header_len..];

        let derived_key = derive_key_argon2id(self.passphrase.as_bytes(), salt)?;
        let cipher = XChaCha20Poly1305::new((&*derived_key).into());
        let nonce =
            XNonce::try_from(nonce_bytes).map_err(|_| IdentityError::InvalidKeyFileFormat)?;
        let plaintext = Zeroizing::new(
            cipher
                .decrypt(&nonce, ciphertext)
                .map_err(|_| IdentityError::DecryptionFailed)?,
        );

        postcard::from_bytes(&plaintext).map_err(|_| IdentityError::InvalidKeyFileFormat)
    }

    fn write_map(&self, map: &BTreeMap<(String, String), Vec<u8>>) -> Result<(), IdentityError> {
        let plaintext = Zeroizing::new(
            postcard::to_allocvec(map).map_err(|e| IdentityError::Crypto(e.to_string()))?,
        );

        let mut salt = [0u8; SALT_LEN];
        let mut nonce_bytes = [0u8; NONCE_LEN];
        let mut rng = rand::rng();
        rng.fill_bytes(&mut salt);
        rng.fill_bytes(&mut nonce_bytes);

        let derived_key = derive_key_argon2id(self.passphrase.as_bytes(), &salt)?;
        let cipher = XChaCha20Poly1305::new((&*derived_key).into());
        let nonce = XNonce::from(nonce_bytes);
        let ciphertext = cipher
            .encrypt(&nonce, plaintext.as_slice())
            .map_err(|e| IdentityError::Crypto(e.to_string()))?;

        let mut out =
            Vec::with_capacity(KEYFILE_MAGIC.len() + SALT_LEN + NONCE_LEN + ciphertext.len());
        out.extend_from_slice(KEYFILE_MAGIC);
        out.extend_from_slice(&salt);
        out.extend_from_slice(&nonce_bytes);
        out.extend_from_slice(&ciphertext);

        atomic_write(&self.path, &out)
    }
}

impl SecretStore for EncryptedFileSecretStore {
    fn get_secret(
        &self,
        service: &str,
        account: &str,
    ) -> Result<Option<Zeroizing<Vec<u8>>>, IdentityError> {
        let mut map = self.read_map()?;
        Ok(map
            .remove(&(service.to_owned(), account.to_owned()))
            .map(Zeroizing::new))
    }

    fn set_secret(&self, service: &str, account: &str, secret: &[u8]) -> Result<(), IdentityError> {
        let mut map = self.read_map()?;
        map.insert((service.to_owned(), account.to_owned()), secret.to_vec());
        self.write_map(&map)
    }

    fn delete_secret(&self, service: &str, account: &str) -> Result<(), IdentityError> {
        let mut map = self.read_map()?;
        if map
            .remove(&(service.to_owned(), account.to_owned()))
            .is_some()
        {
            self.write_map(&map)?;
        }
        Ok(())
    }
}

fn derive_key_argon2id(
    passphrase: &[u8],
    salt: &[u8],
) -> Result<Zeroizing<[u8; KEY_LEN]>, IdentityError> {
    let mut out = Zeroizing::new([0u8; KEY_LEN]);
    Argon2::default()
        .hash_password_into(passphrase, salt, out.as_mut())
        .map_err(|e| IdentityError::Crypto(e.to_string()))?;
    Ok(out)
}

fn atomic_write(path: &Path, data: &[u8]) -> Result<(), IdentityError> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let tmp_path = path.with_extension("tmp");
    std::fs::write(&tmp_path, data)?;
    std::fs::rename(&tmp_path, path)?;
    Ok(())
}

/// Local Ed25519 cryptographic identity.
///
/// The secret key is never logged (`Debug` redacts it) and is zeroized on drop.
pub struct LocalIdentity {
    signing_key: SigningKey,
}

impl fmt::Debug for LocalIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LocalIdentity")
            .field("peer_id_short", &short_peer_id(&self.peer_id()))
            .field("signing_key", &"[REDACTED]")
            .finish()
    }
}

impl LocalIdentity {
    /// Loads the Ed25519 identity from `store` under the default keyring service,
    /// or generates and persists a new one on first run.
    pub fn load_or_create(store: &dyn SecretStore) -> Result<Self, IdentityError> {
        Self::load_or_create_with_service(store, KEYRING_SERVICE)
    }

    /// Loads or creates the Ed25519 identity under an explicit keyring `service`
    /// namespace (useful for isolated multi-profile instances on one machine).
    pub fn load_or_create_with_service(
        store: &dyn SecretStore,
        service: &str,
    ) -> Result<Self, IdentityError> {
        if let Some(raw) = store.get_secret(service, ACCOUNT_IDENTITY_SEED)? {
            let seed = parse_32_byte_key(&raw)?;
            let signing_key = SigningKey::from_bytes(&seed);
            tracing::info!(peer = %short_peer_id(&signing_key.verifying_key().to_bytes()), "loaded local identity");
            return Ok(Self { signing_key });
        }

        let mut seed = Zeroizing::new([0u8; KEY_LEN]);
        rand::rng().fill_bytes(seed.as_mut());
        store.set_secret(service, ACCOUNT_IDENTITY_SEED, seed.as_slice())?;
        let signing_key = SigningKey::from_bytes(&seed);
        tracing::info!(peer = %short_peer_id(&signing_key.verifying_key().to_bytes()), "created new local identity");
        Ok(Self { signing_key })
    }

    /// Returns the 32-byte public key (`EndpointId` / `PeerId`).
    #[must_use]
    pub fn peer_id(&self) -> PeerId {
        self.signing_key.verifying_key().to_bytes()
    }

    /// Returns the Ed25519 verifying (public) key.
    #[must_use]
    pub fn verifying_key(&self) -> VerifyingKey {
        self.signing_key.verifying_key()
    }

    /// Returns a zeroizing copy of the 32-byte secret seed (e.g., to pass to `iroh::SecretKey`).
    #[must_use]
    pub fn secret_seed_bytes(&self) -> Zeroizing<[u8; KEY_LEN]> {
        Zeroizing::new(self.signing_key.to_bytes())
    }
}

/// Loads the 32-byte SQLCipher database encryption key from `store`, or generates
/// and persists a fresh random 32-byte key on first run (SPEC §9.4).
pub fn load_or_create_db_key(
    store: &dyn SecretStore,
) -> Result<Zeroizing<[u8; KEY_LEN]>, IdentityError> {
    load_or_create_db_key_with_service(store, KEYRING_SERVICE)
}

/// Loads or creates the 32-byte SQLCipher DB key under an explicit keyring `service`.
pub fn load_or_create_db_key_with_service(
    store: &dyn SecretStore,
    service: &str,
) -> Result<Zeroizing<[u8; KEY_LEN]>, IdentityError> {
    if let Some(raw) = store.get_secret(service, ACCOUNT_DB_KEY)? {
        return parse_32_byte_key(&raw);
    }

    let mut key = Zeroizing::new([0u8; KEY_LEN]);
    rand::rng().fill_bytes(key.as_mut());
    store.set_secret(service, ACCOUNT_DB_KEY, key.as_slice())?;
    Ok(key)
}

fn parse_32_byte_key(raw: &[u8]) -> Result<Zeroizing<[u8; KEY_LEN]>, IdentityError> {
    if raw.len() != KEY_LEN {
        return Err(IdentityError::InvalidKeyLength {
            expected: KEY_LEN,
            actual: raw.len(),
        });
    }
    let mut key = Zeroizing::new([0u8; KEY_LEN]);
    key.copy_from_slice(raw);
    Ok(key)
}

type SecretMap = BTreeMap<(String, String), Zeroizing<Vec<u8>>>;

/// In-memory mock `SecretStore` for deterministic unit and integration tests.
#[derive(Debug, Default)]
pub struct InMemorySecretStore {
    entries: std::sync::Mutex<SecretMap>,
}

impl InMemorySecretStore {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
}

impl SecretStore for InMemorySecretStore {
    fn get_secret(
        &self,
        service: &str,
        account: &str,
    ) -> Result<Option<Zeroizing<Vec<u8>>>, IdentityError> {
        let guard = self
            .entries
            .lock()
            .map_err(|_| IdentityError::Keyring("mock keyring lock poisoned".to_owned()))?;
        Ok(guard
            .get(&(service.to_owned(), account.to_owned()))
            .cloned())
    }

    fn set_secret(&self, service: &str, account: &str, secret: &[u8]) -> Result<(), IdentityError> {
        let mut guard = self
            .entries
            .lock()
            .map_err(|_| IdentityError::Keyring("mock keyring lock poisoned".to_owned()))?;
        guard.insert(
            (service.to_owned(), account.to_owned()),
            Zeroizing::new(secret.to_vec()),
        );
        Ok(())
    }

    fn delete_secret(&self, service: &str, account: &str) -> Result<(), IdentityError> {
        let mut guard = self
            .entries
            .lock()
            .map_err(|_| IdentityError::Keyring("mock keyring lock poisoned".to_owned()))?;
        guard.remove(&(service.to_owned(), account.to_owned()));
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn load_or_create_identity_persists_and_reloads_same_peer_id() {
        let store = InMemorySecretStore::new();
        let id1 = LocalIdentity::load_or_create(&store).expect("create identity");
        let id2 = LocalIdentity::load_or_create(&store).expect("reload identity");

        assert_eq!(id1.peer_id(), id2.peer_id());
        assert_eq!(id1.secret_seed_bytes(), id2.secret_seed_bytes());

        // Debug output must never leak raw secret bytes.
        let dbg = format!("{id1:?}");
        assert!(dbg.contains("[REDACTED]"));
    }

    #[test]
    fn load_or_create_db_key_persists_and_validates_length() {
        let store = InMemorySecretStore::new();
        let k1 = load_or_create_db_key(&store).expect("create db key");
        let k2 = load_or_create_db_key(&store).expect("reload db key");
        assert_eq!(k1, k2);

        // Corrupt length is rejected.
        store
            .set_secret(KEYRING_SERVICE, ACCOUNT_DB_KEY, &[1, 2, 3])
            .expect("overwrite short key");
        assert!(matches!(
            load_or_create_db_key(&store),
            Err(IdentityError::InvalidKeyLength {
                expected: 32,
                actual: 3
            })
        ));
    }

    #[test]
    fn encrypted_file_fallback_round_trip_and_wrong_passphrase_fails() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("secrets.enc");

        let store = EncryptedFileSecretStore::new(&path, "correct-horse-battery-staple");
        let id1 = LocalIdentity::load_or_create(&store).expect("create identity in file store");
        let db_key1 = load_or_create_db_key(&store).expect("create db key in file store");

        // Reload with same passphrase succeeds.
        let store_reload = EncryptedFileSecretStore::new(&path, "correct-horse-battery-staple");
        let id2 = LocalIdentity::load_or_create(&store_reload).expect("reload identity");
        let db_key2 = load_or_create_db_key(&store_reload).expect("reload db key");
        assert_eq!(id1.peer_id(), id2.peer_id());
        assert_eq!(db_key1, db_key2);

        // Wrong passphrase fails with DecryptionFailed.
        let wrong_store = EncryptedFileSecretStore::new(&path, "wrong-passphrase");
        assert!(matches!(
            LocalIdentity::load_or_create(&wrong_store),
            Err(IdentityError::DecryptionFailed)
        ));
    }
}
