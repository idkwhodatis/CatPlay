extern crate std;

use alloc::{format, string::String, sync::Arc, vec::Vec};

use std::{
    collections::HashMap,
    fs::{self, File, OpenOptions},
    io::{self, Write},
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
    sync::Mutex,
};

use log::{error, info, warn};
use ring::{rand::SystemRandom, signature::Ed25519KeyPair};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{HomekitIdentity, HomekitStorageError, HomekitStorageRef};

use super::HomekitStorage;

// Preserve the on-disk postcard field order. Arc<Mutex<T>> previously
// serialized as T; keeping the map unlocked here avoids recursive locking.
#[derive(Deserialize)]
struct DiskState {
    keypair_pkcs8: Vec<u8>,
    device_id: Uuid,
    paired: HashMap<Uuid, [u8; 32]>,
}

#[derive(Serialize)]
struct DiskSnapshot<'a> {
    keypair_pkcs8: &'a Vec<u8>,
    device_id: Uuid,
    paired: &'a HashMap<Uuid, [u8; 32]>,
}

/// Open each persistent path once and share/clone that live storage instance.
/// Independent instances (including other processes) do not share its lock.
#[derive(Clone)]
pub struct HomekitStorageFile {
    keypair: Arc<Ed25519KeyPair>,
    keypair_pkcs8: Vec<u8>,
    device_id: Uuid,
    // Holds the mutation lock until the atomic file replacement completes.
    paired: Arc<Mutex<HashMap<Uuid, [u8; 32]>>>,
    file_path: Option<String>,
}

impl HomekitIdentity for HomekitStorageFile {
    fn device_ed25519_keypair(&self) -> Arc<Ed25519KeyPair> {
        self.keypair.clone()
    }

    fn device_id(&self) -> Uuid {
        self.device_id
    }
}

impl HomekitStorage for HomekitStorageFile {
    /// Find previously paired device (it's pubkey) by uuid
    fn find_paired_by_id(&self, id: &Uuid) -> Option<[u8; 32]> {
        let paired = self.paired.lock().unwrap();
        paired.get(id).cloned()
    }

    fn unpair(&self, id: &Uuid) -> Result<bool, HomekitStorageError> {
        let mut paired = self.paired.lock().unwrap();
        if !paired.contains_key(id) {
            return Ok(false);
        }
        let mut candidate = paired.clone();
        candidate.remove(id);
        self.commit(&mut paired, candidate)?;
        Ok(true)
    }

    fn add_paired(&self, id: Uuid, key: [u8; 32]) -> Result<(), HomekitStorageError> {
        let mut paired = self.paired.lock().unwrap();
        let mut candidate = paired.clone();
        candidate.insert(id, key);
        self.commit(&mut paired, candidate)
    }

    fn replace_paired(&self, id: Uuid, expected: Option<[u8; 32]>, key: [u8; 32]) -> Result<(), HomekitStorageError> {
        let mut paired = self.paired.lock().unwrap();
        if paired.get(&id).copied() != expected {
            return Err(HomekitStorageError::Conflict);
        }
        let mut candidate = paired.clone();
        candidate.insert(id, key);
        self.commit(&mut paired, candidate)
    }

    fn paired_ids(&self) -> Vec<Uuid> {
        let paired = self.paired.lock().unwrap();
        paired.keys().copied().collect()
    }

    fn flush(&self) -> Result<(), HomekitStorageError> {
        let paired = self.paired.lock().unwrap();
        self.persist(&paired)?
            .map_err(|err| HomekitStorageError::CommittedNotDurable(catplay_util::ArcBox::new(err)))
    }
}

// Create sensitive files privately, never truncate the destination in place.
fn private_file(path: &Path) -> io::Result<File> {
    OpenOptions::new().write(true).create_new(true).mode(0o600).open(path)
}

fn parent(path: &Path) -> &Path {
    path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or_else(|| Path::new("."))
}

fn sibling(path: &Path, kind: &str) -> PathBuf {
    parent(path).join(format!(".homekit-{kind}-{}", Uuid::new_v4()))
}

/// Outer error means the old destination is intact. Inner error is a
/// durability failure after rename: the new state is visible and must be
/// reflected in memory, even though the directory sync could not be confirmed.
fn atomic_replace(path: &Path, bytes: &[u8]) -> io::Result<io::Result<()>> {
    let dir = File::open(parent(path))?;
    let temporary = sibling(path, "tmp");
    // Don't remove somebody else's file if an exclusive create fails.
    let mut file = private_file(&temporary)?;
    let result = (|| {
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&temporary, path)?;
        Ok(())
    })();
    if let Err(err) = result {
        let _ = fs::remove_file(&temporary);
        return Err(err);
    }
    Ok(dir.sync_all())
}

fn preserve_corrupt(path: &Path, bytes: &[u8]) -> io::Result<PathBuf> {
    let dir = File::open(parent(path))?;
    let backup = sibling(path, "corrupt");
    let mut file = private_file(&backup)?;
    if let Err(err) = file.write_all(bytes).and_then(|()| file.sync_all()).and_then(|()| dir.sync_all()) {
        let _ = fs::remove_file(&backup);
        return Err(err);
    }
    Ok(backup)
}

fn random_identity() -> (Uuid, Vec<u8>) {
    let rng = SystemRandom::new();

    let uuid = Uuid::new_v4();
    let keypair_pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).expect("failed to generate keypair").as_ref().to_vec();

    (uuid, keypair_pkcs8)
}

impl HomekitStorageFile {
    pub fn memory() -> HomekitStorageRef {
        Self::random_identity(None)
    }

    fn random_identity(file_path: Option<&str>) -> HomekitStorageRef {
        let (device_id, keypair_pkcs8) = random_identity();
        let keypair = Ed25519KeyPair::from_pkcs8(&keypair_pkcs8).expect("failed to parse keypair");

        let me = HomekitStorageFile {
            keypair_pkcs8,
            keypair: Arc::new(keypair),
            device_id,
            paired: Arc::new(Mutex::new(HashMap::new())),
            file_path: file_path.map(|s| s.into()),
        };

        Arc::new(me)
    }

    fn persist(&self, paired: &HashMap<Uuid, [u8; 32]>) -> io::Result<io::Result<()>> {
        if let Some(path) = &self.file_path {
            let snapshot = DiskSnapshot {
                keypair_pkcs8: &self.keypair_pkcs8,
                device_id: self.device_id,
                paired,
            };
            let bytes = postcard::to_stdvec(&snapshot).map_err(|e| io::Error::other(format!("{e}")))?;
            atomic_replace(Path::new(path), &bytes)
        } else {
            Ok(Ok(()))
        }
    }

    fn commit(&self, paired: &mut HashMap<Uuid, [u8; 32]>, candidate: HashMap<Uuid, [u8; 32]>) -> Result<(), HomekitStorageError> {
        let durability = self.persist(&candidate)?;
        *paired = candidate;
        durability.map_err(|err| HomekitStorageError::CommittedNotDurable(catplay_util::ArcBox::new(err)))
    }

    pub fn file(file_path: &str) -> Result<HomekitStorageRef, HomekitStorageError> {
        Self::load(file_path, true)
    }

    pub fn file_try(file_path: &str) -> Result<HomekitStorageRef, HomekitStorageError> {
        Self::load(file_path, false)
    }

    fn decode(file_path: &str, bytes: &[u8]) -> io::Result<HomekitStorageRef> {
        let disk: DiskState = postcard::from_bytes(bytes).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("{e}")))?;
        let keypair = Ed25519KeyPair::from_pkcs8(&disk.keypair_pkcs8)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("failed to parse keypair: {e:?}")))?;
        Ok(Arc::new(Self {
            keypair: Arc::new(keypair),
            keypair_pkcs8: disk.keypair_pkcs8,
            device_id: disk.device_id,
            paired: Arc::new(Mutex::new(disk.paired)),
            file_path: Some(file_path.into()),
        }))
    }

    fn load(file_path: &str, recover_corrupt: bool) -> Result<HomekitStorageRef, HomekitStorageError> {
        let path = Path::new(file_path);
        match fs::read(path) {
            Ok(bytes) => match Self::decode(file_path, &bytes) {
                Ok(storage) => return Ok(storage),
                Err(err) if recover_corrupt => {
                    error!("Invalid HomeKit storage: {err:?}");
                    // Keep the old bytes before replacing; read/permission/IO failures
                    // above never enter this recovery path.
                    let backup = preserve_corrupt(path, &bytes)?;
                    warn!("Preserved invalid HomeKit storage at {backup:?}; initializing a new identity");
                }
                Err(err) => return Err(err.into()),
            },
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                // A dangling symlink isn't a missing identity; don't replace it.
                match fs::symlink_metadata(path) {
                    Err(err) if err.kind() == io::ErrorKind::NotFound => info!("Initializing HomeKit with random identity"),
                    Ok(_) => return Err(err.into()),
                    Err(other) => return Err(other.into()),
                }
            }
            Err(err) => return Err(err.into()),
        }
        let storage = Self::random_identity(Some(file_path));
        storage.flush()?;
        Ok(storage)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        os::unix::fs::{PermissionsExt, symlink},
        sync::Barrier,
        thread,
    };

    struct TempDir(PathBuf);
    impl TempDir {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!("catplay-homekit-{}", Uuid::new_v4()));
            fs::create_dir(&path).unwrap();
            Self(path)
        }
        fn file(&self) -> PathBuf {
            self.0.join("identity.bin")
        }
    }
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn file_backed_unpair_and_reload() {
        let dir = TempDir::new();
        let path = dir.file();
        let storage = HomekitStorageFile::file(path.to_str().unwrap()).unwrap();
        let id = storage.device_id();
        let pubkey = storage.public_key_as_hex();
        let peer = Uuid::new_v4();
        let other = Uuid::new_v4();
        storage.add_paired(peer, [1; 32]).unwrap();
        storage.add_paired(other, [2; 32]).unwrap();
        assert!(storage.unpair(&peer).unwrap());
        assert!(!storage.unpair(&peer).unwrap());
        let reloaded = HomekitStorageFile::file_try(path.to_str().unwrap()).unwrap();
        assert_eq!(reloaded.device_id(), id);
        assert_eq!(reloaded.public_key_as_hex(), pubkey);
        assert_eq!(reloaded.find_paired_by_id(&peer), None);
        assert_eq!(reloaded.find_paired_by_id(&other), Some([2; 32]));
        assert_eq!(fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
    }

    #[test]
    fn interleaved_updates_are_all_persisted() {
        let dir = TempDir::new();
        let path = dir.file();
        let storage = HomekitStorageFile::file(path.to_str().unwrap()).unwrap();
        let barrier = Arc::new(Barrier::new(8));
        let workers: Vec<_> = (0..8)
            .map(|i| {
                let storage = storage.clone();
                let barrier = barrier.clone();
                thread::spawn(move || {
                    barrier.wait();
                    let peer = Uuid::new_v4();
                    storage.add_paired(peer, [i; 32]).unwrap();
                    peer
                })
            })
            .collect();
        let peers: Vec<_> = workers.into_iter().map(|w| w.join().unwrap()).collect();
        let reloaded = HomekitStorageFile::file_try(path.to_str().unwrap()).unwrap();
        assert_eq!(reloaded.paired_ids().len(), peers.len());
        for (i, peer) in peers.iter().enumerate() {
            assert_eq!(reloaded.find_paired_by_id(peer), Some([i as u8; 32]));
        }
    }

    #[test]
    fn legacy_wire_format_round_trips() {
        #[derive(Serialize, Deserialize)]
        struct Legacy {
            keypair_pkcs8: Vec<u8>,
            device_id: Uuid,
            paired: Arc<Mutex<HashMap<Uuid, [u8; 32]>>>,
        }
        let dir = TempDir::new();
        let path = dir.file();
        let (id, keys) = random_identity();
        let peer = Uuid::new_v4();
        let legacy = Legacy {
            keypair_pkcs8: keys.clone(),
            device_id: id,
            paired: Arc::new(Mutex::new(HashMap::from([(peer, [7; 32])]))),
        };
        let mut legacy_bytes = postcard::to_stdvec(&legacy).unwrap();
        // Old concurrent writes could leave a trailing suffix; preserve the
        // valid identity and rewrite in the clean format on the next mutation.
        legacy_bytes.extend_from_slice(b"legacy trailing bytes");
        fs::write(&path, legacy_bytes).unwrap();
        let storage = HomekitStorageFile::file_try(path.to_str().unwrap()).unwrap();
        assert_eq!(storage.device_id(), id);
        storage.add_paired(peer, [8; 32]).unwrap();
        let new: Legacy = postcard::from_bytes(&fs::read(path).unwrap()).unwrap();
        assert_eq!(new.device_id, id);
        assert_eq!(new.keypair_pkcs8, keys);
        assert_eq!(new.paired.lock().unwrap().get(&peer), Some(&[8; 32]));
    }

    #[test]
    fn write_failure_preserves_memory_and_disk() {
        // RLIMIT_FSIZE and SIGXFSZ are process-global, so isolate the fault
        // injection in a child running only this test.
        const CHILD: &str = "CATPLAY_HOMEKIT_FAIL_WRITE_CHILD";
        if std::env::var_os(CHILD).is_none() {
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "storage::storage_file::tests::write_failure_preserves_memory_and_disk",
                    "--nocapture",
                ])
                .env(CHILD, "1")
                .output()
                .unwrap();
            assert!(output.status.success(), "child failed: {}", String::from_utf8_lossy(&output.stdout));
            assert!(String::from_utf8_lossy(&output.stdout).contains("test result: ok. 1 passed"));
            return;
        }
        let dir = TempDir::new();
        let path = dir.file();
        let storage = HomekitStorageFile::file(path.to_str().unwrap()).unwrap();
        let peer = Uuid::new_v4();
        storage.add_paired(peer, [1; 32]).unwrap();
        let original = fs::read(&path).unwrap();
        let limit = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
        // SAFETY: isolated child; valid rlimit and signal handler.
        unsafe {
            libc::signal(libc::SIGXFSZ, libc::SIG_IGN);
            assert_eq!(libc::setrlimit(libc::RLIMIT_FSIZE, &limit), 0);
        }
        let missing = dir.0.join("new-identity.bin");
        assert!(HomekitStorageFile::file(missing.to_str().unwrap()).is_err());
        assert!(!missing.exists());
        assert!(storage.add_paired(peer, [2; 32]).is_err());
        assert!(storage.unpair(&peer).is_err());
        assert_eq!(storage.find_paired_by_id(&peer), Some([1; 32]));
        assert_eq!(fs::read(&path).unwrap(), original);
        assert_eq!(fs::read_dir(&dir.0).unwrap().count(), 1);
    }

    #[test]
    fn invalid_data_recovery_preserves_backup_but_io_error_does_not_reset() {
        let dir = TempDir::new();
        let path = dir.file();
        let bad = b"not a postcard HomeKit identity";
        fs::write(&path, bad).unwrap();
        assert!(HomekitStorageFile::file_try(path.to_str().unwrap()).is_err());
        assert_eq!(fs::read(&path).unwrap(), bad);
        let storage = HomekitStorageFile::file(path.to_str().unwrap()).unwrap();
        let backup = fs::read_dir(&dir.0)
            .unwrap()
            .map(|e| e.unwrap().path())
            .find(|p| p.file_name().unwrap().to_string_lossy().starts_with(".homekit-corrupt-"))
            .unwrap();
        assert_eq!(fs::read(&backup).unwrap(), bad);
        assert_eq!(fs::metadata(backup).unwrap().permissions().mode() & 0o777, 0o600);
        assert_eq!(
            HomekitStorageFile::file_try(path.to_str().unwrap()).unwrap().device_id(),
            storage.device_id()
        );

        let link = dir.0.join("dangling");
        symlink(dir.0.join("missing"), &link).unwrap();
        assert!(HomekitStorageFile::file(link.to_str().unwrap()).is_err());
        assert!(fs::symlink_metadata(link).unwrap().file_type().is_symlink());
        assert!(HomekitStorageFile::file(dir.0.to_str().unwrap()).is_err());
    }

    #[test]
    fn compare_and_replace_conflict_keeps_newer_pairing() {
        let storage = HomekitStorageFile::memory();
        let id = Uuid::new_v4();
        storage.add_paired(id, [1; 32]).unwrap();
        storage.add_paired(id, [2; 32]).unwrap();
        assert_eq!(
            storage.replace_paired(id, Some([1; 32]), [3; 32]),
            Err(HomekitStorageError::Conflict)
        );
        assert_eq!(storage.find_paired_by_id(&id), Some([2; 32]));
        storage.replace_paired(id, Some([2; 32]), [3; 32]).unwrap();
        assert_eq!(storage.find_paired_by_id(&id), Some([3; 32]));
    }
}
