extern crate std;

use alloc::{sync::Arc, vec::Vec};
use std::sync::Mutex;

use ring::signature::Ed25519KeyPair;
use uuid::Uuid;

use super::{HomekitIdentity, HomekitStorage, HomekitStorageError, HomekitStorageRef};

struct Candidate {
    id: Uuid,
    key: [u8; 32],
    expected: Option<[u8; 32]>,
}

/// One controller-side PairSetup/PairVerify exchange. The crypto implementation
/// can save the candidate and then verify it, without mutating persistent trust.
pub struct StagedPairing {
    base: HomekitStorageRef,
    advertised: Option<(Uuid, Option<[u8; 32]>)>,
    candidate: Mutex<Option<Candidate>>,
}

impl StagedPairing {
    pub fn new(base: HomekitStorageRef, advertised_id: Option<Uuid>) -> Self {
        let advertised = advertised_id.map(|id| (id, base.find_paired_by_id(&id)));
        Self {
            base,
            advertised,
            candidate: Mutex::new(None),
        }
    }

    /// Call only after the protocol has successfully verified this exact ID.
    pub fn commit_verified(&self, id: Uuid) -> Result<(), HomekitStorageError> {
        let mut staged = self.candidate.lock().unwrap();
        let candidate = staged.as_ref().ok_or(HomekitStorageError::Failed)?;
        if candidate.id != id || self.advertised.is_some_and(|(expected, _)| expected != id) {
            return Err(HomekitStorageError::Conflict);
        }
        self.base.replace_paired(id, candidate.expected, candidate.key)?;
        *staged = None;
        Ok(())
    }
}

impl HomekitIdentity for StagedPairing {
    fn device_ed25519_keypair(&self) -> Arc<Ed25519KeyPair> {
        self.base.device_ed25519_keypair()
    }

    fn device_id(&self) -> Uuid {
        self.base.device_id()
    }
}

impl HomekitStorage for StagedPairing {
    fn find_paired_by_id(&self, id: &Uuid) -> Option<[u8; 32]> {
        // PairVerify must verify the candidate, never a different preexisting key.
        self.candidate.lock().unwrap().as_ref().filter(|c| c.id == *id).map(|c| c.key)
    }

    fn unpair(&self, _id: &Uuid) -> Result<bool, HomekitStorageError> {
        Err(HomekitStorageError::Failed)
    }

    fn paired_ids(&self) -> Vec<Uuid> {
        self.candidate.lock().unwrap().iter().map(|c| c.id).collect()
    }

    fn add_paired(&self, id: Uuid, key: [u8; 32]) -> Result<(), HomekitStorageError> {
        let mut staged = self.candidate.lock().unwrap();
        if staged.is_some() {
            return Err(HomekitStorageError::Conflict);
        }
        let expected = match self.advertised {
            Some((advertised, old)) if advertised == id => old,
            _ => {
                // Without the advertised identity, we could not capture the
                // old key before SRP. Never replace a different existing key
                // learned only after the exchange began. Same-key setup is
                // idempotent, and absent peers still use CAS(None).
                let current = self.base.find_paired_by_id(&id);
                if current.is_some_and(|old| old != key) {
                    return Err(HomekitStorageError::Conflict);
                }
                current
            }
        };
        *staged = Some(Candidate { id, key, expected });
        Ok(())
    }

    fn flush(&self) -> Result<(), HomekitStorageError> {
        Ok(())
    }
}
