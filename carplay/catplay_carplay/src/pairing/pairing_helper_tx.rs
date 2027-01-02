use std::{
    sync::Arc,
    time::{Duration, Instant},
};

use catplay_hap::{
    HomekitStorageError, HomekitStorageRef, StagedPairing,
    auth_setup::{MfiSapSession, MfiSapSuccess},
    pair_setup::{CARPLAY_MAGIC_PIN, PairSetup},
    pair_verify::PairVerify,
    tlv::{self, ErrorContainer},
};
use catplay_util::spawn_blocking;
use log::{debug, warn};
use uuid::Uuid;

use crate::rtsp_frame::{HttpHeader, RtspError, RtspQueue, RtspRequest, RtspResponse};

pub struct PairingHelperTx {
    rtsp: RtspQueue,
    homekit: HomekitStorageRef,

    advertised_id: Option<Uuid>,
}

#[derive(thiserror::Error, Debug, Clone, PartialEq)]
pub enum PairingErrorTx {
    #[error("PairVerify failed to complete within timeout: {0:?}")]
    PairVerifyTimeout(Duration),
    #[error("PairVerify failed with received TLV error: {0}")]
    PairVerifyRemote(tlv::Error),
    #[error("PairVerify failed with local TLV error: {0}")]
    PairVerifyLocal(tlv::Error),
    #[error("PairVerify did not follow proper sequence while error was not signalized")]
    PairVerifyUnexpectedState,
    #[error("PairVerify failed with received HTTP status: {0}")]
    PairVerifyRemoteHTTPStatus(RtspError),
    #[error("PairVerify received mismatched UUID ({uuid} vs expected {expected})")]
    PairVerifyMismatchUuid { uuid: Uuid, expected: Uuid },

    #[error("PairSetup failed to complete within timeout: {0:?}")]
    PairSetupTimeout(Duration),
    #[error("PairSetup failed with received TLV error: {0}")]
    PairSetupRemote(tlv::Error),
    #[error("PairSetup failed with local TLV error: {0}")]
    PairSetupLocal(tlv::Error),
    #[error("PairSetup did not follow proper sequence while error was not signalized")]
    PairSetupUnexpectedState,
    #[error("PairSetup failed with received HTTP status: {0}")]
    PairSetupRemoteHTTPStatus(RtspError),
    #[error("PairSetup received mismatched UUID ({uuid} vs expected {expected})")]
    PairSetupMismatchUuid { uuid: Uuid, expected: Uuid },

    #[error("AuthSetup failed to complete within timeout: {0:?}")]
    AuthSetupTimeout(Duration),
    #[error("AuthSetup failed with local error: {0}")]
    AuthSetupLocal(String),
    #[error("AuthSetup did not follow proper sequence while error was not signalized")]
    AuthSetupUnexpectedState,
    #[error("AuthSetup failed with received HTTP status: {0}")]
    AuthSetupRemoteHTTPStatus(RtspError),

    #[error("Session error: {0}")]
    SessionError(String),

    #[error("Unexpected I/O error during HomeKit storage flush: {0}")]
    Homekit(#[from] HomekitStorageError),

    #[error("Unknown Ring crypto error")]
    Ring,
}

impl From<String> for PairingErrorTx {
    fn from(value: String) -> Self {
        PairingErrorTx::SessionError(value)
    }
}

impl PairingHelperTx {
    const PAIR_VERIFY_TIMEOUT: Duration = Duration::from_millis(10000);
    const PAIR_SETUP_TIMEOUT: Duration = Duration::from_millis(30000);
    const AUTH_SETUP_TIMEOUT: Duration = Duration::from_millis(10000);

    pub fn new(homekit: HomekitStorageRef, rtsp: RtspQueue, advertised_id: Option<Uuid>) -> Self {
        Self {
            homekit,
            rtsp,
            advertised_id,
        }
    }

    pub async fn pair(&mut self) -> Result<[u8; 32], PairingErrorTx> {
        let mut slowpath = false;
        let start = Instant::now();
        let staged = Arc::new(StagedPairing::new(self.homekit.clone(), self.advertised_id));

        // If HomekitID from Bonjour entry is in our db, go to /pair-verify (fast-path)
        if let Some(advertised_id) = self.advertised_id
            && self.homekit.find_paired_by_id(&advertised_id).is_some()
        {
            debug!("Fast-path: remote has a known Bonjour ID");
            let result = self.perform_pair_verify(advertised_id, self.homekit.clone()).await;
            let Err(err) = result else { return Ok(result.unwrap()) };

            // Only authentication failures or a verified UUID mismatch may
            // indicate a peer with a regenerated key. Backoff, peer limits,
            // busy/unavailable, malformed replies and transport errors must
            // not consume another authentication attempt.
            if !Self::may_repair(&err) {
                return Err(err);
            }
            debug!("Attempting staged PairSetup after /pair-verify error: {err:?}");
        } else {
            warn!("Slow-path: remote has an unknown Bonjour ID");
            slowpath = true;
        }

        // Preserve the original pairing until both the setup and verify
        // exchanges authenticate the replacement and the UUID matches.
        let uuid = self.perform_pair_setup(self.advertised_id, staged.clone()).await?;
        if slowpath {
            warn!("... finished PairSetup slow-path after {:?}", Instant::now() - start);
        }
        let key = self.perform_pair_verify(uuid, staged.clone()).await?;
        let committed = spawn_blocking(move || staged.commit_verified(uuid)).await.unwrap();
        committed?;
        Ok(key)
    }

    fn may_repair(error: &PairingErrorTx) -> bool {
        matches!(
            error,
            PairingErrorTx::PairVerifyRemote(tlv::Error::Authentication)
                | PairingErrorTx::PairVerifyLocal(tlv::Error::Authentication)
                | PairingErrorTx::PairVerifyMismatchUuid { .. }
        )
    }

    pub async fn auth_setup(&mut self) -> Result<MfiSapSuccess, PairingErrorTx> {
        let start = Instant::now();
        let deadline = start + Self::AUTH_SETUP_TIMEOUT;

        let (client, payload_m1) = MfiSapSession::client().map_err(PairingErrorTx::AuthSetupLocal)?;
        let (client, _) = self.auth_setup_once(client, &payload_m1, deadline).await?;

        let MfiSapSession::Finish { success } = client else {
            return Err(PairingErrorTx::AuthSetupUnexpectedState);
        };

        if success.response.is_none() {
            return Err(PairingErrorTx::AuthSetupUnexpectedState);
        }

        debug!("AuthSetup final state in {:?}", Instant::now() - start);
        Ok(success)
    }

    async fn pair_setup_once(
        &mut self,
        state: PairSetup,
        homekit: HomekitStorageRef,
        body: &[u8],
        deadline: Instant,
    ) -> Result<(PairSetup, Vec<u8>), PairingErrorTx> {
        // Get remote payload

        let mut req = RtspRequest::post("/pair-setup", body);
        req.set_header(HttpHeader::ContentType, "application/pairing+tlv8");
        req.set_header(HttpHeader::HomeKitPairing, "2");

        let resp = self
            .rtsp
            .request_until(req, deadline)
            .await
            .and_then(RtspResponse::ok)
            .map_err(PairingErrorTx::PairSetupRemoteHTTPStatus)?;

        debug!("pair_setup: {:?}", resp);
        let payload = resp.payload;

        if let Some(error) = ErrorContainer::decode(&payload) {
            return Err(PairingErrorTx::PairSetupRemote(error.error));
        };

        // Feed into local state. Don't block the event loop with CPU-heavy math
        let handle = spawn_blocking(move || state.handle(homekit.as_ref(), &payload).map_err(|(e, _)| PairingErrorTx::PairSetupLocal(e)));
        handle.await.unwrap()
    }

    async fn pair_verify_once(
        &mut self,
        state: PairVerify,
        homekit: HomekitStorageRef,
        body: &[u8],
        deadline: Instant,
    ) -> Result<(PairVerify, Vec<u8>), PairingErrorTx> {
        // Get remote payload

        let mut req = RtspRequest::post("/pair-verify", body);
        req.set_header(HttpHeader::ContentType, "application/pairing+tlv8");
        req.set_header(HttpHeader::HomeKitPairing, "2");
        req.set_header(HttpHeader::PairDerive, "1");

        let resp = self
            .rtsp
            .request_until(req, deadline)
            .await
            .and_then(RtspResponse::ok)
            .map_err(PairingErrorTx::PairVerifyRemoteHTTPStatus)?;

        debug!("pair_verify: {:?}", resp);
        let payload = resp.payload;

        if let Some(error) = state.controller_reply_error(&payload).map_err(PairingErrorTx::PairVerifyLocal)? {
            return Err(PairingErrorTx::PairVerifyRemote(error));
        };

        // Feed into local state. Don't block the event loop with CPU-heavy math
        let handle = spawn_blocking(move || state.handle(homekit.as_ref(), &payload).map_err(|(e, _)| PairingErrorTx::PairVerifyLocal(e)));
        handle.await.unwrap()
    }

    async fn auth_setup_once(
        &mut self,
        state: MfiSapSession,
        body: &[u8],
        deadline: Instant,
    ) -> Result<(MfiSapSession, Vec<u8>), PairingErrorTx> {
        let mut req = RtspRequest::post("/auth-setup", body);
        req.set_header(HttpHeader::ContentType, "application/octet-stream");

        let resp = self
            .rtsp
            .request_until(req, deadline)
            .await
            .and_then(RtspResponse::ok)
            .map_err(PairingErrorTx::AuthSetupRemoteHTTPStatus)?;

        debug!("auth_setup: {:?}", resp);
        let payload = resp.payload;

        let handle = spawn_blocking(move || state.handle_client_response(&payload).map_err(PairingErrorTx::AuthSetupLocal));
        handle.await.unwrap()
    }

    async fn perform_pair_verify(&mut self, uuid: Uuid, homekit: HomekitStorageRef) -> Result<[u8; 32], PairingErrorTx> {
        let start = Instant::now();
        let deadline = start + Self::PAIR_VERIFY_TIMEOUT;

        let verified_storage = homekit.clone();
        let task = async move {
            let (controller, payload_m1) = PairVerify::client().map_err(|_| PairingErrorTx::Ring)?;
            let (controller, payload_m3) = self.pair_verify_once(controller, homekit.clone(), &payload_m1, deadline).await?;
            let (controller, _) = self.pair_verify_once(controller, homekit.clone(), &payload_m3, deadline).await?;
            Result::<PairVerify, PairingErrorTx>::Ok(controller)
        };

        let controller = task.await?;

        let PairVerify::Finish {
            device_pairing_id,
            device_pubkey,
            shared_secret,
        } = controller
        else {
            return Err(PairingErrorTx::PairVerifyUnexpectedState);
        };

        debug!("PairVerify completed in {:?}", Instant::now() - start);

        if uuid != device_pairing_id {
            return Err(PairingErrorTx::PairVerifyMismatchUuid {
                uuid: device_pairing_id,
                expected: uuid,
            });
        }

        // A concurrent removal/update after M2 cannot be mistaken for a
        // still-trusted fast-path peer. The staged path checks the same key
        // again atomically when it commits.
        if verified_storage.find_paired_by_id(&uuid) != Some(device_pubkey) {
            return Err(HomekitStorageError::Conflict.into());
        }
        Ok(shared_secret)
    }

    async fn perform_pair_setup(&mut self, uuid: Option<Uuid>, homekit: HomekitStorageRef) -> Result<Uuid, PairingErrorTx> {
        let start = Instant::now();
        let deadline = start + Self::PAIR_SETUP_TIMEOUT;

        let task = async move {
            let (controller, payload_m1) = PairSetup::client(CARPLAY_MAGIC_PIN);
            let (controller, payload_m3) = self.pair_setup_once(controller, homekit.clone(), &payload_m1, deadline).await?;
            let (controller, payload_m5) = self.pair_setup_once(controller, homekit.clone(), &payload_m3, deadline).await?;
            let (controller, _) = self.pair_setup_once(controller, homekit.clone(), &payload_m5, deadline).await?;
            Result::<PairSetup, PairingErrorTx>::Ok(controller)
        };

        let controller = task.await?;

        let PairSetup::Finished { device_pairing_id } = controller else {
            return Err(PairingErrorTx::PairSetupUnexpectedState);
        };

        debug!("PairSetup final state: {:?} in {:?}", controller, Instant::now() - start);

        if let Some(uuid) = uuid
            && uuid != device_pairing_id
        {
            return Err(PairingErrorTx::PairSetupMismatchUuid {
                uuid: device_pairing_id,
                expected: uuid,
            });
        }

        Ok(device_pairing_id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rtsp_frame::HttpStatus;
    use catplay_hap::{HomekitStorageFile, tlv::Encodable};

    #[derive(Clone, Copy)]
    enum Reply {
        Normal,
        WrongStateAtFinalVerify,
        TruncatedFinalVerify,
        InitialMalformed(&'static [u8]),
        FailFinalVerify,
        ChangePairingBeforeCommit,
        ChangePairingDuringSetup,
        InitialError(tlv::Error),
    }

    /// Test the actual RTSP pairing entry point, not just the candidate helper.
    /// The fake receiver uses CatPlay's real SRP and Ed25519/X25519 state machines.
    async fn exchange(
        base: HomekitStorageRef,
        accessory: HomekitStorageRef,
        expected_id: impl Into<Option<Uuid>>,
        reply: Reply,
    ) -> (Result<[u8; 32], PairingErrorTx>, usize) {
        let (queue, mut drain) = RtspQueue::new();
        let mut helper = PairingHelperTx::new(base.clone(), queue, expected_id.into());
        let expected_id = accessory.device_id();
        let mut setup_steps = 0;
        let mut setup = Some(PairSetup::server(CARPLAY_MAGIC_PIN));
        let mut verify = None;
        let mut server = Box::pin(async {
            loop {
                for req in drain.drain() {
                    let body = if req.url.as_ref() == "/pair-setup" {
                        setup_steps += 1;
                        if setup_steps == 1 && matches!(reply, Reply::ChangePairingDuringSetup) {
                            base.add_paired(expected_id, [22; 32]).unwrap();
                        }
                        match setup.take().unwrap().handle(accessory.as_ref(), &req.payload) {
                            Ok((next, bytes)) => {
                                setup = Some(next);
                                bytes
                            }
                            Err((_, bytes)) => bytes,
                        }
                    } else {
                        assert_eq!(req.url.as_ref(), "/pair-verify");
                        let msg = tlv::decode(&req.payload);
                        let state = msg.get(&(tlv::Type::State as u8)).unwrap()[0];
                        if let Reply::InitialError(error) = reply {
                            tlv::ErrorContainer::new(2, error).encode()
                        } else if let Reply::InitialMalformed(payload) = reply {
                            payload.to_vec()
                        } else {
                            if state == 1 {
                                verify = Some(PairVerify::server().unwrap());
                            }
                            match verify.take().unwrap().handle(accessory.as_ref(), &req.payload) {
                                Ok((next, bytes)) => {
                                    verify = Some(next);
                                    if state == 3 && setup_steps == 3 {
                                        match reply {
                                            Reply::WrongStateAtFinalVerify => vec![tlv::Value::State(2)].encode(),
                                            Reply::TruncatedFinalVerify => vec![6, 1, 4, 7, 1],
                                            Reply::FailFinalVerify => tlv::ErrorContainer::new(4, tlv::Error::Authentication).encode(),
                                            Reply::ChangePairingBeforeCommit => {
                                                base.add_paired(expected_id, [22; 32]).unwrap();
                                                bytes
                                            }
                                            _ => bytes,
                                        }
                                    } else {
                                        bytes
                                    }
                                }
                                Err((_, bytes)) => bytes,
                            }
                        }
                    };
                    drain.feed(RtspResponse::with_payload(req.cseq, HttpStatus::Ok, body));
                }
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        });
        let result = tokio::time::timeout(Duration::from_secs(35), async {
            tokio::select! {
                result = helper.pair() => result,
                _ = &mut server => panic!("fake receiver stopped"),
            }
        })
        .await
        .expect("pair exchange deadline");
        drop(server);
        (result, setup_steps)
    }

    #[tokio::test]
    async fn authenticated_repair_atomically_replaces_old_key() {
        let base = HomekitStorageFile::memory();
        let accessory = HomekitStorageFile::memory();
        let id = accessory.device_id();
        base.add_paired(id, [1; 32]).unwrap();
        let (result, setup_steps) = exchange(base.clone(), accessory.clone(), id, Reply::Normal).await;
        assert!(result.is_ok(), "{result:?}");
        assert_eq!(setup_steps, 3);
        assert_ne!(base.find_paired_by_id(&id), Some([1; 32]));
        assert_eq!(base.paired_ids(), vec![id]);
        // A second connection should perform fast verify only.
        let (result, steps) = exchange(base.clone(), accessory, id, Reply::Normal).await;
        assert!(result.is_ok(), "{result:?}");
        assert_eq!(steps, 0);
    }

    #[tokio::test]
    async fn unexpected_advertised_id_is_not_saved() {
        let base = HomekitStorageFile::memory();
        let accessory = HomekitStorageFile::memory();
        let id = Uuid::new_v4();
        let (result, steps) = exchange(base.clone(), accessory.clone(), id, Reply::Normal).await;
        assert_eq!(steps, 3);
        assert_eq!(
            result,
            Err(PairingErrorTx::PairSetupMismatchUuid {
                uuid: accessory.device_id(),
                expected: id
            })
        );
        assert!(base.paired_ids().is_empty());
    }

    #[tokio::test]
    async fn failed_or_malformed_final_verify_preserves_old_key() {
        for reply in [Reply::FailFinalVerify, Reply::WrongStateAtFinalVerify, Reply::TruncatedFinalVerify] {
            let base = HomekitStorageFile::memory();
            let accessory = HomekitStorageFile::memory();
            let id = accessory.device_id();
            base.add_paired(id, [1; 32]).unwrap();
            let (result, steps) = exchange(base.clone(), accessory, id, reply).await;
            assert_eq!(steps, 3);
            assert!(result.is_err());
            assert_eq!(base.find_paired_by_id(&id), Some([1; 32]));
        }
    }

    #[tokio::test]
    async fn concurrent_repair_does_not_overwrite_newer_pairing() {
        let base = HomekitStorageFile::memory();
        let accessory = HomekitStorageFile::memory();
        let id = accessory.device_id();
        base.add_paired(id, [1; 32]).unwrap();
        let (result, steps) = exchange(base.clone(), accessory, id, Reply::ChangePairingBeforeCommit).await;
        assert_eq!(steps, 3);
        assert_eq!(result, Err(PairingErrorTx::Homekit(HomekitStorageError::Conflict)));
        assert_eq!(base.find_paired_by_id(&id), Some([22; 32]));
    }

    #[tokio::test]
    async fn successful_crypto_with_failed_persistence_is_not_successful_pairing() {
        let path = std::env::temp_dir().join(format!("catplay-pairing-{}", Uuid::new_v4()));
        std::fs::create_dir(&path).unwrap();
        struct Cleanup(std::path::PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        let _cleanup = Cleanup(path.clone());
        let original = path.join("live");
        std::fs::create_dir(&original).unwrap();
        let file = original.join("identity.bin");
        let base = HomekitStorageFile::file(file.to_str().unwrap()).unwrap();
        let accessory = HomekitStorageFile::memory();
        let id = accessory.device_id();
        base.add_paired(id, [1; 32]).unwrap();
        let old_bytes = std::fs::read(&file).unwrap();
        let moved = path.join("moved");
        std::fs::rename(&original, &moved).unwrap();
        let (result, steps) = exchange(base.clone(), accessory, id, Reply::Normal).await;
        assert_eq!(steps, 3);
        assert!(matches!(result, Err(PairingErrorTx::Homekit(_))), "{result:?}");
        assert_eq!(base.find_paired_by_id(&id), Some([1; 32]));
        assert_eq!(std::fs::read(moved.join("identity.bin")).unwrap(), old_bytes);
    }

    #[tokio::test]
    async fn backoff_limits_and_busy_never_trigger_repair() {
        for error in [
            tlv::Error::Backoff,
            tlv::Error::MaxPeers,
            tlv::Error::MaxTries,
            tlv::Error::Busy,
            tlv::Error::Unavailable,
        ] {
            let base = HomekitStorageFile::memory();
            let accessory = HomekitStorageFile::memory();
            let id = accessory.device_id();
            base.add_paired(id, [1; 32]).unwrap();
            let (result, steps) = exchange(base.clone(), accessory, id, Reply::InitialError(error)).await;
            assert_eq!(steps, 0);
            assert_eq!(result, Err(PairingErrorTx::PairVerifyRemote(error)));
            assert_eq!(base.find_paired_by_id(&id), Some([1; 32]));
        }
    }
    #[tokio::test]
    async fn malformed_initial_verify_never_triggers_repair() {
        for payload in [
            &[7, 1, 2][..],
            &[6, 1, 4, 7, 1, 2],
            &[6, 1, 2, 7, 2, 2, 2],
            &[6, 1, 2, 7, 1, 2, 5],
            &[6, 1, 2, 7, 1, 0xff],
            &[6, 1, 2, 7, 1, 2, 7, 0],
        ] {
            let base = HomekitStorageFile::memory();
            let accessory = HomekitStorageFile::memory();
            let id = accessory.device_id();
            base.add_paired(id, [1; 32]).unwrap();
            let (result, steps) = exchange(base.clone(), accessory, id, Reply::InitialMalformed(payload)).await;
            assert_eq!(steps, 0);
            assert_eq!(result, Err(PairingErrorTx::PairVerifyLocal(tlv::Error::Unknown)));
            assert_eq!(base.find_paired_by_id(&id), Some([1; 32]));
        }
    }
    #[tokio::test]
    async fn unadvertised_peer_cannot_replace_key_changed_during_setup() {
        let base = HomekitStorageFile::memory();
        let accessory = HomekitStorageFile::memory();
        let id = accessory.device_id();
        base.add_paired(id, [1; 32]).unwrap();
        let (result, steps) = exchange(base.clone(), accessory, None, Reply::ChangePairingDuringSetup).await;
        assert_eq!(steps, 3);
        assert!(result.is_err(), "{result:?}");
        assert_eq!(base.find_paired_by_id(&id), Some([22; 32]));
    }
}
