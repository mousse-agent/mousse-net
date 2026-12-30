//! Plus's directory for a host's pairing slots, with reclaim (i451, Plus
//! contract R1c): every write of a host pairing slot enrolls the slot's
//! reclaim key, so a sign-out leaves the slot reserved for the account;
//! after a new link the host asks for the reservation's one-time nonce
//! ([`Plus::dir_reserve`]) and takes the slot back, or deletes it for good,
//! with a proof signed by that key (`mousse_net_core::dir_reclaim`).
//!
//! The new keys and `dir/reserve` go only at API minor 3
//! ([`DIR_RECLAIM_MINOR`]). A Plus that answers an explicit `version` gets
//! the same request once more without them, and so does every request for
//! that link in the next [`DIR_RECLAIM_RETRY_SECS`]; nothing else falls
//! back, and nothing repeats. Groups slots and every other slot use the
//! plain requests.

use std::time::Duration;

use mousse_net_io::rng::random_bytes;
use mousse_net_io::Clock;

use crate::client::{Failure, Plus};
use crate::http::Replay;
use crate::proto::{self, Answer, Reservation};

/// The API minor that carries reclaim keys, proofs and `dir/reserve`.
pub const DIR_RECLAIM_MINOR: u32 = 3;

/// How long a Plus's `version` answer to [`DIR_RECLAIM_MINOR`] holds for a
/// link before the next request asks again (monotonic seconds).
pub const DIR_RECLAIM_RETRY_SECS: u64 = 3600;

/// The reclaim parts of a host pairing slot write.
#[derive(Clone, Copy, Debug)]
pub struct Reclaimable<'a> {
    /// The slot's reclaim public key (SEC1), enrolled with the write.
    pub key: &'a [u8; 65],
    /// A proof that takes a reserved slot back (a put at version 1).
    pub proof: Option<&'a [u8]>,
}

impl Plus {
    /// Whether this link's Plus answered `version` to the reclaim minor
    /// within the last [`DIR_RECLAIM_RETRY_SECS`].
    fn dir_reclaim_refused(&self) -> bool {
        let gen = self.link_generation();
        let now = self.clock.mono().0;
        let mut at = self
            .dir_reclaim_refused
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        match *at {
            Some((g, since))
                if Some(g) == gen && now.saturating_sub(since) < DIR_RECLAIM_RETRY_SECS * 1000 =>
            {
                true
            }
            _ => {
                *at = None;
                false
            }
        }
    }

    fn note_dir_reclaim_refused(&self) {
        if let Some(g) = self.link_generation() {
            *self
                .dir_reclaim_refused
                .lock()
                .unwrap_or_else(|e| e.into_inner()) = Some((g, self.clock.mono().0));
        }
    }

    /// `POST /v1/dir/put` of a slot this endpoint owns (or, with a proof,
    /// takes back). With `reclaim`, at [`DIR_RECLAIM_MINOR`] carrying the
    /// reclaim key (and proof); a `version` answer sends it once more as a
    /// plain write (with its own request id).
    pub async fn dir_put(
        &self,
        slot: &[u8; 32],
        version: u64,
        sealed: &[u8],
        reclaim: Option<Reclaimable<'_>>,
    ) -> Result<Answer, Failure> {
        let plain =
            || proto::dir_put_request(&random_bytes::<16>(), slot, version, sealed, None, None);
        let Some(r) = reclaim.filter(|_| !self.dir_reclaim_refused()) else {
            return self.dir_send("/v1/dir/put", &plain(), 0).await;
        };
        let body = proto::dir_put_request(
            &random_bytes::<16>(),
            slot,
            version,
            sealed,
            Some(r.key),
            r.proof,
        );
        match self.dir_send("/v1/dir/put", &body, DIR_RECLAIM_MINOR).await {
            Err(Failure::Plus(e)) if e.code == "version" => {
                self.note_dir_reclaim_refused();
                self.dir_send("/v1/dir/put", &plain(), 0).await
            }
            // A reclaim whose answer was lost: the same request id and body
            // once more, which Plus answers as it answered the first.
            Err(Failure::Transport(_)) if r.proof.is_some() => {
                self.dir_send("/v1/dir/put", &body, DIR_RECLAIM_MINOR).await
            }
            other => other,
        }
    }

    /// `POST /v1/dir/delete`; with `proof`, at [`DIR_RECLAIM_MINOR`] to
    /// delete a reserved slot for good, and plainly once more on `version`.
    pub async fn dir_delete(
        &self,
        slot: &[u8; 32],
        proof: Option<&[u8]>,
    ) -> Result<Answer, Failure> {
        let plain = proto::dir_delete_request(slot, None);
        let Some(proof) = proof.filter(|_| !self.dir_reclaim_refused()) else {
            return self.dir_send("/v1/dir/delete", &plain, 0).await;
        };
        let body = proto::dir_delete_request(slot, Some(proof));
        match self
            .dir_send("/v1/dir/delete", &body, DIR_RECLAIM_MINOR)
            .await
        {
            Err(Failure::Plus(e)) if e.code == "version" => {
                self.note_dir_reclaim_refused();
                self.dir_send("/v1/dir/delete", &plain, 0).await
            }
            other => other,
        }
    }

    /// The reservation of `slot` for this endpoint's account, if Plus holds
    /// one: `None` for a slot that is not reserved for it (`not_found`) and
    /// from a Plus without reclaim (`version`). The one place that knows how
    /// the nonce is fetched.
    pub async fn dir_reserve(&self, slot: &[u8; 32]) -> Result<Option<Reservation>, Failure> {
        if self.dir_reclaim_refused() {
            return Ok(None);
        }
        let body = proto::dir_reserve_request(slot);
        match self
            .bearer_at(
                "/v1/dir/reserve",
                Some(&body),
                DIR_RECLAIM_MINOR,
                Duration::ZERO,
                Replay::Safe,
            )
            .await
        {
            Ok(answer) => Ok(Some(Reservation::from_answer(&answer)?)),
            Err(Failure::Plus(e)) if e.code == "version" => {
                self.note_dir_reclaim_refused();
                Ok(None)
            }
            Err(Failure::Plus(e)) if e.code == "not_found" => Ok(None),
            Err(e) => Err(e),
        }
    }

    async fn dir_send(&self, path: &str, body: &[u8], minor: u32) -> Result<Answer, Failure> {
        self.bearer_at(path, Some(body), minor, Duration::ZERO, Replay::Never)
            .await
    }
}
