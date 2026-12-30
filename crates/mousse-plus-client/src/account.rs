//! The account trust routes (`docs/account-trust-design.md` §4.4 and §16),
//! at API minor 1, except the list routes (`account/member` and
//! `account/devices`), sent at minor 2 ([`ACCOUNT_LIST_MINOR`]) with one
//! fallback to 1.1 for a Plus that does not serve it. The bytes they carry
//! are checked by `mousse_net_core::account`; this module only moves them.

use std::time::Duration;

use mousse_net_core::cbor::Value;

use crate::client::{Failure, Plus};
use crate::http::{Gate, Replay};
use crate::proto;

/// The API minor that serves account trust.
pub const ACCOUNT_MINOR: u32 = 1;

/// The API minor of the list routes (`account/member`, `account/devices`):
/// 2 means this build's list verifier has no member cap, so Plus may let
/// the account grow past 64 members once every member's latest devices
/// request says so. A Plus that answers `version` gets the same request
/// once more at [`ACCOUNT_MINOR`], and every later one for that link for
/// [`LIST_MINOR_RETRY_SECS`].
pub const ACCOUNT_LIST_MINOR: u32 = 2;

/// How long a Plus's refusal of [`ACCOUNT_LIST_MINOR`] holds: list requests
/// go at 1.1 for this long, then the next one asks 1.2 again, so a client
/// linked for weeks picks up a Plus upgrade within the hour (at most one
/// refused request an hour against an older Plus). Seconds on the
/// client's monotonic clock; a new link starts over at once.
pub const LIST_MINOR_RETRY_SECS: u64 = 3600;

/// The longest wait a device list request may ask for (§4.4).
pub const DEVICES_WAIT_MAX_SECS: u64 = 50;

impl Plus {
    /// `GET /v1/account` at 1.1: this endpoint's account id (key 6) and its
    /// own endpoint id (key 4).
    pub async fn account_ids(&self) -> Result<([u8; 16], [u8; 16]), Failure> {
        let answer = self
            .bearer_at(
                "/v1/account",
                None,
                ACCOUNT_MINOR,
                Duration::ZERO,
                Replay::Safe,
            )
            .await?;
        Ok((answer.fixed::<16>(6)?, answer.fixed::<16>(4)?))
    }

    /// `GET /v1/account/keys`: the account key chain, generation 1 first.
    pub async fn account_keys(&self) -> Result<Vec<Vec<u8>>, Failure> {
        let answer = self
            .call_at(
                "/v1/account/keys",
                None,
                None,
                ACCOUNT_MINOR,
                Duration::ZERO,
                Replay::Safe,
            )
            .await?;
        answer
            .array(1)?
            .into_iter()
            .map(|v| match v {
                Value::Bytes(b) => Ok(b),
                _ => Err(Failure::Bad("account key link is not bytes".into())),
            })
            .collect()
    }

    /// `POST /v1/account/member`: post this device's signed member
    /// statement. Retry with the same `request_id`.
    pub async fn account_member(
        &self,
        request_id: [u8; 16],
        envelope: &[u8],
    ) -> Result<(), Failure> {
        self.member(None, request_id, envelope).await
    }

    /// [`Plus::account_member`] for `endpoint` only, while `still` holds:
    /// checked before the token, before each request and, with the
    /// connection up, right before it is written. Otherwise nothing is sent:
    /// `NotLinked`.
    pub async fn account_member_for(
        &self,
        endpoint: [u8; 16],
        still: Gate<'_>,
        request_id: [u8; 16],
        envelope: &[u8],
    ) -> Result<(), Failure> {
        self.member(Some((endpoint, still)), request_id, envelope)
            .await
    }

    async fn member(
        &self,
        bound: Option<([u8; 16], Gate<'_>)>,
        request_id: [u8; 16],
        envelope: &[u8],
    ) -> Result<(), Failure> {
        let body = proto::member_request(&request_id, envelope);
        self.list_route("/v1/account/member", &body, Duration::ZERO, bound)
            .await?;
        Ok(())
    }

    /// A list route at [`ACCOUNT_LIST_MINOR`], or at [`ACCOUNT_MINOR`]
    /// within [`LIST_MINOR_RETRY_SECS`] of this link's Plus refusing that
    /// with `version`. A refusal sends this request once more at 1.1 and
    /// starts the hour; the first list request after it asks 1.2 again.
    /// In that hour a `version` answer at 1.1 (an upgraded Plus refuses 1.1
    /// for an account above 64 members) ends it at once and asks 1.2 once
    /// more. Never more than two requests a call. Only an explicit
    /// `version` code falls back: any other answer (a refusal of the
    /// credentials, of the request, `quota`, `not_found`, no answer at all)
    /// is final. No timer: it rides on the list requests made anyway.
    ///
    /// Sending the same request again is safe: Plus checks the version
    /// before it routes, so a `version` refusal applied nothing, and the
    /// member post carries its request id, which Plus dedupes.
    async fn list_route(
        &self,
        path: &str,
        body: &[u8],
        extra: Duration,
        bound: Option<([u8; 16], Gate<'_>)>,
    ) -> Result<crate::proto::Answer, Failure> {
        let gen = self.link_generation();
        let now = self.clock.mono().0;
        let refused = {
            let mut at = self
                .list_minor_refused
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            match *at {
                Some((g, since))
                    if Some(g) == gen
                        && now.saturating_sub(since) < LIST_MINOR_RETRY_SECS * 1000 =>
                {
                    true
                }
                _ => {
                    // Another link, or the hour is over: ask 1.2 again.
                    *at = None;
                    false
                }
            }
        };
        if refused {
            return match self
                .bearer_bound(path, Some(body), ACCOUNT_MINOR, extra, bound, Replay::Safe)
                .await
            {
                // The remembered refusal is stale: Plus wants 1.2 now.
                Err(Failure::Plus(e)) if e.code == "version" => {
                    *self
                        .list_minor_refused
                        .lock()
                        .unwrap_or_else(|e| e.into_inner()) = None;
                    self.bearer_bound(
                        path,
                        Some(body),
                        ACCOUNT_LIST_MINOR,
                        extra,
                        bound,
                        Replay::Safe,
                    )
                    .await
                }
                other => other,
            };
        }
        match self
            .bearer_bound(
                path,
                Some(body),
                ACCOUNT_LIST_MINOR,
                extra,
                bound,
                Replay::Safe,
            )
            .await
        {
            Err(Failure::Plus(e)) if e.code == "version" => {
                if let Some(g) = gen {
                    *self
                        .list_minor_refused
                        .lock()
                        .unwrap_or_else(|e| e.into_inner()) = Some((g, self.clock.mono().0));
                }
                self.bearer_bound(path, Some(body), ACCOUNT_MINOR, extra, bound, Replay::Safe)
                    .await
            }
            other => other,
        }
    }

    /// `POST /v1/account/devices`: the account's signed device list. With
    /// `known` (the last accepted order) and a `wait`, Plus may hold the
    /// request until the list changes.
    pub async fn account_devices(
        &self,
        known: Option<(u64, u64)>,
        wait_secs: u64,
    ) -> Result<Vec<u8>, Failure> {
        self.devices(None, known, wait_secs).await
    }

    /// [`Plus::account_devices`] for `endpoint` only, while `still` holds,
    /// as [`Plus::account_member_for`].
    pub async fn account_devices_for(
        &self,
        endpoint: [u8; 16],
        still: Gate<'_>,
        known: Option<(u64, u64)>,
        wait_secs: u64,
    ) -> Result<Vec<u8>, Failure> {
        self.devices(Some((endpoint, still)), known, wait_secs)
            .await
    }

    /// `POST /v1/account/devices` bound to a Groups server's `challenge`,
    /// for `endpoint` only, while `still` holds: the list, and Plus's proof
    /// that it answered that challenge (`None` when Plus sent none).
    pub async fn account_devices_fresh_for(
        &self,
        endpoint: [u8; 16],
        still: Gate<'_>,
        challenge: &[u8; 32],
    ) -> Result<(Vec<u8>, Option<Vec<u8>>), Failure> {
        let body = proto::fresh_devices_request(challenge);
        // At the list minor like every devices request, so a fresh fetch
        // never records this endpoint at 1.1 with Plus's member gate.
        let answer = self
            .list_route(
                "/v1/account/devices",
                &body,
                Duration::ZERO,
                Some((endpoint, still)),
            )
            .await?;
        let proof = answer.bytes(proto::DEVICES_FRESH_ANSWER_KEY).ok();
        Ok((answer.bytes(1)?, proof))
    }

    async fn devices(
        &self,
        bound: Option<([u8; 16], Gate<'_>)>,
        known: Option<(u64, u64)>,
        wait_secs: u64,
    ) -> Result<Vec<u8>, Failure> {
        let wait = wait_secs.min(DEVICES_WAIT_MAX_SECS);
        let body = proto::devices_request(known, wait);
        let answer = self
            .list_route(
                "/v1/account/devices",
                &body,
                Duration::from_secs(wait),
                bound,
            )
            .await?;
        Ok(answer.bytes(1)?)
    }

    /// `POST /v1/account/approval` (§16): post this computer's signed
    /// approval of a client app for other computers. Retry with the same
    /// `request_id`.
    pub async fn account_approval(
        &self,
        request_id: [u8; 16],
        envelope: &[u8],
    ) -> Result<(), Failure> {
        self.account_approval_for_opt(None, request_id, envelope)
            .await
    }

    /// [`Plus::account_approval`] for `endpoint` only, while `still` holds,
    /// as [`Plus::account_member_for`].
    pub async fn account_approval_for(
        &self,
        endpoint: [u8; 16],
        still: Gate<'_>,
        request_id: [u8; 16],
        envelope: &[u8],
    ) -> Result<(), Failure> {
        self.account_approval_for_opt(Some((endpoint, still)), request_id, envelope)
            .await
    }

    async fn account_approval_for_opt(
        &self,
        bound: Option<([u8; 16], Gate<'_>)>,
        request_id: [u8; 16],
        envelope: &[u8],
    ) -> Result<(), Failure> {
        let body = proto::approval_request(&request_id, envelope);
        self.bearer_bound(
            "/v1/account/approval",
            Some(&body),
            ACCOUNT_MINOR,
            Duration::ZERO,
            bound,
            Replay::Safe,
        )
        .await?;
        Ok(())
    }

    /// `POST /v1/account/approvals` (§16): the approvals naming this
    /// endpoint and the labels of the account's computers. Nothing in it
    /// is trusted until `mousse_net_core::account::verify_approval` checks
    /// it; labels are display only.
    pub async fn account_approvals(&self) -> Result<Approvals, Failure> {
        self.account_approvals_for_opt(None).await
    }

    /// [`Plus::account_approvals`] for `endpoint` only, while `still`
    /// holds, as [`Plus::account_member_for`].
    pub async fn account_approvals_for(
        &self,
        endpoint: [u8; 16],
        still: Gate<'_>,
    ) -> Result<Approvals, Failure> {
        self.account_approvals_for_opt(Some((endpoint, still)))
            .await
    }

    async fn account_approvals_for_opt(
        &self,
        bound: Option<([u8; 16], Gate<'_>)>,
    ) -> Result<Approvals, Failure> {
        let body = proto::approvals_request();
        let answer = self
            .bearer_bound(
                "/v1/account/approvals",
                Some(&body),
                ACCOUNT_MINOR,
                Duration::ZERO,
                bound,
                Replay::Safe,
            )
            .await?;
        Approvals::read(&answer)
    }

    /// `POST /v1/account/label` (§16): this computer's display name for
    /// the account's other devices. `Local("label_invalid")` and nothing
    /// sent for a label [`proto::valid_label`] refuses.
    pub async fn account_label(&self, request_id: [u8; 16], label: &str) -> Result<(), Failure> {
        self.account_label_for_opt(None, request_id, label).await
    }

    /// [`Plus::account_label`] for `endpoint` only, while `still` holds,
    /// as [`Plus::account_member_for`].
    pub async fn account_label_for(
        &self,
        endpoint: [u8; 16],
        still: Gate<'_>,
        request_id: [u8; 16],
        label: &str,
    ) -> Result<(), Failure> {
        self.account_label_for_opt(Some((endpoint, still)), request_id, label)
            .await
    }

    /// `POST /v1/account/unlink`: take `target`, another device of the
    /// account, off it, as `endpoint` and only while `still` holds
    /// ([`Plus::account_member_for`]). It is off already: the same answer.
    /// `not_found`: no such device on this account.
    pub async fn account_unlink_for(
        &self,
        endpoint: [u8; 16],
        still: Gate<'_>,
        target: &[u8; 16],
    ) -> Result<(), Failure> {
        self.bearer_bound(
            "/v1/account/unlink",
            Some(&proto::account_unlink_request(target)),
            ACCOUNT_MINOR,
            Duration::ZERO,
            Some((endpoint, still)),
            Replay::Safe,
        )
        .await?;
        Ok(())
    }

    async fn account_label_for_opt(
        &self,
        bound: Option<([u8; 16], Gate<'_>)>,
        request_id: [u8; 16],
        label: &str,
    ) -> Result<(), Failure> {
        if !proto::valid_label(label) {
            return Err(Failure::local(
                "label_invalid",
                "a label is 1 to 64 bytes with no control characters",
            ));
        }
        let body = proto::label_request(&request_id, label);
        self.bearer_bound(
            "/v1/account/label",
            Some(&body),
            ACCOUNT_MINOR,
            Duration::ZERO,
            bound,
            Replay::Safe,
        )
        .await?;
        Ok(())
    }
}

/// The `account/approvals` answer (§16), as served: unchecked.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Approvals {
    /// Approval envelopes naming this endpoint (key 1).
    pub approvals: Vec<Vec<u8>>,
    /// The labels the account's computers set (key 2), by endpoint id. A
    /// label that is not valid text for one is left out.
    pub labels: Vec<([u8; 16], String)>,
}

impl Approvals {
    fn read(answer: &proto::Answer) -> Result<Self, Failure> {
        let approvals = answer
            .array(1)?
            .into_iter()
            .map(|v| match v {
                Value::Bytes(b) => Ok(b),
                _ => Err(Failure::Bad("approval is not bytes".into())),
            })
            .collect::<Result<Vec<_>, _>>()?;
        let mut labels = Vec::new();
        for m in answer.maps(2)? {
            let endpoint = m.fixed::<16>(1)?;
            let label = m.text(2)?;
            if proto::valid_label(&label) {
                labels.push((endpoint, label));
            }
        }
        Ok(Self { approvals, labels })
    }
}
