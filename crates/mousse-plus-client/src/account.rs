//! The account trust routes (`docs/account-trust-design.md` §4.4), at API
//! minor 1. The bytes they carry are checked by `mousse_net_core::account`;
//! this module only moves them.

use std::time::Duration;

use mousse_net_core::cbor::Value;

use crate::client::{Failure, Plus};
use crate::http::Gate;
use crate::proto::map;

/// The API minor that serves account trust.
pub const ACCOUNT_MINOR: u32 = 1;

/// The longest wait a device list request may ask for (§4.4).
pub const DEVICES_WAIT_MAX_SECS: u64 = 50;

impl Plus {
    /// `GET /v1/account` at 1.1: this endpoint's account id (key 6) and its
    /// own endpoint id (key 4).
    pub async fn account_ids(&self) -> Result<([u8; 16], [u8; 16]), Failure> {
        let answer = self
            .bearer_at("/v1/account", None, ACCOUNT_MINOR, Duration::ZERO)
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
        let body = map(vec![
            (1, Value::Bytes(request_id.to_vec())),
            (2, Value::Bytes(envelope.to_vec())),
        ]);
        self.bearer_bound(
            "/v1/account/member",
            Some(&body),
            ACCOUNT_MINOR,
            Duration::ZERO,
            bound,
        )
        .await?;
        Ok(())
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

    async fn devices(
        &self,
        bound: Option<([u8; 16], Gate<'_>)>,
        known: Option<(u64, u64)>,
        wait_secs: u64,
    ) -> Result<Vec<u8>, Failure> {
        let wait = wait_secs.min(DEVICES_WAIT_MAX_SECS);
        let mut fields = Vec::new();
        if let Some((epoch, sequence)) = known {
            fields.push((1, Value::Uint(epoch)));
            fields.push((2, Value::Uint(sequence)));
        }
        if wait > 0 {
            fields.push((3, Value::Uint(wait)));
        }
        let body = map(fields);
        let answer = self
            .bearer_bound(
                "/v1/account/devices",
                Some(&body),
                ACCOUNT_MINOR,
                Duration::from_secs(wait),
                bound,
            )
            .await?;
        Ok(answer.bytes(1)?)
    }
}
