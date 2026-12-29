//! The Groups device binding (`mousse-account-groups-device-v1`, Spaces
//! `docs/groups-account-devices.md` §4, F3): a computer's identity key signs
//! that one Groups device key is its own in one Group.
//!
//! A standalone Groups server keeps an account device only while a verified
//! Plus list names it. The binding is how the server ties the Groups device
//! key that opens sessions to the Net identity the list names: the record
//! carries the account, endpoint and identity key the list must name, the
//! Groups device key (P-256, SEC1 uncompressed) and the 16-byte Group id.
//! It carries no server address or key: the server checks that the Group is
//! its own and that the device key is the one opening the session.
//!
//! Record keys: 1 domain, 2 account, 3 endpoint, 4 identity key, 5 Groups
//! device key, 6 Group id. Envelope `{1: record, 2: raw signature}`, signed
//! by key 4, as for a member statement.

use std::fmt;

use crate::account::{
    AccountError, AccountId, AccountKind, EndpointId, MemberStatement, VerifiedList, ID_LEN,
};
use crate::cbor::{self, Fields, Value};
use crate::identity::{
    IdentityPublicKey, IdentityRecord, IdentitySigner, PublicKey, RawSignature, SignerError,
};

/// Domain of a Groups device binding (identity-signed).
pub const GROUPS_DEVICE_DOMAIN: &str = "mousse-account-groups-device-v1";

/// Length of a Group id.
pub const GROUP_ID_LEN: usize = 16;

/// A Groups device binding.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GroupsDevice {
    /// The account the computer is on (key 2).
    pub account: AccountId,
    /// The computer's endpoint (key 3).
    pub endpoint: EndpointId,
    /// The identity key that signs the binding (key 4).
    pub identity: IdentityPublicKey,
    /// The Groups device key it binds (key 5).
    pub device_key: PublicKey,
    /// The Group (key 6).
    pub group: [u8; GROUP_ID_LEN],
}

impl GroupsDevice {
    /// The canonical CBOR of the record.
    pub fn to_cbor(&self) -> Vec<u8> {
        cbor::encode(&Value::Map(vec![
            (1, Value::Text(GROUPS_DEVICE_DOMAIN.to_owned())),
            (2, Value::Bytes(self.account.0.to_vec())),
            (3, Value::Bytes(self.endpoint.0.to_vec())),
            (4, Value::Bytes(self.identity.as_bytes().to_vec())),
            (5, Value::Bytes(self.device_key.as_bytes().to_vec())),
            (6, Value::Bytes(self.group.to_vec())),
        ]))
    }

    /// Parse a record: exactly keys 1 to 6, canonical.
    pub fn decode(bytes: &[u8]) -> Result<Self, AccountError> {
        let mut f = Fields::decode(bytes)?;
        if f.text(1)? != GROUPS_DEVICE_DOMAIN {
            return Err(AccountError::WrongDomain);
        }
        let account = AccountId(f.fixed::<ID_LEN>(2)?);
        let endpoint = EndpointId(f.fixed::<ID_LEN>(3)?);
        let identity = PublicKey::from_sec1(&f.bytes(4)?).map_err(|_| AccountError::BadKey)?;
        let device_key = PublicKey::from_sec1(&f.bytes(5)?).map_err(|_| AccountError::BadKey)?;
        let group = f.fixed::<GROUP_ID_LEN>(6)?;
        f.finish()?;
        Ok(Self {
            account,
            endpoint,
            identity,
            device_key,
            group,
        })
    }

    /// Whether `member` (a statement on a verified list) is the computer
    /// this binding is for: same account, endpoint and identity key.
    pub fn is_member(&self, member: &MemberStatement) -> bool {
        member.account == self.account
            && member.endpoint == self.endpoint
            && member.identity == self.identity
    }
}

impl IdentityRecord {
    /// The identity record for `binding`: the only way an identity key
    /// signs a Groups device binding.
    pub fn groups_device(binding: &GroupsDevice) -> Self {
        IdentityRecord::new(GROUPS_DEVICE_DOMAIN, binding.to_cbor())
    }
}

/// Why [`SignedGroupsDevice::sign`] failed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GroupsDeviceSignError {
    /// The key is not the binding's identity key.
    WrongSigner,
    /// The key store failed.
    Signer(SignerError),
}

impl fmt::Display for GroupsDeviceSignError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            GroupsDeviceSignError::WrongSigner => {
                f.write_str("the signer is not the binding's identity key")
            }
            GroupsDeviceSignError::Signer(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for GroupsDeviceSignError {}

/// A signed Groups device binding, its signature checked under key 4.
#[derive(Clone, PartialEq, Eq)]
pub struct SignedGroupsDevice {
    binding: GroupsDevice,
    envelope: Vec<u8>,
}

impl fmt::Debug for SignedGroupsDevice {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SignedGroupsDevice({:?})", self.binding.endpoint)
    }
}

fn envelope(record: &[u8], signature: &RawSignature) -> Vec<u8> {
    cbor::encode(&Value::Map(vec![
        (1, Value::Bytes(record.to_vec())),
        (2, Value::Bytes(signature.as_bytes().to_vec())),
    ]))
}

impl SignedGroupsDevice {
    /// Sign `binding` with the computer's identity key.
    pub fn sign(
        binding: GroupsDevice,
        signer: &dyn IdentitySigner,
    ) -> Result<Self, GroupsDeviceSignError> {
        if signer.public_key() != binding.identity {
            return Err(GroupsDeviceSignError::WrongSigner);
        }
        let record = IdentityRecord::groups_device(&binding);
        let signature = signer
            .sign(&record)
            .map_err(GroupsDeviceSignError::Signer)?;
        Ok(Self {
            envelope: envelope(record.as_bytes(), &signature),
            binding,
        })
    }

    /// Parse an envelope and check its signature under key 4.
    pub fn decode(bytes: &[u8]) -> Result<Self, AccountError> {
        let mut f = Fields::decode(bytes)?;
        let record = f.bytes(1)?;
        let signature =
            RawSignature::from_slice(&f.bytes(2)?).map_err(AccountError::BadSignature)?;
        f.finish()?;
        let binding = GroupsDevice::decode(&record)?;
        if cfg!(mousse_control = "groups-device-unsigned") {
            // Must-fail control (tests only): skip the signature check.
        } else {
            binding
                .identity
                .verify(&record, &signature)
                .map_err(AccountError::BadSignature)?;
        }
        Ok(Self {
            binding,
            envelope: envelope(&record, &signature),
        })
    }

    /// The binding.
    pub fn binding(&self) -> &GroupsDevice {
        &self.binding
    }

    /// The envelope bytes, as the Groups server receives them.
    pub fn envelope(&self) -> &[u8] {
        &self.envelope
    }
}

/// Why [`verify_groups_device`] refused a binding.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GroupsDeviceError {
    /// Malformed, or its signature does not verify.
    Format(AccountError),
    /// For another Group.
    Group,
    /// For another Groups device key.
    DeviceKey,
    /// The list does not name its computer (account, endpoint and identity
    /// key), or names it as a client app.
    NotListed,
}

impl fmt::Display for GroupsDeviceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            GroupsDeviceError::Format(e) => write!(f, "groups device binding: {e}"),
            GroupsDeviceError::Group => f.write_str("groups device binding is for another group"),
            GroupsDeviceError::DeviceKey => {
                f.write_str("groups device binding is for another device key")
            }
            GroupsDeviceError::NotListed => {
                f.write_str("groups device binding names no computer on the list")
            }
        }
    }
}

impl std::error::Error for GroupsDeviceError {}

/// Check a binding envelope for one Group and the Groups device key opening
/// the session, against a list that has passed
/// [`crate::account::verify_list_for_account`]: the identity signature,
/// the Group, the device key, and that the list names its computer as a
/// computer (kind 1).
pub fn verify_groups_device(
    binding: &[u8],
    list: &VerifiedList,
    group: &[u8; GROUP_ID_LEN],
    device_key: &PublicKey,
) -> Result<GroupsDevice, GroupsDeviceError> {
    let signed = SignedGroupsDevice::decode(binding).map_err(GroupsDeviceError::Format)?;
    let b = signed.binding;
    if &b.group != group {
        return Err(GroupsDeviceError::Group);
    }
    if &b.device_key != device_key {
        return Err(GroupsDeviceError::DeviceKey);
    }
    let listed = list.members.iter().any(|m| {
        let s = m.member.statement();
        b.is_member(s) && s.kind == AccountKind::Computer
    });
    if !listed {
        return Err(GroupsDeviceError::NotListed);
    }
    Ok(b)
}

#[cfg(test)]
mod tests {
    #[cfg(target_arch = "wasm32")]
    use wasm_bindgen_test::wasm_bindgen_test as test;

    use super::*;
    use crate::identity::SoftwareKey;
    use crate::time::UnixTime;

    fn soft(b: u8) -> SoftwareKey {
        SoftwareKey::from_secret_bytes(&[b; 32]).unwrap()
    }

    fn binding(identity: &SoftwareKey) -> GroupsDevice {
        GroupsDevice {
            account: AccountId([0xa1; ID_LEN]),
            endpoint: EndpointId([0x01; ID_LEN]),
            identity: identity.public_key(),
            device_key: soft(0x30).public_key(),
            group: [0x47; GROUP_ID_LEN],
        }
    }

    #[test]
    fn a_binding_signed_by_its_identity_key_round_trips() {
        let id = soft(0x10);
        let signed = SignedGroupsDevice::sign(binding(&id), &id).unwrap();
        let back = SignedGroupsDevice::decode(signed.envelope()).unwrap();
        assert_eq!(back, signed);
        assert_eq!(back.binding(), &binding(&id));
    }

    #[test]
    fn only_the_identity_key_may_sign_it() {
        let id = soft(0x10);
        assert_eq!(
            SignedGroupsDevice::sign(binding(&id), &soft(0x11)),
            Err(GroupsDeviceSignError::WrongSigner)
        );
    }

    #[test]
    fn a_changed_device_key_or_group_breaks_the_signature() {
        let id = soft(0x10);
        let signed = SignedGroupsDevice::sign(binding(&id), &id).unwrap();
        let mut f = Fields::decode(signed.envelope()).unwrap();
        let signature = f.bytes(2).unwrap();
        let changes: [fn(&mut GroupsDevice); 3] = [
            |b: &mut GroupsDevice| b.device_key = soft(0x31).public_key(),
            |b: &mut GroupsDevice| b.group = [0x48; GROUP_ID_LEN],
            |b: &mut GroupsDevice| b.endpoint = EndpointId([0x02; ID_LEN]),
        ];
        for change in changes {
            let mut other = binding(&id);
            change(&mut other);
            let forged = cbor::encode(&Value::Map(vec![
                (1, Value::Bytes(other.to_cbor())),
                (2, Value::Bytes(signature.clone())),
            ]));
            assert!(matches!(
                SignedGroupsDevice::decode(&forged),
                Err(AccountError::BadSignature(_))
            ));
        }
    }

    #[test]
    fn a_record_of_another_domain_is_refused() {
        // A member statement's bytes never parse as a binding.
        let id = soft(0x10);
        let statement = MemberStatement {
            account: AccountId([0xa1; ID_LEN]),
            endpoint: EndpointId([0x01; ID_LEN]),
            plus_key: soft(0x12).public_key(),
            identity: id.public_key(),
            agreement: soft(0x13).public_key(),
            kind: AccountKind::Computer,
            issued_at: UnixTime(1_790_000_000),
        };
        assert_eq!(
            GroupsDevice::decode(&statement.to_cbor()),
            Err(AccountError::WrongDomain)
        );
        assert!(crate::identity::IDENTITY_DOMAINS.contains(&GROUPS_DEVICE_DOMAIN));
    }

    #[test]
    fn it_matches_only_the_member_it_names() {
        let id = soft(0x10);
        let b = binding(&id);
        let mut member = MemberStatement {
            account: b.account,
            endpoint: b.endpoint,
            plus_key: soft(0x12).public_key(),
            identity: b.identity,
            agreement: soft(0x13).public_key(),
            kind: AccountKind::Computer,
            issued_at: UnixTime(1_790_000_000),
        };
        assert!(b.is_member(&member));
        member.endpoint = EndpointId([0x02; ID_LEN]);
        assert!(!b.is_member(&member));
        member.endpoint = b.endpoint;
        member.identity = soft(0x14).public_key();
        assert!(!b.is_member(&member));
        member.identity = b.identity;
        member.account = AccountId([0xa2; ID_LEN]);
        assert!(!b.is_member(&member));
    }

    #[test]
    fn verify_groups_device_needs_the_group_key_and_a_listed_computer() {
        use crate::account::{ListMember, Order, SignedMember, VerifiedList};
        let id = soft(0x10);
        let b = binding(&id);
        let statement = |kind| MemberStatement {
            account: b.account,
            endpoint: b.endpoint,
            plus_key: soft(0x12).public_key(),
            identity: b.identity,
            agreement: soft(0x13).public_key(),
            kind,
            issued_at: UnixTime(1_790_000_000),
        };
        let list_of = |kind| VerifiedList {
            order: Order {
                epoch: 1,
                sequence: 1,
            },
            issued_at: UnixTime(1_790_000_000),
            not_after: UnixTime(1_790_086_400),
            list_not_after: UnixTime(1_790_086_400),
            members: vec![ListMember {
                member: SignedMember::sign(statement(kind), &id).unwrap(),
                platform: "Windows x64".into(),
            }],
            members_digest: [0; 32],
        };
        let listed = list_of(AccountKind::Computer);
        let env = SignedGroupsDevice::sign(b.clone(), &id).unwrap();
        let key = b.device_key;
        assert_eq!(
            verify_groups_device(env.envelope(), &listed, &b.group, &key),
            Ok(b.clone())
        );
        assert_eq!(
            verify_groups_device(env.envelope(), &listed, &[0x48; GROUP_ID_LEN], &key),
            Err(GroupsDeviceError::Group)
        );
        assert_eq!(
            verify_groups_device(env.envelope(), &listed, &b.group, &soft(0x31).public_key()),
            Err(GroupsDeviceError::DeviceKey)
        );
        // Listed only as a client app, or not listed: refused.
        assert_eq!(
            verify_groups_device(
                env.envelope(),
                &list_of(AccountKind::ClientApp),
                &b.group,
                &key
            ),
            Err(GroupsDeviceError::NotListed)
        );
        let mut empty = listed.clone();
        empty.members.clear();
        assert_eq!(
            verify_groups_device(env.envelope(), &empty, &b.group, &key),
            Err(GroupsDeviceError::NotListed)
        );
    }
}
