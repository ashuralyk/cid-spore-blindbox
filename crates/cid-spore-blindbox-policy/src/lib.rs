//! Policy for the Spore blindbox Process (Process-owned, not inserted into CID lock).
//!
//! Version 1: pre-minted inventory transfer by specified OutPoint; pure CKB Intention;
//! payment goes to a hardcoded treasury lock; filter does not query whether the box is live, nor does it
//! classify "box already spent" as reason 4–7.

#![no_std]

extern crate alloc;

mod cobuild;
pub use cobuild::{
    pack_bytes, pack_table, pack_transfer_spore_witness, WITNESS_LAYOUT_SIGHASH_ALL,
};

use alloc::vec::Vec;
use cid_intention_filter::{
    FILTER_ACCEPTED, FILTER_DEPOSIT_BELOW_MINIMUM, FILTER_MALFORMED_DIGEST,
    FILTER_UNSUPPORTED_ASSET,
};
use cid_protocol::{CidArgs, CodecError, Script, XUDT_AMOUNT_LEN};

/// Minimum capacity for CKB Intention of this Process: 600 CKB. The protocol itself has no universal floor.
// Process-owned floor, not a CID protocol constant. Occupied capacity follows
// the consensus molecule size (`occupied_shannons`), which is larger than a
// raw args-length estimate. 600 CKB still covers an ordinary CKB Intention.
pub const MIN_DEPOSIT_CAPACITY: u64 = 600_0000_0000;

/// Fee rate aligned with testnet `min_fee_rate` (shannons / kB).
pub const FEE_RATE: u64 = 1000;

/// Inventory salt prefix, followed by state TYPE_ID script hash and minimum price.
pub const INVENTORY_SALT: &[u8] = b"inv";
/// Top-up state salt prefix, followed by the funder's lock script hash.
pub const TOP_UP_SALT: &[u8] = b"topup";

/// Supported total length of Spore cell data, including Molecule headers and fields.
pub const MAX_SPORE_DATA_LEN: usize = 128 * 1024;

/// filter rejects overly long CID lock args before molecule decoding, to avoid a single Intention exhausting the entire filter bucket.
pub const MAX_INTENTION_LOCK_ARGS_LEN: usize = 2048;

/// Published testnet CID v0.1.4 executable data hash, from the pinned deployment manifest.
pub const CID_V0_1_4_DATA_HASH: [u8; 32] = [
    0x81, 0x6d, 0x27, 0x9f, 0x64, 0xd0, 0x05, 0x33, 0xc6, 0x1a, 0x5c, 0x85, 0x1e, 0xd5, 0xce, 0x5c,
    0x62, 0x85, 0xc5, 0xdc, 0xc8, 0xb3, 0x25, 0x35, 0x05, 0x43, 0x2d, 0x05, 0xaa, 0x11, 0xe2, 0xa4,
];

/// Testnet Spore type script data hash (`hash_type = data1`).
/// Please verify once more before deployment at <https://docs.nervos.org/docs/ecosystem-scripts/spore-protocol>.
pub const SPORE_TYPE_CODE_HASH_TESTNET: [u8; 32] = [
    0x68, 0x5a, 0x60, 0x21, 0x93, 0x09, 0x02, 0x9d, 0x01, 0x31, 0x03, 0x11, 0xdb, 0xa9, 0x53, 0xd6,
    0x70, 0x29, 0x17, 0x0c, 0xa4, 0x84, 0x8a, 0x4f, 0xf6, 0x38, 0xe5, 0x70, 0x02, 0x13, 0x0a, 0x0d,
];

/// Mainnet Spore type script data hash (`hash_type = data1`).
pub const SPORE_TYPE_CODE_HASH_MAINNET: [u8; 32] = [
    0x4a, 0x4d, 0xce, 0x1d, 0xf3, 0xdf, 0xff, 0xf7, 0xf8, 0xb2, 0xcd, 0x7d, 0xff, 0x73, 0x03, 0xdf,
    0x3b, 0x61, 0x50, 0xc9, 0x78, 0x8c, 0xb7, 0x5d, 0xcf, 0x67, 0x47, 0x24, 0x71, 0x32, 0xb9, 0xf5,
];

/// Testnet Spore code cell (0.2.2-beta.2, redeployed 2026-11-25, data hash unchanged).
/// `dep_type = code`. Source: spore-contract `docs/VERSIONS.md` Current deployment.
pub const SPORE_TESTNET_DEP_TX_HASH: [u8; 32] = [
    0xe7, 0x1e, 0x3d, 0x37, 0x8a, 0xb5, 0x89, 0x68, 0x5c, 0xaf, 0xb9, 0xea, 0x7d, 0xa6, 0xbd, 0x42,
    0xc9, 0xb0, 0xb7, 0x70, 0x01, 0x6d, 0x32, 0xb7, 0x27, 0xa1, 0xe4, 0x11, 0x8a, 0xc8, 0xd6, 0x80,
];
pub const SPORE_TESTNET_DEP_INDEX: u32 = 0;

/// Mainnet Spore code cell (0.2.2-beta.1). `dep_type = code`.
pub const SPORE_MAINNET_DEP_TX_HASH: [u8; 32] = [
    0x96, 0xb1, 0x98, 0xfb, 0x5d, 0xdb, 0xd1, 0xee, 0xd5, 0x7e, 0xd6, 0x67, 0x06, 0x8f, 0x1f, 0x1e,
    0x55, 0xd0, 0x79, 0x07, 0xb4, 0xc0, 0xdb, 0xd3, 0x86, 0x75, 0xa6, 0x9e, 0xa1, 0xb6, 0x98, 0x24,
];
pub const SPORE_MAINNET_DEP_INDEX: u32 = 0;

/// Outpoint of the Spore type code cell. assemble adds this entry when draft does not include it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SporeCodeDep {
    pub tx_hash: [u8; 32],
    pub index: u32,
}

/// Choose testnet or mainnet code cell based on the box type's code hash. Returns `None` for unknown hash.
pub fn spore_code_dep(type_code_hash: &[u8]) -> Option<SporeCodeDep> {
    if type_code_hash == SPORE_TYPE_CODE_HASH_TESTNET {
        Some(SporeCodeDep {
            tx_hash: SPORE_TESTNET_DEP_TX_HASH,
            index: SPORE_TESTNET_DEP_INDEX,
        })
    } else if type_code_hash == SPORE_TYPE_CODE_HASH_MAINNET {
        Some(SporeCodeDep {
            tx_hash: SPORE_MAINNET_DEP_TX_HASH,
            index: SPORE_MAINNET_DEP_INDEX,
        })
    } else {
        None
    }
}

/// Consensus occupied, same as `CellOutput::occupied_capacity`.
///
/// Capacity field 8 bytes + data length + lock (32 + 1 + args) + optional type (32 + 1 + args).
/// The molecule table header is not counted; CKB's occupied check uses this number.
/// `type_args_len = None` means there is no type script.
pub fn occupied_shannons(
    lock_args_len: usize,
    type_args_len: Option<usize>,
    data_len: usize,
) -> u64 {
    let mut bytes = 8usize
        .saturating_add(data_len)
        .saturating_add(32)
        .saturating_add(1)
        .saturating_add(lock_args_len);
    if let Some(n) = type_args_len {
        bytes = bytes.saturating_add(32).saturating_add(1).saturating_add(n);
    }
    (bytes as u64).saturating_mul(100_000_000)
}

/// Hardcoded demonstration treasury lock. Must be changed to the operator's own Script and recompiled before real use.
pub fn treasury_lock() -> Script {
    Script {
        code_hash: [0x71; 32],
        hash_type: 1,
        args: alloc::vec![b't', b'r', b'e', b'a', b's', b'u', b'r', b'y'],
    }
}

/// CKB `FeeRate(FEE_RATE).fee(serialized_size_in_block)`,
/// where `serialized_size_in_block = molecule_len + 4`.
#[inline]
pub fn fee_from_tx_molecule_len(molecule_len: u64) -> u64 {
    let weight = molecule_len.saturating_add(4);
    weight.saturating_mul(FEE_RATE) / 1000
}

#[inline]
pub fn is_supported_script_hash_type(hash_type: u8) -> bool {
    hash_type == cid_protocol::SCRIPT_HASH_TYPE_TYPE || is_data_hash_type(hash_type)
}

fn is_data_hash_type(hash_type: u8) -> bool {
    matches!(
        hash_type,
        0 | cid_protocol::SCRIPT_HASH_TYPE_DATA1 | cid_protocol::SCRIPT_HASH_TYPE_DATA2
    )
}

fn is_cid_beneficiary(beneficiary: &Script, intention_lock: &Script) -> bool {
    let beneficiary_uses_data_hash = is_data_hash_type(beneficiary.hash_type);
    if beneficiary_uses_data_hash && beneficiary.code_hash == CID_V0_1_4_DATA_HASH {
        return true;
    }
    beneficiary.code_hash == intention_lock.code_hash
        && (beneficiary.hash_type == intention_lock.hash_type
            || (beneficiary_uses_data_hash && is_data_hash_type(intention_lock.hash_type)))
}

/// Official Spore type (testnet or mainnet data1).
#[inline]
pub fn is_spore_type(code_hash: &[u8], hash_type: u8) -> bool {
    hash_type == cid_protocol::SCRIPT_HASH_TYPE_DATA1
        && (code_hash == SPORE_TYPE_CODE_HASH_TESTNET.as_slice()
            || code_hash == SPORE_TYPE_CODE_HASH_MAINNET.as_slice())
}

pub const PROCESS_LOCK_CID_CODE_HASH_LEN: usize = 32;
pub const PROCESS_LOCK_ARGS_MIN_LEN: usize = PROCESS_LOCK_CID_CODE_HASH_LEN + 1;

/// Process lock args consistent with the official backend registration convention:
/// `cid_code_hash[32] || cid_hash_type[1] || instance_salt[0..]`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProcessLockArgs {
    pub cid_code_hash: [u8; 32],
    pub cid_hash_type: u8,
    pub instance_salt: Vec<u8>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProcessLockArgsError {
    TooShort,
    UnsupportedHashType,
    LooksLikeCidIntention,
    InvalidInventorySalt,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InventoryTerms {
    pub state_type_hash: [u8; 32],
    pub minimum_price: u64,
}

impl InventoryTerms {
    pub fn accepts_payment(self, payment: u64, box_capacity: u64) -> bool {
        payment >= self.minimum_price.max(box_capacity)
    }
}

impl ProcessLockArgs {
    pub fn new(cid_code_hash: [u8; 32], cid_hash_type: u8, instance_salt: Vec<u8>) -> Self {
        Self {
            cid_code_hash,
            cid_hash_type,
            instance_salt,
        }
    }

    pub fn inventory(
        cid_code_hash: [u8; 32],
        cid_hash_type: u8,
        state_type_hash: [u8; 32],
        minimum_price: u64,
    ) -> Self {
        let mut salt = INVENTORY_SALT.to_vec();
        salt.extend_from_slice(&state_type_hash);
        salt.extend_from_slice(&minimum_price.to_le_bytes());
        Self::new(cid_code_hash, cid_hash_type, salt)
    }

    pub fn is_inventory(&self) -> bool {
        self.instance_salt.starts_with(INVENTORY_SALT)
    }

    pub fn inventory_terms(&self) -> Option<InventoryTerms> {
        let terms = self.instance_salt.strip_prefix(INVENTORY_SALT)?;
        let (state_type_hash, price) = terms.split_at_checked(32)?;
        Some(InventoryTerms {
            state_type_hash: state_type_hash.try_into().ok()?,
            minimum_price: u64::from_le_bytes(price.try_into().ok()?),
        })
    }

    pub fn top_up_funder(&self) -> Option<[u8; 32]> {
        let salt = self.instance_salt.strip_prefix(TOP_UP_SALT)?;
        salt.get(..32)?.try_into().ok()
    }

    pub fn encode(&self) -> Result<Vec<u8>, ProcessLockArgsError> {
        if !is_supported_script_hash_type(self.cid_hash_type) {
            return Err(ProcessLockArgsError::UnsupportedHashType);
        }
        if self.is_inventory() && self.inventory_terms().is_none() {
            return Err(ProcessLockArgsError::InvalidInventorySalt);
        }
        let mut out = Vec::with_capacity(PROCESS_LOCK_ARGS_MIN_LEN + self.instance_salt.len());
        out.extend_from_slice(&self.cid_code_hash);
        out.push(self.cid_hash_type);
        out.extend_from_slice(&self.instance_salt);
        if CidArgs::decode(&out).is_ok() {
            return Err(ProcessLockArgsError::LooksLikeCidIntention);
        }
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, ProcessLockArgsError> {
        if bytes.len() < PROCESS_LOCK_ARGS_MIN_LEN {
            return Err(ProcessLockArgsError::TooShort);
        }
        if CidArgs::decode(bytes).is_ok() {
            return Err(ProcessLockArgsError::LooksLikeCidIntention);
        }
        let mut cid_code_hash = [0u8; 32];
        cid_code_hash.copy_from_slice(&bytes[..PROCESS_LOCK_CID_CODE_HASH_LEN]);
        let cid_hash_type = bytes[PROCESS_LOCK_CID_CODE_HASH_LEN];
        if !is_supported_script_hash_type(cid_hash_type) {
            return Err(ProcessLockArgsError::UnsupportedHashType);
        }
        let args = Self::new(
            cid_code_hash,
            cid_hash_type,
            bytes[PROCESS_LOCK_ARGS_MIN_LEN..].to_vec(),
        );
        if args.is_inventory() && args.inventory_terms().is_none() {
            return Err(ProcessLockArgsError::InvalidInventorySalt);
        }
        Ok(args)
    }

    #[inline]
    pub fn matches_intention_lock(&self, lock_code_hash: &[u8; 32], lock_hash_type: u8) -> bool {
        lock_code_hash == &self.cid_code_hash && lock_hash_type == self.cid_hash_type
    }
}

/// Intention payload: beneficiary Script + target blindbox OutPoint.
#[derive(serde::Serialize, serde::Deserialize, Clone, Debug, PartialEq, Eq, Default)]
pub struct BoxOutPoint {
    pub tx_hash: [u8; 32],
    pub index: u32,
}

#[derive(serde::Serialize, serde::Deserialize, Clone, Debug, PartialEq, Eq, Default)]
pub struct BlindboxPayload {
    pub beneficiary: Script,
    pub box_out_point: BoxOutPoint,
}

impl BlindboxPayload {
    pub fn encode(&self) -> Result<Vec<u8>, CodecError> {
        serde_molecule::to_vec(self, false).map_err(|_| CodecError::Encode)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, CodecError> {
        serde_molecule::from_slice(bytes, false).map_err(|_| CodecError::Decode)
    }
}

/// Whether the inventory box satisfies the transfer prerequisite (does not check if it is live; that is assemble's HostQuery).
pub fn classify_box_cell(
    lock: &Script,
    type_script: Option<TypeRef>,
    data: &[u8],
    state_args: &ProcessLockArgs,
    state_type_hash: &[u8; 32],
) -> Result<InventoryTerms, BoxCellError> {
    let got = ProcessLockArgs::decode(&lock.args).map_err(|_| BoxCellError::LockArgs)?;
    let terms = got.inventory_terms().ok_or(BoxCellError::NotInventory)?;
    // CID identity lives in args. The cell's lock.hash_type is the Process
    // code hash_type (normally `type` / 1) and is checked by assemble/verify
    // against the Process binary.
    if got.cid_code_hash != state_args.cid_code_hash
        || got.cid_hash_type != state_args.cid_hash_type
        || terms.state_type_hash != *state_type_hash
    {
        return Err(BoxCellError::NotInventory);
    }
    let Some((code_hash, hash_type, type_args)) = type_script else {
        return Err(BoxCellError::NotSpore);
    };
    // Spore ID is the type args. The live script reads the first 32 bytes.
    if !is_spore_type(code_hash, hash_type) || type_args.len() != 32 {
        return Err(BoxCellError::NotSpore);
    }
    if data.is_empty() {
        return Err(BoxCellError::EmptyData);
    }
    if data.len() > MAX_SPORE_DATA_LEN {
        return Err(BoxCellError::DataTooLarge);
    }
    Ok(terms)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BoxCellError {
    LockArgs,
    NotInventory,
    NotSpore,
    EmptyData,
    DataTooLarge,
}

/// Business classification based only on the Intention itself. Does not query whether the target OutPoint is live.
pub fn classify_intention(
    lock: &Script,
    capacity: u64,
    type_script: Option<(&[u8; 32], u8)>,
    data: &[u8],
) -> i8 {
    if lock.args.len() > MAX_INTENTION_LOCK_ARGS_LEN {
        return FILTER_MALFORMED_DIGEST;
    }
    let Ok(cid) = CidArgs::decode(&lock.args) else {
        return FILTER_MALFORMED_DIGEST;
    };
    let Ok(payload) = BlindboxPayload::decode(&cid.entry.payload.data) else {
        return FILTER_MALFORMED_DIGEST;
    };
    if !is_supported_script_hash_type(payload.beneficiary.hash_type)
        || is_cid_beneficiary(&payload.beneficiary, lock)
    {
        return FILTER_MALFORMED_DIGEST;
    }

    match type_script {
        None => {
            if !data.is_empty() {
                return FILTER_UNSUPPORTED_ASSET;
            }
            if capacity < MIN_DEPOSIT_CAPACITY {
                return FILTER_DEPOSIT_BELOW_MINIMUM;
            }
            let occupied = occupied_shannons(lock.args.len(), None, 0);
            if capacity <= occupied {
                return FILTER_UNSUPPORTED_ASSET;
            }
        }
        Some(_) => {
            // Version 1 only accepts pure CKB. xUDT / Spore are both treated as unsupported Intention assets.
            let _ = XUDT_AMOUNT_LEN;
            return FILTER_UNSUPPORTED_ASSET;
        }
    }

    FILTER_ACCEPTED
}

/// Payment must arrive at the hardcoded treasury unchanged (no type, empty data, capacity equal to Intention).
pub fn payment_matches_treasury(
    lock: &Script,
    capacity: u64,
    type_is_some: bool,
    data: &[u8],
    expected: u64,
) -> bool {
    *lock == treasury_lock() && !type_is_some && data.is_empty() && capacity == expected
}

/// Type script identity used when comparing a Spore transfer.
/// The third field is type args (Spore ID). Code hash + hash_type alone is not enough.
pub type TypeRef<'a> = (&'a [u8; 32], u8, &'a [u8]);

/// Spore transfer: except for lock changing to beneficiary, type (including args / Spore ID), data, capacity must remain unchanged.
#[allow(clippy::too_many_arguments)]
pub fn spore_transfer_matches(
    out_lock: &Script,
    out_capacity: u64,
    out_type: Option<TypeRef>,
    out_data: &[u8],
    beneficiary: &Script,
    in_capacity: u64,
    in_type: Option<TypeRef>,
    in_data: &[u8],
) -> bool {
    out_lock == beneficiary
        && out_capacity == in_capacity
        && out_type == in_type
        && out_data == in_data
}

#[cfg(test)]
mod tests {
    use super::*;
    use cid_protocol::{Payload, SCRIPT_HASH_TYPE_TYPE, XUDT_CODE_HASH};

    fn beneficiary() -> Script {
        Script {
            code_hash: [0xBE; 32],
            hash_type: 1,
            args: alloc::vec![1],
        }
    }

    fn payload() -> BlindboxPayload {
        BlindboxPayload {
            beneficiary: beneficiary(),
            box_out_point: BoxOutPoint {
                tx_hash: [0x44; 32],
                index: 2,
            },
        }
    }

    fn lock_for(pth: [u8; 32], payload: BlindboxPayload) -> Script {
        let data = payload.encode().unwrap();
        let args = CidArgs::new(pth, Script::default(), Payload { data })
            .encode()
            .unwrap();
        Script {
            code_hash: [0xC1; 32],
            hash_type: SCRIPT_HASH_TYPE_TYPE,
            args,
        }
    }

    #[test]
    fn payload_roundtrip() {
        let p = payload();
        assert_eq!(BlindboxPayload::decode(&p.encode().unwrap()).unwrap(), p);
    }

    #[test]
    fn spore_type_args_are_part_of_transfer_identity() {
        let bene = beneficiary();
        let code = SPORE_TYPE_CODE_HASH_TESTNET;
        let data = b"spore-demo".as_slice();
        let id_a: &[u8] = &[0x51; 32];
        let id_b: &[u8] = &[0x52; 32];
        assert!(spore_transfer_matches(
            &bene,
            200_0000_0000,
            Some((&code, 2, id_a)),
            data,
            &bene,
            200_0000_0000,
            Some((&code, 2, id_a)),
            data,
        ));
        assert!(!spore_transfer_matches(
            &bene,
            200_0000_0000,
            Some((&code, 2, id_b)),
            data,
            &bene,
            200_0000_0000,
            Some((&code, 2, id_a)),
            data,
        ));
    }

    #[test]
    fn accepts_ckb_at_minimum() {
        let lock = lock_for([0xA1; 32], payload());
        assert_eq!(
            classify_intention(&lock, MIN_DEPOSIT_CAPACITY, None, &[]),
            FILTER_ACCEPTED
        );
    }

    #[test]
    fn filter_accepts_even_if_box_outpoint_looks_spent() {
        // filter does not check live. Any OutPoint that can be decoded may be accepted.
        let mut p = payload();
        p.box_out_point.tx_hash = [0xFF; 32];
        let lock = lock_for([0xA1; 32], p);
        assert_eq!(
            classify_intention(&lock, MIN_DEPOSIT_CAPACITY, None, &[]),
            FILTER_ACCEPTED
        );
    }

    #[test]
    fn rejects_below_min_deposit() {
        let lock = lock_for([0xA1; 32], payload());
        assert_eq!(
            classify_intention(&lock, MIN_DEPOSIT_CAPACITY - 1, None, &[]),
            FILTER_DEPOSIT_BELOW_MINIMUM
        );
    }

    #[test]
    fn rejects_malformed_payload() {
        let args = CidArgs::new(
            [0xA1; 32],
            Script::default(),
            Payload {
                data: alloc::vec![0x01, 0x02],
            },
        )
        .encode()
        .unwrap();
        let lock = Script {
            code_hash: [0xC1; 32],
            hash_type: SCRIPT_HASH_TYPE_TYPE,
            args,
        };
        assert_eq!(
            classify_intention(&lock, MIN_DEPOSIT_CAPACITY, None, &[]),
            FILTER_MALFORMED_DIGEST
        );
    }

    #[test]
    fn rejects_xudt_and_typed_assets() {
        let lock = lock_for([0xA1; 32], payload());
        let data = 1u128.to_le_bytes();
        assert_eq!(
            classify_intention(
                &lock,
                MIN_DEPOSIT_CAPACITY,
                Some((&XUDT_CODE_HASH, 2)),
                &data
            ),
            FILTER_UNSUPPORTED_ASSET
        );
        assert_eq!(
            classify_intention(
                &lock,
                MIN_DEPOSIT_CAPACITY,
                Some((&SPORE_TYPE_CODE_HASH_TESTNET, 2)),
                &[1, 2, 3]
            ),
            FILTER_UNSUPPORTED_ASSET
        );
    }

    #[test]
    fn rejects_ckb_with_data() {
        let lock = lock_for([0xA1; 32], payload());
        assert_eq!(
            classify_intention(&lock, MIN_DEPOSIT_CAPACITY, None, &[1]),
            FILTER_UNSUPPORTED_ASSET
        );
    }

    #[test]
    fn process_lock_args_inventory_and_roundtrip() {
        let state = ProcessLockArgs::new([0xC1; 32], 1, alloc::vec![0x01]);
        let inv = ProcessLockArgs::inventory([0xC1; 32], 1, [0x32; 32], MIN_DEPOSIT_CAPACITY);
        assert!(!state.is_inventory());
        assert!(inv.is_inventory());
        assert_ne!(state.encode().unwrap(), inv.encode().unwrap());
        assert_eq!(
            ProcessLockArgs::decode(&inv.encode().unwrap()).unwrap(),
            inv
        );
    }

    #[test]
    fn classify_box_requires_inventory_and_spore() {
        let inv = ProcessLockArgs::inventory([0xC1; 32], 1, [0x32; 32], MIN_DEPOSIT_CAPACITY);
        let lock = Script {
            code_hash: [0xAA; 32],
            hash_type: 1,
            args: inv.encode().unwrap(),
        };
        let spore_id = &[0x51u8; 32];
        assert_eq!(
            classify_box_cell(
                &lock,
                Some((&SPORE_TYPE_CODE_HASH_TESTNET, 2, spore_id)),
                &[1],
                &inv,
                &[0x32; 32],
            ),
            Ok(InventoryTerms {
                state_type_hash: [0x32; 32],
                minimum_price: MIN_DEPOSIT_CAPACITY,
            })
        );
        assert_eq!(
            classify_box_cell(
                &lock,
                Some((&SPORE_TYPE_CODE_HASH_TESTNET, 2, spore_id)),
                &[1],
                &inv,
                &[0x33; 32],
            ),
            Err(BoxCellError::NotInventory)
        );
        assert_eq!(
            classify_box_cell(
                &lock,
                Some((&SPORE_TYPE_CODE_HASH_TESTNET, 2, &[1])),
                &[1],
                &inv,
                &[0x32; 32],
            ),
            Err(BoxCellError::NotSpore)
        );
        assert_eq!(
            classify_box_cell(&lock, None, &[1], &inv, &[0x32; 32]),
            Err(BoxCellError::NotSpore)
        );
        let state_lock = Script {
            code_hash: [0xAA; 32],
            hash_type: 1,
            args: ProcessLockArgs::new([0xC1; 32], 1, alloc::vec![0x01])
                .encode()
                .unwrap(),
        };
        assert_eq!(
            classify_box_cell(
                &state_lock,
                Some((&SPORE_TYPE_CODE_HASH_TESTNET, 2, &[0x51u8; 32])),
                &[1],
                &inv,
                &[0x32; 32],
            ),
            Err(BoxCellError::NotInventory)
        );
    }

    #[test]
    fn treasury_and_spore_match_helpers() {
        let tre = treasury_lock();
        assert!(payment_matches_treasury(&tre, 100, false, &[], 100));
        assert!(!payment_matches_treasury(&tre, 99, false, &[], 100));
        let b = beneficiary();
        let spore_id: &[u8] = &[0x51; 32];
        assert!(spore_transfer_matches(
            &b,
            7,
            Some((&SPORE_TYPE_CODE_HASH_TESTNET, 2, spore_id)),
            &[9],
            &b,
            7,
            Some((&SPORE_TYPE_CODE_HASH_TESTNET, 2, spore_id)),
            &[9],
        ));
        assert!(!spore_transfer_matches(
            &b,
            7,
            Some((&SPORE_TYPE_CODE_HASH_TESTNET, 2, spore_id)),
            &[9],
            &b,
            7,
            Some((&SPORE_TYPE_CODE_HASH_TESTNET, 2, spore_id)),
            &[8],
        ));
    }

    #[test]
    fn oversized_lock_args_are_malformed() {
        let lock = Script {
            code_hash: [0xC1; 32],
            hash_type: SCRIPT_HASH_TYPE_TYPE,
            args: alloc::vec![0; MAX_INTENTION_LOCK_ARGS_LEN + 1],
        };
        assert_eq!(
            classify_intention(&lock, MIN_DEPOSIT_CAPACITY, None, &[]),
            FILTER_MALFORMED_DIGEST
        );
    }

    #[test]
    fn oversized_box_data_is_rejected() {
        let inv = ProcessLockArgs::inventory([0xC1; 32], 1, [0x32; 32], MIN_DEPOSIT_CAPACITY);
        let lock = Script {
            code_hash: [0xAA; 32],
            hash_type: 1,
            args: inv.encode().unwrap(),
        };
        let data = alloc::vec![1; MAX_SPORE_DATA_LEN + 1];
        assert_eq!(
            classify_box_cell(
                &lock,
                Some((&SPORE_TYPE_CODE_HASH_TESTNET, 2, &[0x51u8; 32])),
                &data,
                &inv,
                &[0x32; 32],
            ),
            Err(BoxCellError::DataTooLarge)
        );
    }

    #[test]
    fn fee_formula() {
        assert_eq!(fee_from_tx_molecule_len(1000), (1000 + 4) * FEE_RATE / 1000);
    }

    #[test]
    fn spore_dep_follows_type_code_hash() {
        let testnet = spore_code_dep(&SPORE_TYPE_CODE_HASH_TESTNET).unwrap();
        assert_eq!(testnet.tx_hash, SPORE_TESTNET_DEP_TX_HASH);
        assert_eq!(testnet.index, 0);
        let mainnet = spore_code_dep(&SPORE_TYPE_CODE_HASH_MAINNET).unwrap();
        assert_eq!(mainnet.tx_hash, SPORE_MAINNET_DEP_TX_HASH);
        assert!(spore_code_dep(&[0u8; 32]).is_none());
    }

    #[test]
    fn occupied_matches_consensus_formula() {
        // lock args 1, no type, no data: 8 + 32 + 1 + 1.
        assert_eq!(occupied_shannons(1, None, 0), 42 * 100_000_000);
        // lock args 1, type args 32, data 10: 8 + 10 + 34 + 65.
        assert_eq!(occupied_shannons(1, Some(32), 10), 117 * 100_000_000);
    }
}
