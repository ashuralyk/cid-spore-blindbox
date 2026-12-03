#![cfg(test)]
//! Host + optional RISC-V guest tests for the Spore blindbox Process.
//!
//! Default `cargo test` covers policy and filter request framing without an ELF.
//! Ignored guest tests need `make build`. `make test` also enables the `vm`
//! feature, which runs the Process and the deployed testnet CID and Spore
//! binaries in a local CKB VM.

#[cfg(feature = "vm")]
mod vm;

use cid_intention_filter::{
    decode_filter_request, encode_filter_request, encode_filter_response, FilterCell,
    FilterRequest, FILTER_ACCEPTED, FILTER_DEPOSIT_BELOW_MINIMUM, FILTER_MALFORMED_DIGEST,
    FILTER_UNSUPPORTED_ASSET,
};
use cid_protocol::{
    CidArgs, Payload, Script, SCRIPT_HASH_TYPE_DATA1, SCRIPT_HASH_TYPE_DATA2,
    SCRIPT_HASH_TYPE_TYPE, XUDT_CODE_HASH,
};
use cid_spore_blindbox_policy::{
    classify_intention, occupied_shannons, BlindboxPayload, BoxOutPoint, CID_V0_1_4_DATA_HASH,
    MIN_DEPOSIT_CAPACITY,
};

fn payload() -> BlindboxPayload {
    BlindboxPayload {
        beneficiary: Script {
            code_hash: [0xBE; 32],
            hash_type: 1,
            args: vec![1],
        },
        box_out_point: BoxOutPoint {
            tx_hash: [0x44; 32],
            index: 0,
        },
    }
}

fn intention_lock(pth: [u8; 32], payload: BlindboxPayload) -> Script {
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
fn filter_wire_roundtrip() {
    let req = FilterRequest {
        cells: vec![FilterCell {
            out_point: vec![1, 2, 3],
            output: vec![4, 5],
            data: vec![],
        }],
    };
    let bytes = encode_filter_request(&req).unwrap();
    assert_eq!(decode_filter_request(&bytes).unwrap(), req);
    let resp = encode_filter_response(&[FILTER_ACCEPTED]).unwrap();
    assert_eq!(resp[4] as i8, FILTER_ACCEPTED);
}

#[test]
fn spent_box_payload_is_still_filter_accepted() {
    let lock = intention_lock([0xA1; 32], payload());
    assert_eq!(
        classify_intention(&lock, MIN_DEPOSIT_CAPACITY, None, &[]),
        FILTER_ACCEPTED
    );
}

#[test]
fn filter_rejects_the_intention_cid_lock_as_beneficiary() {
    let mut payload = payload();
    payload.beneficiary = Script {
        code_hash: [0xC1; 32],
        hash_type: SCRIPT_HASH_TYPE_TYPE,
        args: vec![],
    };
    let lock = intention_lock([0xA1; 32], payload);
    assert_eq!(
        classify_intention(&lock, MIN_DEPOSIT_CAPACITY, None, &[]),
        FILTER_MALFORMED_DIGEST
    );
}

#[test]
fn filter_rejects_all_data_hash_aliases_of_testnet_cid() {
    for hash_type in [0, SCRIPT_HASH_TYPE_DATA1, SCRIPT_HASH_TYPE_DATA2] {
        let mut payload = payload();
        payload.beneficiary.code_hash = CID_V0_1_4_DATA_HASH;
        payload.beneficiary.hash_type = hash_type;
        let lock = intention_lock([0xA1; 32], payload);
        assert_eq!(
            classify_intention(&lock, MIN_DEPOSIT_CAPACITY, None, &[]),
            FILTER_MALFORMED_DIGEST
        );
    }
}

#[test]
fn filter_rejects_a_data_bound_cid_lock_across_vm_versions() {
    let mut payload = payload();
    payload.beneficiary.code_hash = [0xC1; 32];
    payload.beneficiary.hash_type = SCRIPT_HASH_TYPE_DATA2;
    let mut lock = intention_lock([0xA1; 32], payload);
    lock.hash_type = SCRIPT_HASH_TYPE_DATA1;
    assert_eq!(
        classify_intention(&lock, MIN_DEPOSIT_CAPACITY, None, &[]),
        FILTER_MALFORMED_DIGEST
    );
}

#[test]
fn filter_accepts_data2_with_the_same_bytes_as_the_cid_type_hash() {
    let mut payload = payload();
    payload.beneficiary.code_hash = [0xC1; 32];
    payload.beneficiary.hash_type = SCRIPT_HASH_TYPE_DATA2;
    let lock = intention_lock([0xA1; 32], payload);
    assert_eq!(
        classify_intention(&lock, MIN_DEPOSIT_CAPACITY, None, &[]),
        FILTER_ACCEPTED
    );
}

#[test]
fn xudt_intention_is_unsupported() {
    let lock = intention_lock([0xA1; 32], payload());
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
}

#[test]
fn low_deposit_is_reason_five() {
    let lock = intention_lock([0xA1; 32], payload());
    assert_eq!(
        classify_intention(&lock, MIN_DEPOSIT_CAPACITY - 1, None, &[]),
        FILTER_DEPOSIT_BELOW_MINIMUM
    );
}

#[test]
fn occupied_formula_matches_ckb_types() {
    use ckb_types::packed::{CellOutput, Script};
    use ckb_types::prelude::*;

    let lock = Script::new_builder()
        .code_hash([0x11u8; 32].pack())
        .hash_type(1u8.into())
        .args([1u8, 2, 3].pack())
        .build();
    let typ = Script::new_builder()
        .code_hash([0x22u8; 32].pack())
        .hash_type(2u8.into())
        .args([0u8; 32].as_slice().pack())
        .build();
    let with_type = CellOutput::new_builder()
        .capacity(100u64.pack())
        .lock(lock)
        .type_(Some(typ).pack())
        .build();
    let data_len = 10usize;
    let consensus = with_type
        .occupied_capacity(ckb_types::core::Capacity::bytes(data_len).unwrap())
        .unwrap();
    assert_eq!(consensus.as_u64(), occupied_shannons(3, Some(32), data_len));

    let bare_lock = Script::new_builder()
        .code_hash([0x11u8; 32].pack())
        .hash_type(1u8.into())
        .args(Vec::<u8>::new().pack())
        .build();
    let bare = CellOutput::new_builder()
        .capacity(100u64.pack())
        .lock(bare_lock)
        .build();
    let bare_consensus = bare
        .occupied_capacity(ckb_types::core::Capacity::bytes(0).unwrap())
        .unwrap();
    assert_eq!(bare_consensus.as_u64(), occupied_shannons(0, None, 0));
}

#[test]
fn garbage_payload_is_reason_six() {
    let args = CidArgs::new(
        [0xA1; 32],
        Script::default(),
        Payload {
            data: vec![0xff, 0x00],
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

fn load_process_binary() -> Option<Vec<u8>> {
    if let Ok(p) = std::env::var("CID_SPORE_BLINDBOX_PATH") {
        return std::fs::read(p).ok();
    }
    let here = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let candidates = [
        here.join("../build/release/cid_spore_blindbox_process"),
        here.join("../target/riscv64imac-unknown-none-elf/release/cid_spore_blindbox_process"),
    ];
    for p in candidates {
        if p.exists() {
            return std::fs::read(p).ok();
        }
    }
    None
}

#[cfg(test)]
mod guest {
    use super::load_process_binary;
    use cid_intention_filter::{
        encode_filter_request, FilterCell, FilterRequest, FILTER_ACCEPTED,
        FILTER_DEPOSIT_BELOW_MINIMUM,
    };
    use cid_process_executor::{
        intention_draft_cell, process_draft_cell, ExecutorError, MockHost, ProcessExecutor,
    };
    use cid_protocol::{CidArgs, Payload, Script as CidScript, TYPE_ID_CODE_HASH};
    use cid_spore_blindbox_policy::{
        treasury_lock, BlindboxPayload, BoxOutPoint, ProcessLockArgs, MIN_DEPOSIT_CAPACITY,
        SPORE_TESTNET_DEP_TX_HASH, SPORE_TYPE_CODE_HASH_TESTNET,
    };
    use ckb_types::packed::{
        Byte32, CellDep, CellInput, CellOutput, OutPoint, RawTransaction, Script, Transaction,
    };
    use ckb_types::prelude::*;

    const TEST_CID_CODE_HASH: [u8; 32] = [0xC1; 32];
    const TEST_CID_HASH_TYPE: u8 = 1;
    const PROCESS_CODE: [u8; 32] = [0xAA; 32];

    fn require_bin() -> Vec<u8> {
        load_process_binary().unwrap_or_else(|| {
            panic!(
                "cid_spore_blindbox_process ELF missing. Run `make build` or set CID_SPORE_BLINDBOX_PATH."
            )
        })
    }

    fn type_id_script(tag: &[u8]) -> Script {
        let mut args = [0u8; 32];
        let n = tag.len().min(32);
        args[..n].copy_from_slice(&tag[..n]);
        Script::new_builder()
            .code_hash(Byte32::from_slice(&TYPE_ID_CODE_HASH).unwrap())
            .hash_type(1u8.into())
            .args(args.as_slice().pack())
            .build()
    }

    fn process_lock(salt: &[u8]) -> Script {
        let args = ProcessLockArgs::new(TEST_CID_CODE_HASH, TEST_CID_HASH_TYPE, salt.to_vec())
            .encode()
            .unwrap();
        Script::new_builder()
            .code_hash(Byte32::from_slice(&PROCESS_CODE).unwrap())
            .hash_type(1u8.into())
            .args(args.pack())
            .build()
    }

    fn inventory_lock(state_type_hash: [u8; 32], minimum_price: u64) -> Script {
        let args = ProcessLockArgs::inventory(
            TEST_CID_CODE_HASH,
            TEST_CID_HASH_TYPE,
            state_type_hash,
            minimum_price,
        )
        .encode()
        .unwrap();
        Script::new_builder()
            .code_hash(Byte32::from_slice(&PROCESS_CODE).unwrap())
            .hash_type(1u8.into())
            .args(args.pack())
            .build()
    }

    fn valid_payload(box_hash: [u8; 32]) -> BlindboxPayload {
        BlindboxPayload {
            beneficiary: CidScript {
                code_hash: [0xBE; 32],
                hash_type: 1,
                args: vec![0x01],
            },
            box_out_point: BoxOutPoint {
                tx_hash: box_hash,
                index: 0,
            },
        }
    }

    fn cid_intention_lock(pth: [u8; 32], payload: BlindboxPayload) -> Script {
        let data = payload.encode().unwrap();
        let args = CidArgs::new(pth, CidScript::default(), Payload { data })
            .encode()
            .unwrap();
        Script::new_builder()
            .code_hash(Byte32::from_slice(&TEST_CID_CODE_HASH).unwrap())
            .hash_type(TEST_CID_HASH_TYPE.into())
            .args(args.pack())
            .build()
    }

    fn spore_type() -> Script {
        Script::new_builder()
            .code_hash(Byte32::from_slice(&SPORE_TYPE_CODE_HASH_TESTNET).unwrap())
            .hash_type(2u8.into())
            .args([0x51u8; 32].to_vec().pack())
            .build()
    }

    fn packed_intention_output(lock: Script, cap: u64) -> Vec<u8> {
        CellOutput::new_builder()
            .capacity(cap.pack())
            .lock(lock)
            .build()
            .as_slice()
            .to_vec()
    }

    #[ignore = "requires RISC-V guest; run make test"]
    #[test]
    fn guest_batch_is_one_one() {
        let exec = ProcessExecutor::new(require_bin());
        assert_eq!(exec.get_batch_bounds().unwrap(), (1, 1));
    }

    #[ignore = "requires RISC-V guest; run make test"]
    #[test]
    fn guest_filter_accepts_valid_and_rejects_low_deposit_but_not_because_box_is_missing() {
        let exec = ProcessExecutor::new(require_bin());
        let type_id = type_id_script(b"blindbox-state");
        let pth: [u8; 32] = type_id.calc_script_hash().unpack();
        let lock = cid_intention_lock(pth, valid_payload([0xFF; 32]));
        let ok = packed_intention_output(lock.clone(), MIN_DEPOSIT_CAPACITY);
        let low = packed_intention_output(lock, MIN_DEPOSIT_CAPACITY - 1);
        let req = FilterRequest {
            cells: vec![
                FilterCell {
                    out_point: vec![1],
                    output: ok,
                    data: vec![],
                },
                FilterCell {
                    out_point: vec![2],
                    output: low,
                    data: vec![],
                },
            ],
        };
        let bytes = encode_filter_request(&req).unwrap();
        let reasons = exec.filter(&bytes).unwrap();
        assert_eq!(reasons, vec![FILTER_ACCEPTED, FILTER_DEPOSIT_BELOW_MINIMUM]);
    }

    fn seed_success_host() -> (MockHost, Vec<u8>, [u8; 32]) {
        seed_success(
            false,
            200_0000_0000,
            MIN_DEPOSIT_CAPACITY,
            b"spore-demo".to_vec(),
        )
    }

    fn spore_code_dep() -> CellDep {
        CellDep::new_builder()
            .out_point(
                OutPoint::new_builder()
                    .tx_hash(Byte32::from_slice(&SPORE_TESTNET_DEP_TX_HASH).unwrap())
                    .index(0u32.pack())
                    .build(),
            )
            .dep_type(0u8.into())
            .build()
    }

    fn seed_success(
        include_spore_dep: bool,
        box_capacity: u64,
        minimum_price: u64,
        box_data: Vec<u8>,
    ) -> (MockHost, Vec<u8>, [u8; 32]) {
        let type_id = type_id_script(b"blindbox-state");
        let pth: [u8; 32] = type_id.calc_script_hash().unpack();
        let box_hash = [0x44u8; 32];
        let payload = valid_payload(box_hash);

        let process_op = OutPoint::new_builder()
            .tx_hash(Byte32::from_slice(&[0x01; 32]).unwrap())
            .index(0u32.pack())
            .build();
        let intent_op = OutPoint::new_builder()
            .tx_hash(Byte32::from_slice(&[0x02; 32]).unwrap())
            .index(0u32.pack())
            .build();
        let box_op = OutPoint::new_builder()
            .tx_hash(Byte32::from_slice(&box_hash).unwrap())
            .index(0u32.pack())
            .build();

        let process_cell = process_draft_cell(
            process_op.clone(),
            process_lock(&[0x01]),
            type_id,
            300_0000_0000,
            vec![],
        );
        let intention_cell = intention_draft_cell(
            intent_op.clone(),
            cid_intention_lock(pth, payload),
            MIN_DEPOSIT_CAPACITY,
            None,
            vec![],
        );
        let box_output = CellOutput::new_builder()
            .capacity(box_capacity.pack())
            .lock(inventory_lock(pth, minimum_price))
            .type_(Some(spore_type()).pack())
            .build();

        let host = MockHost::new();
        host.insert_block_hash(0, [0xAB; 32]);
        host.insert_cell(
            process_cell.out_point.clone(),
            process_cell.output.clone(),
            process_cell.data.clone(),
        );
        host.insert_cell(
            intention_cell.out_point.clone(),
            intention_cell.output.clone(),
            intention_cell.data.clone(),
        );
        host.insert_cell(box_op, box_output, box_data);

        let cells = [intention_cell, process_cell];
        let inputs: Vec<CellInput> = cells
            .iter()
            .map(|c| {
                CellInput::new_builder()
                    .previous_output(c.out_point.clone())
                    .build()
            })
            .collect();
        let mut raw = RawTransaction::new_builder().inputs(inputs.pack());
        if include_spore_dep {
            raw = raw.cell_deps(vec![spore_code_dep()].pack());
        }
        let draft = Transaction::new_builder()
            .raw(raw.build())
            .build()
            .as_slice()
            .to_vec();
        (host, draft, pth)
    }

    #[ignore = "requires RISC-V guest; run make test"]
    #[test]
    fn guest_assemble_transfers_spore_and_pays_treasury() {
        let exec = ProcessExecutor::new(require_bin());
        let (host, draft, _) = seed_success_host();
        let assembled = exec.assemble(&draft, host).expect("assemble");
        assert_eq!(assembled.inputs.len(), 3, "intention + state + box");
        assert_eq!(assembled.outputs.len(), 3);
        assert_eq!(assembled.witnesses.len(), 3);
        let cobuild: Vec<u8> = assembled.witnesses[2].raw_data().to_vec();
        assert_eq!(
            &cobuild[..4],
            &cid_spore_blindbox_policy::WITNESS_LAYOUT_SIGHASH_ALL.to_le_bytes()
        );
        assert!(assembled.witnesses[0].raw_data().is_empty());
        assert!(assembled.witnesses[1].raw_data().is_empty());

        let payment = &assembled.outputs[1];
        let treasury = treasury_lock();
        let code: [u8; 32] = payment.lock().code_hash().unpack();
        assert_eq!(code, treasury.code_hash);
        let cap: u64 = payment.capacity().unpack();
        assert_eq!(cap, MIN_DEPOSIT_CAPACITY);
        assert!(payment.type_().to_opt().is_none());
        assert!(assembled.outputs_data[1].is_empty());

        let spore = &assembled.outputs[2];
        let b_code: [u8; 32] = spore.lock().code_hash().unpack();
        assert_eq!(b_code, [0xBE; 32]);
        let typ = spore.type_().to_opt().expect("spore type");
        let typ_code: [u8; 32] = typ.code_hash().unpack();
        assert_eq!(typ_code, SPORE_TYPE_CODE_HASH_TESTNET);
        assert_eq!(assembled.outputs_data[2], b"spore-demo");
        let spore_cap: u64 = spore.capacity().unpack();
        assert_eq!(spore_cap, 200_0000_0000, "spore capacity is not spent");
        assert!(
            assembled.outputs_data[0].is_empty(),
            "state data is unchanged"
        );

        let state_out: u64 = assembled.outputs[0].capacity().unpack();
        assert!(state_out < 300_0000_0000, "fee deducted from state only");
        assert_eq!(assembled.cell_deps.len(), 1, "spore code dep inserted");
        let dep_hash: [u8; 32] = assembled.cell_deps[0].out_point().tx_hash().unpack();
        let dep_index: u32 = assembled.cell_deps[0].out_point().index().unpack();
        assert_eq!(dep_hash, SPORE_TESTNET_DEP_TX_HASH);
        assert_eq!(dep_index, 0);
    }

    #[ignore = "requires RISC-V guest; run make test"]
    #[test]
    fn guest_assemble_does_not_duplicate_an_existing_spore_dep() {
        let exec = ProcessExecutor::new(require_bin());
        let (host, draft, _) = seed_success(
            true,
            200_0000_0000,
            MIN_DEPOSIT_CAPACITY,
            b"spore-demo".to_vec(),
        );
        let assembled = exec.assemble(&draft, host).expect("assemble");
        assert_eq!(assembled.cell_deps.len(), 1);
        let dep_hash: [u8; 32] = assembled.cell_deps[0].out_point().tx_hash().unpack();
        assert_eq!(dep_hash, SPORE_TESTNET_DEP_TX_HASH);
    }

    #[ignore = "requires RISC-V guest; run make test"]
    #[test]
    fn guest_rejects_payment_below_box_capacity() {
        let exec = ProcessExecutor::new(require_bin());
        let (host, draft, _) = seed_success(
            false,
            MIN_DEPOSIT_CAPACITY + 1,
            MIN_DEPOSIT_CAPACITY,
            vec![1],
        );
        assert!(matches!(
            exec.assemble(&draft, host),
            Err(ExecutorError::Incompatible(33))
        ));
    }

    #[ignore = "requires RISC-V guest; run make test"]
    #[test]
    fn guest_rejects_payment_below_listing_price() {
        let exec = ProcessExecutor::new(require_bin());
        let (host, draft, _) =
            seed_success(false, 200_0000_0000, MIN_DEPOSIT_CAPACITY + 1, vec![1]);
        assert!(matches!(
            exec.assemble(&draft, host),
            Err(ExecutorError::Incompatible(33))
        ));
    }

    #[ignore = "requires RISC-V guest; run make test"]
    #[test]
    fn guest_rejects_cid_beneficiaries_before_looking_up_the_box() {
        let exec = ProcessExecutor::new(require_bin());
        for (code_hash, hash_type) in [
            (TEST_CID_CODE_HASH, TEST_CID_HASH_TYPE),
            (super::CID_V0_1_4_DATA_HASH, super::SCRIPT_HASH_TYPE_DATA2),
        ] {
            let mut payload = valid_payload([0x44; 32]);
            payload.beneficiary.code_hash = code_hash;
            payload.beneficiary.hash_type = hash_type;
            let (host, draft, pth) = host_without_box(payload.clone());
            let out_point = Transaction::from_slice(&draft)
                .unwrap()
                .raw()
                .inputs()
                .get(0)
                .unwrap()
                .previous_output();
            let lock = cid_intention_lock(pth, payload);
            let request = encode_filter_request(&FilterRequest {
                cells: vec![FilterCell {
                    out_point: out_point.as_slice().to_vec(),
                    output: packed_intention_output(lock, MIN_DEPOSIT_CAPACITY),
                    data: vec![],
                }],
            })
            .unwrap();
            assert_eq!(
                exec.filter(&request).unwrap(),
                vec![super::FILTER_MALFORMED_DIGEST]
            );
            assert!(matches!(
                exec.assemble(&draft, host),
                Err(ExecutorError::Incompatible(32))
            ));
        }
    }

    fn host_without_box(payload: BlindboxPayload) -> (MockHost, Vec<u8>, [u8; 32]) {
        let type_id = type_id_script(b"blindbox-state");
        let pth: [u8; 32] = type_id.calc_script_hash().unpack();
        let process_op = OutPoint::new_builder()
            .tx_hash(Byte32::from_slice(&[0x01; 32]).unwrap())
            .index(0u32.pack())
            .build();
        let intent_op = OutPoint::new_builder()
            .tx_hash(Byte32::from_slice(&[0x02; 32]).unwrap())
            .index(0u32.pack())
            .build();
        let process_cell = process_draft_cell(
            process_op,
            process_lock(&[0x01]),
            type_id,
            300_0000_0000,
            vec![],
        );
        let intention_cell = intention_draft_cell(
            intent_op,
            cid_intention_lock(pth, payload),
            MIN_DEPOSIT_CAPACITY,
            None,
            vec![],
        );
        let draft = {
            let inputs = [
                CellInput::new_builder()
                    .previous_output(intention_cell.out_point.clone())
                    .build(),
                CellInput::new_builder()
                    .previous_output(process_cell.out_point.clone())
                    .build(),
            ];
            Transaction::new_builder()
                .raw(
                    RawTransaction::new_builder()
                        .inputs(inputs.into_iter().collect::<Vec<_>>().pack())
                        .build(),
                )
                .build()
                .as_slice()
                .to_vec()
        };
        let host = MockHost::new();
        host.insert_block_hash(0, [0xAB; 32]);
        host.insert_cell(
            process_cell.out_point,
            process_cell.output,
            process_cell.data,
        );
        host.insert_cell(
            intention_cell.out_point,
            intention_cell.output,
            intention_cell.data,
        );
        (host, draft, pth)
    }

    #[ignore = "requires RISC-V guest; run make test"]
    #[test]
    fn guest_assemble_fails_when_box_is_not_live_and_is_not_a_filter_refund() {
        let exec = ProcessExecutor::new(require_bin());
        let (host, draft, pth) = host_without_box(valid_payload([0x44; 32]));
        let lock = cid_intention_lock(pth, valid_payload([0x44; 32]));
        let output = packed_intention_output(lock, MIN_DEPOSIT_CAPACITY);
        let req = encode_filter_request(&FilterRequest {
            cells: vec![FilterCell {
                out_point: vec![9],
                output,
                data: vec![],
            }],
        })
        .unwrap();
        assert_eq!(exec.filter(&req).unwrap(), vec![FILTER_ACCEPTED]);

        let err = exec.assemble(&draft, host).expect_err("box missing");
        match err {
            ExecutorError::Incompatible(code) => {
                assert_eq!(code, 42, "expected BoxNotLive(42), got {code}");
            }
            other => panic!("expected Incompatible, got {other:?}"),
        }
    }

    #[ignore = "requires RISC-V guest; run make test"]
    #[test]
    fn guest_assemble_rejects_beneficiary_occupying_more_than_box_capacity() {
        let exec = ProcessExecutor::new(require_bin());
        let type_id = type_id_script(b"blindbox-state");
        let pth: [u8; 32] = type_id.calc_script_hash().unpack();
        let box_hash = [0x44u8; 32];
        let payload = BlindboxPayload {
            beneficiary: CidScript {
                code_hash: [0xBE; 32],
                hash_type: 1,
                args: vec![0xAB; 80],
            },
            box_out_point: BoxOutPoint {
                tx_hash: box_hash,
                index: 0,
            },
        };
        let process_op = OutPoint::new_builder()
            .tx_hash(Byte32::from_slice(&[0x01; 32]).unwrap())
            .index(0u32.pack())
            .build();
        let intent_op = OutPoint::new_builder()
            .tx_hash(Byte32::from_slice(&[0x02; 32]).unwrap())
            .index(0u32.pack())
            .build();
        let box_op = OutPoint::new_builder()
            .tx_hash(Byte32::from_slice(&box_hash).unwrap())
            .index(0u32.pack())
            .build();
        let process_cell = process_draft_cell(
            process_op,
            process_lock(&[0x01]),
            type_id,
            300_0000_0000,
            vec![],
        );
        let intention_cell = intention_draft_cell(
            intent_op,
            cid_intention_lock(pth, payload),
            MIN_DEPOSIT_CAPACITY,
            None,
            vec![],
        );
        // Beneficiary args are 80 bytes. Consensus occupied of that output is
        // 196 CKB, above this 160 CKB box, so assemble must refuse.
        let box_output = CellOutput::new_builder()
            .capacity(160_0000_0000u64.pack())
            .lock(inventory_lock(pth, MIN_DEPOSIT_CAPACITY))
            .type_(Some(spore_type()).pack())
            .build();
        let host = MockHost::new();
        host.insert_block_hash(0, [0xAB; 32]);
        host.insert_cell(
            process_cell.out_point.clone(),
            process_cell.output.clone(),
            process_cell.data.clone(),
        );
        host.insert_cell(
            intention_cell.out_point.clone(),
            intention_cell.output.clone(),
            intention_cell.data.clone(),
        );
        host.insert_cell(box_op, box_output, b"spore-demo".to_vec());
        let draft = {
            let inputs = [
                CellInput::new_builder()
                    .previous_output(intention_cell.out_point)
                    .build(),
                CellInput::new_builder()
                    .previous_output(process_cell.out_point)
                    .build(),
            ];
            Transaction::new_builder()
                .raw(
                    RawTransaction::new_builder()
                        .inputs(inputs.into_iter().collect::<Vec<_>>().pack())
                        .build(),
                )
                .build()
                .as_slice()
                .to_vec()
        };
        let err = exec
            .assemble(&draft, host)
            .expect_err("beneficiary occupied exceeds box capacity");
        match err {
            ExecutorError::Incompatible(code) => {
                assert_eq!(code, 37, "expected CapacityInsufficient(37), got {code}");
            }
            other => panic!("expected Incompatible, got {other:?}"),
        }
    }
}
