extern crate alloc;

use crate::classify::{
    classify_live_intention, classify_packed_intention, filter_reason_to_process_error,
    packed_to_script,
};
use crate::host::{self, HostCell};
use crate::ProcessError;
use alloc::vec;
use alloc::vec::Vec;
use cid_intention_filter::{
    decode_filter_request, encode_filter_response, read_capped_from, FILTER_ACCEPTED,
    FILTER_STDIN_MAX,
};
use cid_protocol::{is_type_id_script, CidArgs};
use cid_spore_blindbox_policy::{
    classify_box_cell, fee_from_tx_molecule_len, occupied_shannons, pack_transfer_spore_witness,
    spore_code_dep, treasury_lock, BlindboxPayload, ProcessLockArgs,
};
use ckb_cinnabar_verifier::ssri::{SsriArgs, SsriSource};
use ckb_std::ckb_types::packed::{
    Byte32, Bytes, CellDep, CellInput, CellOutput, OutPoint, RawTransaction, Script, Transaction,
};
use ckb_std::ckb_types::prelude::*;

const BATCH_MIN: u32 = 1;
const BATCH_MAX: u32 = 1;

pub fn batch_handler(
    _src: &SsriSource,
    _args: SsriArgs,
) -> core::result::Result<Vec<u8>, ProcessError> {
    let mut output = Vec::with_capacity(8);
    output.extend_from_slice(&BATCH_MIN.to_le_bytes());
    output.extend_from_slice(&BATCH_MAX.to_le_bytes());
    Ok(output)
}

/// Filter only inspects the Intention itself. It does not call HostQuery and does not return 4–7 because a box has been spent.
pub fn filter_handler(
    _src: &SsriSource,
    _args: SsriArgs,
) -> core::result::Result<Vec<u8>, ProcessError> {
    let raw = read_stdin_capped(FILTER_STDIN_MAX)?;
    if raw.is_empty() {
        return encode_filter_response(&[]).map_err(|_| ProcessError::ReadFailed);
    }
    let req = decode_filter_request(&raw).map_err(|_| ProcessError::ReadFailed)?;
    let mut reasons = Vec::with_capacity(req.cells.len());
    for cell in &req.cells {
        reasons.push(classify_packed_intention(&cell.output, &cell.data));
    }
    encode_filter_response(&reasons).map_err(|_| ProcessError::ReadFailed)
}

pub fn assemble_handler(
    _src: &SsriSource,
    _args: SsriArgs,
) -> core::result::Result<Vec<u8>, ProcessError> {
    let draft_bytes = read_stdin_capped(16384)?;
    let draft = Transaction::from_slice(&draft_bytes).map_err(|_| ProcessError::ReadFailed)?;
    let raw = draft.raw();

    let mut loaded = Vec::new();
    for input in raw.inputs().into_iter() {
        let cell = host::get_cell_by_out_point(&input.previous_output())?;
        loaded.push((input, cell));
    }
    let _ = host::block_hash(0);

    if loaded.len() != 2 {
        return Err(ProcessError::IncompatibleBatch);
    }

    let mut intention_idx = None;
    let mut process_idx = None;
    for (idx, (_input, cell)) in loaded.iter().enumerate() {
        let args = cell.output.lock().args().raw_data();
        if CidArgs::decode(&args).is_ok() {
            intention_idx = Some(idx);
        } else if cell.output.type_().is_some() {
            process_idx = Some(idx);
        }
    }
    let intention_idx = intention_idx.ok_or(ProcessError::IncompatibleBatch)?;
    let process_idx = process_idx.ok_or(ProcessError::ReadFailed)?;
    if intention_idx == process_idx {
        return Err(ProcessError::IncompatibleBatch);
    }

    let process = &loaded[process_idx].1;
    let typ = process.cell_type().ok_or(ProcessError::TypeIdInvalid)?;
    let typ_code: [u8; 32] = typ.code_hash().unpack();
    let typ_ht: u8 = typ.hash_type().into();
    if !is_type_id_script(&typ_code, typ_ht) {
        return Err(ProcessError::TypeIdInvalid);
    }
    let process_type_hash: [u8; 32] = typ.calc_script_hash().unpack();

    let expected_cid = ProcessLockArgs::decode(&process.output.lock().args().raw_data())
        .map_err(|_| ProcessError::ProcessLockArgsInvalid)?;
    if expected_cid.is_inventory() {
        return Err(ProcessError::ProcessLockArgsInvalid);
    }

    let intention_cell = &loaded[intention_idx].1;
    let lock = intention_cell.output.lock();
    let code_hash: [u8; 32] = lock.code_hash().unpack();
    let hash_type: u8 = lock.hash_type().into();
    if !expected_cid.matches_intention_lock(&code_hash, hash_type) {
        return Err(ProcessError::CidLockMismatch);
    }
    let cid =
        CidArgs::decode(&lock.args().raw_data()).map_err(|_| ProcessError::BeneficiaryMissing)?;
    if cid.process_type_hash != process_type_hash {
        return Err(ProcessError::IncompatibleBatch);
    }
    let capacity: u64 = intention_cell.output.capacity().unpack();
    let type_script = intention_cell.output.type_().to_opt();
    let reason =
        classify_live_intention(&lock, capacity, type_script.as_ref(), &intention_cell.data);
    if reason != FILTER_ACCEPTED {
        return Err(
            filter_reason_to_process_error(reason).unwrap_or(ProcessError::IncompatibleBatch)
        );
    }
    let payload = BlindboxPayload::decode(&cid.entry.payload.data)
        .map_err(|_| ProcessError::BeneficiaryMissing)?;

    let box_op = packed_out_point(&payload.box_out_point.tx_hash, payload.box_out_point.index);
    let mut box_cell = host::get_live_box(&box_op)?;
    let process_lock = process.output.lock();
    let process_code: [u8; 32] = process_lock.code_hash().unpack();
    let process_ht: u8 = process_lock.hash_type().into();
    let box_lock = box_cell.output.lock();
    let box_code: [u8; 32] = box_lock.code_hash().unpack();
    let box_ht: u8 = box_lock.hash_type().into();
    if box_code != process_code || box_ht != process_ht {
        return Err(ProcessError::InventoryLock);
    }
    let box_type = box_cell.output.type_().to_opt();
    let type_code: Option<[u8; 32]> = box_type.as_ref().map(|t| t.code_hash().unpack());
    let type_ht: Option<u8> = box_type.as_ref().map(|t| t.hash_type().into());
    let type_args = box_type.as_ref().map(|t| t.args().raw_data().to_vec());
    let typ_ref = match (type_code.as_ref(), type_ht, type_args.as_deref()) {
        (Some(code), Some(ht), Some(args)) => Some((code, ht, args)),
        _ => None,
    };
    let terms = classify_box_cell(
        &packed_to_script(&box_lock),
        typ_ref,
        &box_cell.data,
        &expected_cid,
        &process_type_hash,
    )
    .map_err(|_| ProcessError::InventoryLock)?;
    let box_cap: u64 = box_cell.output.capacity().unpack();
    if !terms.accepts_payment(capacity, box_cap) {
        return Err(ProcessError::PaymentMismatch);
    }

    let beneficiary = packed_script(&payload.beneficiary)?;
    if beneficiary.code_hash() == process_lock.code_hash() {
        return Err(ProcessError::BeneficiaryMissing);
    }
    let treasury = packed_script(&treasury_lock())?;

    let mut inputs: Vec<CellInput> = raw.inputs().into_iter().collect();
    // If the same OutPoint is already spent in the draft, appending it again would be a consensus-illegal duplicate input.
    if inputs
        .iter()
        .any(|input| input.previous_output().as_slice() == box_op.as_slice())
    {
        return Err(ProcessError::SporeTransferInvalid);
    }
    inputs.push(CellInput::new_builder().previous_output(box_op).build());
    let typ = box_cell
        .output
        .type_()
        .to_opt()
        .ok_or(ProcessError::SporeTransferInvalid)?;
    let typ_args = typ.args().raw_data();
    if typ_args.len() != 32 {
        return Err(ProcessError::SporeTransferInvalid);
    }
    let mut spore_id = [0u8; 32];
    spore_id.copy_from_slice(&typ_args);
    let script_hash: [u8; 32] = typ.calc_script_hash().unpack();
    let cell_deps = ensure_spore_code_dep(raw.cell_deps(), typ.code_hash().as_slice())?;
    let cobuild = pack_transfer_spore_witness(
        &[0u8; 32],
        &script_hash,
        &spore_id,
        box_cell.output.lock().as_slice(),
        beneficiary.as_slice(),
    );
    // One SighashAll among input witnesses; put it on the inventory input (last).
    let mut witnesses: Vec<Bytes> = (0..inputs.len()).map(|_| Bytes::default()).collect();
    *witnesses.last_mut().ok_or(ProcessError::InventoryLock)? = Bytes::from(cobuild);

    let intention_cap: u64 = capacity;
    let spore_out = box_cell
        .output
        .clone()
        .as_builder()
        .lock(beneficiary.clone())
        .build();
    let spore_occupied = occupied_capacity_shannons(&spore_out, box_cell.data.len());
    if box_cap < spore_occupied {
        return Err(ProcessError::CapacityInsufficient);
    }
    let spore_data = core::mem::take(&mut box_cell.data);
    let payment_out = CellOutput::new_builder()
        .capacity(pack_u64(intention_cap))
        .lock(treasury)
        .build();

    // Size the fee with empty Spore data so the guest does not hold two full
    // 128 KiB serializations at once. Molecule Bytes is 4 + payload, so the
    // real transaction is exactly spore_data.len() bytes longer.
    let first = Transaction::new_builder()
        .raw(
            RawTransaction::new_builder()
                .version(raw.version())
                .cell_deps(cell_deps.clone())
                .header_deps(raw.header_deps())
                .inputs(inputs.clone().pack())
                .outputs(
                    vec![
                        process.output.clone(),
                        payment_out.clone(),
                        spore_out.clone(),
                    ]
                    .pack(),
                )
                .outputs_data(
                    vec![process.data.clone(), Vec::<u8>::new(), Vec::<u8>::new()]
                        .into_iter()
                        .map(Bytes::from)
                        .pack(),
                )
                .build(),
        )
        .witnesses(witnesses.clone().pack())
        .build();

    let fee = fee_from_tx_molecule_len(
        (first.as_slice().len() as u64)
            .checked_add(spore_data.len() as u64)
            .ok_or(ProcessError::CapacityInsufficient)?,
    );
    drop(first);
    let process_cap: u64 = process.output.capacity().unpack();
    let occupied = occupied_capacity_shannons(&process.output, process.data.len());
    let recreate_cap = process_cap
        .checked_sub(fee)
        .ok_or(ProcessError::CapacityInsufficient)?;
    if recreate_cap < occupied {
        return Err(ProcessError::CapacityInsufficient);
    }
    let recreate = process
        .output
        .clone()
        .as_builder()
        .capacity(pack_u64(recreate_cap))
        .build();

    let outputs_data = vec![process.data.clone(), Vec::new(), spore_data]
        .into_iter()
        .map(Bytes::from)
        .pack();
    let tx = Transaction::new_builder()
        .raw(
            RawTransaction::new_builder()
                .version(raw.version())
                .cell_deps(cell_deps)
                .header_deps(raw.header_deps())
                .inputs(inputs.pack())
                .outputs(vec![recreate, payment_out, spore_out].pack())
                .outputs_data(outputs_data)
                .build(),
        )
        .witnesses(witnesses.pack())
        .build();
    Ok(tx.as_slice().to_vec())
}

trait HostCellExt {
    fn cell_type(&self) -> Option<Script>;
}

impl HostCellExt for HostCell {
    fn cell_type(&self) -> Option<Script> {
        self.output.type_().to_opt()
    }
}

fn pack_u32(v: u32) -> ckb_std::ckb_types::packed::Uint32 {
    v.pack()
}

fn pack_u64(v: u64) -> ckb_std::ckb_types::packed::Uint64 {
    v.pack()
}

fn packed_out_point(tx_hash: &[u8; 32], index: u32) -> OutPoint {
    OutPoint::new_builder()
        .tx_hash(Byte32::from_slice(tx_hash).expect("tx hash"))
        .index(pack_u32(index))
        .build()
}

fn packed_script(script: &cid_protocol::Script) -> Result<Script, ProcessError> {
    if !cid_spore_blindbox_policy::is_supported_script_hash_type(script.hash_type) {
        return Err(ProcessError::BeneficiaryMissing);
    }
    Ok(Script::new_builder()
        .code_hash(
            Byte32::from_slice(&script.code_hash).map_err(|_| ProcessError::BeneficiaryMissing)?,
        )
        .hash_type(script.hash_type)
        .args(Bytes::from(script.args.clone()))
        .build())
}

/// Same as `CellOutput::occupied_capacity`. The molecule table header is not counted in occupied.
fn occupied_capacity_shannons(output: &CellOutput, data_len: usize) -> u64 {
    let lock = output.lock();
    let type_args_len = output
        .type_()
        .to_opt()
        .map(|type_script| type_script.args().raw_data().len());
    occupied_shannons(lock.args().raw_data().len(), type_args_len, data_len)
}

/// If draft does not include the Spore code cell, add it; if the same outpoint already exists, do not insert it again.
fn ensure_spore_code_dep(
    deps: ckb_std::ckb_types::packed::CellDepVec,
    type_code_hash: &[u8],
) -> Result<ckb_std::ckb_types::packed::CellDepVec, ProcessError> {
    let wanted = spore_code_dep(type_code_hash).ok_or(ProcessError::SporeTransferInvalid)?;
    let mut all: Vec<CellDep> = deps.into_iter().collect();
    let present = all.iter().any(|dep| {
        let op = dep.out_point();
        let hash: [u8; 32] = op.tx_hash().unpack();
        let index: u32 = op.index().unpack();
        let dep_type: u8 = dep.dep_type().into();
        // If the same outpoint is marked as dep_group, the code still cannot be loaded and must not be treated as already inserted.
        hash == wanted.tx_hash && index == wanted.index && dep_type == 0
    });
    if !present {
        all.push(
            CellDep::new_builder()
                .out_point(packed_out_point(&wanted.tx_hash, wanted.index))
                .dep_type(0u8)
                .build(),
        );
    }
    Ok(all.pack())
}

fn read_stdin_capped(max: usize) -> Result<Vec<u8>, ProcessError> {
    read_capped_from(max, |dst| {
        ckb_std::syscalls::read(0, dst).map_err(|_| cid_intention_filter::CappedReadError::Read)
    })
    .map_err(|_| ProcessError::ReadFailed)
}
