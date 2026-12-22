// Copyright 2026 The Tari Project
// SPDX-License-Identifier: BSD-3-Clause

//! A signer's round saved between visits (`exportRound` / `importRound`): every step can run in a fresh
//! signer restored from the record, and a record that was changed restores nothing.

use super::{audit::{deposit, signers_with_secret, world, World, DEPOSIT, FEE}, threshold::threshold_world, *};

fn fresh(w: &World, member: usize, mask: &str, audit: bool) -> WasmVaultSigner {
    let mut all = signers_with_secret(w, audit);
    let mut signer = all.swap_remove(member);
    signer.import_input_mask(mask).unwrap();
    signer
}

struct Resumed {
    tx: String,
    /// Each member's record at every stage, in order: committed, revealed, approved, signed.
    records: Vec<Vec<String>>,
    gates: String,
    partials: Vec<String>,
    mask: String,
}

/// A whole payment where every member's signer is thrown away after each step and restored from its
/// saved record for the next one, as a page that was closed and opened again.
fn resumed_sweep(w: &World, quorum: &[usize], tag: u8, audit: bool) -> Resumed {
    let (input, mask) = deposit(&w.policy, DEPOSIT);
    let input_json = serde_json::to_string(&input).unwrap();
    let mask = mask.to_hex();
    let (wallet, recipient) = recipient_wallet();
    let amount = DEPOSIT - FEE;
    let mut asm = WasmVaultAssembler::with_change(&w.record, &serde_json::to_string(quorum).unwrap(), &attempt_hex(tag), &input_json, &recipient, amount, FEE, 0).unwrap();
    let session = asm.session_json().unwrap();
    asm.import_input_mask(&mask).unwrap();
    if audit {
        asm.set_audit_secret(&w.secret.to_hex()).unwrap();
    }
    let mut records: Vec<Vec<String>> = vec![Vec::new(); quorum.len()];
    let mut step = |pos: usize, expect: Option<&str>, run: &mut dyn FnMut(&mut WasmVaultSigner) -> String| -> String {
        let mut signer = fresh(w, quorum[pos], &mask, audit);
        if let Some(stage) = expect {
            assert_eq!(signer.import_round(records[pos].last().unwrap()).unwrap(), stage);
        }
        let out = run(&mut signer);
        records[pos].push(signer.export_round().unwrap());
        out
    };
    let commitments = pack(&(0..quorum.len()).map(|p| step(p, None, &mut |s| s.begin_round(&session).unwrap())).collect::<Vec<_>>());
    let reveals = pack(&(0..quorum.len()).map(|p| step(p, Some("committed"), &mut |s| s.reveal(&commitments).unwrap())).collect::<Vec<_>>());
    let proposal = asm.propose(&reveals, &commitments).unwrap();
    let out = asm.recipient_output(&proposal).unwrap();
    let sid = asm.review_session_id(&proposal, &mask).unwrap();
    let receipt = wallet.confirm_vault_recipient(&sid, &recipient, &out, amount).map_err(|e| format!("{e:?}")).unwrap();
    let gates = pack(&(0..quorum.len()).map(|p| step(p, Some("revealed"), &mut |s| s.approve(&proposal, &receipt, &reveals).unwrap())).collect::<Vec<_>>());
    let partials: Vec<String> = (0..quorum.len()).map(|p| step(p, Some("approved"), &mut |s| s.sign(&gates).unwrap())).collect();
    let tx = asm.finalize(&proposal, &receipt, &gates, &pack(&partials), &reveals, &commitments, 10).unwrap();
    WasmVaultAssembler::validate_final(&w.record, &tx, 10).unwrap();
    Resumed { tx, records, gates, partials, mask }
}

fn edit(record: &str, change: impl FnOnce(&mut Value)) -> String {
    let mut value: Value = serde_json::from_str(record).unwrap();
    change(&mut value);
    value.to_string()
}

#[test]
fn a_multisig_payment_completes_with_every_signer_restored_between_steps() {
    let w = world(2, 3);
    let r = resumed_sweep(&w, &[0, 2], 201, true);
    assert!(!r.tx.is_empty());
}

#[test]
fn a_threshold_payment_completes_with_every_signer_restored_between_steps() {
    for (m, n, quorum, tag) in [(2usize, 3usize, vec![1usize, 2], 211u8), (3, 5, vec![0, 2, 4], 212)] {
        let w = threshold_world(m, n);
        resumed_sweep(&w, &quorum, tag, false);
        let _ = (m, n);
    }
}

#[test]
fn after_signing_the_record_holds_no_secrets_and_cannot_sign_again() {
    let w = world(2, 3);
    let r = resumed_sweep(&w, &[0, 1], 221, true);
    let signed = r.records[0].last().unwrap();
    assert!(!signed.contains("secrets") && !signed.contains("session"), "the one-time secrets are gone: {signed}");
    let mut signer = fresh(&w, 0, &r.mask, true);
    assert_eq!(signer.import_round(signed).unwrap(), "signed");
    assert!(signer.sign(&r.gates).is_err(), "a signed record never signs again");
    assert!(signer.begin_round("{}").is_err());
}

#[test]
fn a_restored_approval_signs_the_same_gates_to_the_same_partial() {
    // A page that signed but closed before saving that it did: signing again from the approved record,
    // over the same gates, gives the same script and metadata signatures, so nothing new is revealed.
    let w = world(2, 3);
    let r = resumed_sweep(&w, &[0, 1], 231, true);
    let approved = &r.records[0][2];
    let mut again = fresh(&w, 0, &r.mask, true);
    assert_eq!(again.import_round(approved).unwrap(), "approved");
    let first: Value = serde_json::from_str(&r.partials[0]).unwrap();
    let second: Value = serde_json::from_str(&again.sign(&r.gates).unwrap()).unwrap();
    for part in ["script", "metadata", "pairedOffsetHex"] {
        assert!(!first[part].is_null(), "{part}");
        assert_eq!(first[part], second[part], "{part}");
    }
}

#[test]
fn a_changed_round_record_restores_nothing() {
    let w = world(2, 3);
    let r = resumed_sweep(&w, &[0, 1], 241, true);
    let committed = &r.records[0][0];
    let approved = &r.records[0][2];
    let other_approved = &r.records[1][2];
    let try_import = |member: usize, record: &str| fresh(&w, member, &r.mask, true).import_round(record);

    // a different secret than the one committed to
    let bumped = edit(committed, |v| v["secrets"][1] = Value::from(PrivateKey::random(&mut rand::rng()).to_hex()));
    assert!(try_import(0, &bumped).is_err(), "changed nonce");
    // another member's record, or this record claimed by another member
    assert!(try_import(1, committed).is_err(), "another member's record");
    assert!(try_import(0, &edit(committed, |v| v["member"] = Value::from(1))).is_err(), "member changed");
    // the commitment swapped for the other member's
    let theirs: Value = serde_json::from_str(other_approved).unwrap();
    assert!(try_import(0, &edit(committed, |v| v["commitment"] = theirs["commitment"].clone())).is_err(), "commitment swapped");
    // an approval whose gate is not this member's own signature
    assert!(try_import(0, &edit(approved, |v| v["approval"]["gate"] = theirs["approval"]["gate"].clone())).is_err(), "gate swapped");
    // an approval of a proposal this signer never saw
    assert!(try_import(0, &edit(approved, |v| v["approval"]["proposal"] = Value::from("{}"))).is_err(), "proposal swapped");
    // unknown version, nothing to export before a round
    assert!(try_import(0, &edit(committed, |v| v["v"] = Value::from(2))).is_err());
    assert!(fresh(&w, 0, &r.mask, true).export_round().is_err());
    // the untouched records still restore
    assert_eq!(try_import(0, committed).unwrap(), "committed");
    assert_eq!(try_import(0, approved).unwrap(), "approved");
}
