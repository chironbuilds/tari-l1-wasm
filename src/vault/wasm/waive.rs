// Optional recipient receipt. A round may declare up front that it goes ahead without the recipient
// wallet's receipt. The output is still locked to the address and checked by every signer; what is
// dropped is only the proof that the recipient wallet is reachable. The declaration is part of the
// round context, so a relay cannot add or remove it behind the signers' backs.
use super::*;

const DEPOSIT: u64 = 5_000_000;
const FEE: u64 = 1000;

struct Setup {
    record: String,
    signers: Vec<WasmVaultSigner>,
    asm: WasmVaultAssembler,
    mask: String,
}

fn setup(tag: u8, waive: bool) -> (Setup, String) {
    let (policy, members) = enroll_policy_mn(Network::Esmeralda, 2, 3);
    let record = policy_json_with_proofs(&policy, &members);
    let (_wallet, recipient) = recipient_wallet();
    let (input, mask) = funded_input(&policy);
    let signers = signers_for(&policy, &members, &record);
    let mut asm =
        WasmVaultAssembler::with_change(&record, "[0,2]", &attempt_hex(tag), &input, &recipient, 2_000_000, FEE, DEPOSIT - 2_000_000 - FEE)
            .unwrap();
    if waive {
        asm.waive_receipt();
    }
    asm.import_input_mask(&mask).unwrap();
    (Setup { record, signers, asm, mask }, recipient)
}

fn round(s: &mut Setup, session: &str) -> (String, String, Result<String, String>) {
    for q in [0usize, 2] {
        s.signers[q].import_input_mask(&s.mask).unwrap();
    }
    let commitments = pack(&[0usize, 2].iter().map(|&q| s.signers[q].begin_round(session).unwrap()).collect::<Vec<_>>());
    let reveals = pack(&[0usize, 2].iter().map(|&q| s.signers[q].reveal(&commitments).unwrap()).collect::<Vec<_>>());
    let proposal = s.asm.propose(&reveals, &commitments);
    (commitments, reveals, proposal)
}

#[test]
fn a_waived_round_completes_without_any_receipt() {
    let (mut s, _) = setup(90, true);
    let session = s.asm.session_json().unwrap();
    assert!(session.contains("receiptWaived"));
    let (commitments, reveals, proposal) = round(&mut s, &session);
    let proposal = proposal.unwrap();
    let gates = pack(&[0usize, 2].iter().map(|&q| s.signers[q].approve(&proposal, "", &reveals).unwrap()).collect::<Vec<_>>());
    let partials = pack(&[0usize, 2].iter().map(|&q| s.signers[q].sign(&gates).unwrap()).collect::<Vec<_>>());
    let tx = s.asm.finalize(&proposal, "null", &gates, &partials, &reveals, &commitments, 10).unwrap();
    WasmVaultAssembler::validate_final(&s.record, &tx, 10).unwrap();
}

#[test]
fn a_round_that_did_not_waive_still_needs_the_receipt() {
    let (mut s, _) = setup(91, false);
    let session = s.asm.session_json().unwrap();
    assert!(!session.contains("receiptWaived"));
    let (_c, reveals, proposal) = round(&mut s, &session);
    let proposal = proposal.unwrap();
    for q in [0usize, 2] {
        assert!(s.signers[q].approve(&proposal, "", &reveals).is_err(), "no receipt, no waiver: refuse");
        assert!(s.signers[q].approve(&proposal, "null", &reveals).is_err());
    }
}

#[test]
fn the_waiver_cannot_be_added_or_removed_after_the_fact() {
    // Assembler waived, signers shown a session without the flag (a relay stripping it): the rounds
    // have different contexts, so the reveals do not fit the proposal.
    let (mut s, _) = setup(92, true);
    let waived = s.asm.session_json().unwrap();
    let mut stripped: Value = serde_json::from_str(&waived).unwrap();
    stripped.as_object_mut().unwrap().remove("receiptWaived");
    let (_c, _r, proposal) = round(&mut s, &stripped.to_string());
    assert!(proposal.is_err(), "context mismatch must stop the round");

    // And the other way round: a relay adding the flag to a session that required a receipt.
    let (mut s2, _) = setup(93, false);
    let plain = s2.asm.session_json().unwrap();
    let mut flagged: Value = serde_json::from_str(&plain).unwrap();
    flagged["receiptWaived"] = json!(true);
    let (_c, _r, proposal) = round(&mut s2, &flagged.to_string());
    assert!(proposal.is_err(), "context mismatch must stop the round");
}
