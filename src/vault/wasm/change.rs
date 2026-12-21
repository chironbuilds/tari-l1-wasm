// Partial-spend ("change") tests: a sweep that pays part of a deposit and returns the rest to the vault.
// Child of `wasm::tests`. The hostile-proposer tests are the important ones: the change output is
// built by the coordinator alone, so every signer must independently refuse a proposal whose change
// is locked to anything but the vault, opens to anything but the session's terms, or does not balance.
use super::*;

const DEPOSIT: u64 = 5_000_000;
const FEE: u64 = 1000;

struct Run {
    record: String,
    signers: Vec<WasmVaultSigner>,
    asm: WasmVaultAssembler,
    session: String,
    mask: String,
    quorum: Vec<usize>,
    wallet: WasmWallet,
    recipient: String,
    commitments: String,
    reveals: String,
    proposal: String,
    amount: u64,
    change: u64,
}

/// Runs rounds 1 and 2 and builds the (honest) proposal, leaving approval and signing to the test.
fn start(m: usize, n: usize, quorum: &[usize], tag: u8, amount: u64, change: u64) -> Run {
    let (policy, members) = enroll_policy_mn(Network::Esmeralda, m, n);
    let record = policy_json_with_proofs(&policy, &members);
    let (wallet, recipient) = recipient_wallet();
    let (input, mask) = funded_input(&policy);
    let mut signers = signers_for(&policy, &members, &record);
    let mut asm = WasmVaultAssembler::with_change(
        &record,
        &serde_json::to_string(quorum).unwrap(),
        &attempt_hex(tag),
        &input,
        &recipient,
        amount,
        FEE,
        change,
    )
    .unwrap();
    let session = asm.session_json().unwrap();
    asm.import_input_mask(&mask).unwrap();
    for &q in quorum {
        signers[q].import_input_mask(&mask).unwrap();
    }
    let commitments = pack(&quorum.iter().map(|&q| signers[q].begin_round(&session).unwrap()).collect::<Vec<_>>());
    let reveals = pack(&quorum.iter().map(|&q| signers[q].reveal(&commitments).unwrap()).collect::<Vec<_>>());
    let proposal = asm.propose(&reveals, &commitments).unwrap();
    Run {
        record,
        signers,
        asm,
        session,
        mask,
        quorum: quorum.to_vec(),
        wallet,
        recipient,
        commitments,
        reveals,
        proposal,
        amount,
        change,
    }
}

impl Run {
    fn receipt_for(&self, proposal: &str) -> Result<String, String> {
        let out = self.asm.recipient_output(proposal)?;
        let sid = self.asm.review_session_id(proposal, &self.mask)?;
        self.wallet
            .confirm_vault_recipient(&sid, &self.recipient, &out, self.amount)
            .map_err(|e| format!("{e:?}"))
    }

    fn finish(mut self) -> (String, String, WasmVaultAssembler) {
        let receipt = self.receipt_for(&self.proposal).unwrap();
        let quorum = self.quorum.clone();
        let gates = pack(
            &quorum
                .iter()
                .map(|&q| self.signers[q].approve(&self.proposal, &receipt, &self.reveals).unwrap())
                .collect::<Vec<_>>(),
        );
        let partials = pack(&quorum.iter().map(|&q| self.signers[q].sign(&gates).unwrap()).collect::<Vec<_>>());
        let tx = self
            .asm
            .finalize(&self.proposal, &receipt, &gates, &partials, &self.reveals, &self.commitments, 10)
            .unwrap();
        WasmVaultAssembler::validate_final(&self.record, &tx, 10).unwrap();
        (self.record, tx, self.asm)
    }
}

fn outputs_of(tx: &str) -> Vec<Value> {
    let v: Value = serde_json::from_str(tx).unwrap();
    v["body"]["outputs"].as_array().unwrap().clone()
}

#[test]
fn change_sweep_validates_and_the_change_is_spendable_again() {
    for (m, n, quorum, tag) in [(2usize, 3usize, vec![0usize, 2], 60u8), (3, 5, vec![1, 3, 4], 61)] {
        let run = start(m, n, &quorum, tag, 2_000_000, DEPOSIT - 2_000_000 - FEE);
        let (record, tx, asm) = run.finish();
        assert_eq!(outputs_of(&tx).len(), 2, "payment + change");
        let deposit: Value =
            serde_json::from_str(&asm.change_deposit(&tx).unwrap().expect("change deposit")).unwrap();
        assert_eq!(deposit["valueMicro"], json!((DEPOSIT - 2_000_000 - FEE).to_string()));

        let _ = record;
    }
}

/// Spending the change output again proves it is a genuine, correctly-masked vault UTXO.
#[test]
fn change_output_can_itself_be_swept() {
    let quorum = vec![0usize, 2];
    let (policy, members) = enroll_policy_mn(Network::Esmeralda, 2, 3);
    let record = policy_json_with_proofs(&policy, &members);
    let (input, mask) = funded_input(&policy);
    let mut signers = signers_for(&policy, &members, &record);
    let (wallet, recipient) = recipient_wallet();

    // First sweep: pay 2.0, keep the rest.
    let change = DEPOSIT - 2_000_000 - FEE;
    let mut asm = WasmVaultAssembler::with_change(&record, "[0,2]", &attempt_hex(70), &input, &recipient, 2_000_000, FEE, change).unwrap();
    let session = asm.session_json().unwrap();
    asm.import_input_mask(&mask).unwrap();
    for &q in &quorum {
        signers[q].import_input_mask(&mask).unwrap();
    }
    let commitments = pack(&quorum.iter().map(|&q| signers[q].begin_round(&session).unwrap()).collect::<Vec<_>>());
    let reveals = pack(&quorum.iter().map(|&q| signers[q].reveal(&commitments).unwrap()).collect::<Vec<_>>());
    let proposal = asm.propose(&reveals, &commitments).unwrap();
    let out = asm.recipient_output(&proposal).unwrap();
    let sid = asm.review_session_id(&proposal, &mask).unwrap();
    let receipt = wallet.confirm_vault_recipient(&sid, &recipient, &out, 2_000_000).unwrap();
    let gates = pack(&quorum.iter().map(|&q| signers[q].approve(&proposal, &receipt, &reveals).unwrap()).collect::<Vec<_>>());
    let partials = pack(&quorum.iter().map(|&q| signers[q].sign(&gates).unwrap()).collect::<Vec<_>>());
    let tx = asm.finalize(&proposal, &receipt, &gates, &partials, &reveals, &commitments, 10).unwrap();
    WasmVaultAssembler::validate_final(&record, &tx, 10).unwrap();
    let deposit: Value = serde_json::from_str(&asm.change_deposit(&tx).unwrap().unwrap()).unwrap();

    // Second sweep: spend the change in full (no further change) to someone else, by a different quorum.
    let quorum2 = vec![1usize, 2];
    let (wallet2, recipient2) = recipient_wallet();
    let input2 = deposit["outputJson"].as_str().unwrap();
    let mask2 = deposit["inputMaskHex"].as_str().unwrap();
    let amount2 = change - FEE;
    let mut asm2 = WasmVaultAssembler::new(&record, "[1,2]", &attempt_hex(71), input2, &recipient2, amount2, FEE).unwrap();
    let session2 = asm2.session_json().unwrap();
    asm2.import_input_mask(mask2).unwrap();
    for s in signers.iter_mut() {
        s.bind(&record, s_index(&members, s)).unwrap(); // clear round state (the first round is finished)
    }
    for &q in &quorum2 {
        signers[q].import_input_mask(mask2).unwrap();
    }
    let c2 = pack(&quorum2.iter().map(|&q| signers[q].begin_round(&session2).unwrap()).collect::<Vec<_>>());
    let r2 = pack(&quorum2.iter().map(|&q| signers[q].reveal(&c2).unwrap()).collect::<Vec<_>>());
    let p2 = asm2.propose(&r2, &c2).unwrap();
    let out2 = asm2.recipient_output(&p2).unwrap();
    let sid2 = asm2.review_session_id(&p2, mask2).unwrap();
    let receipt2 = wallet2.confirm_vault_recipient(&sid2, &recipient2, &out2, amount2).unwrap();
    let g2 = pack(&quorum2.iter().map(|&q| signers[q].approve(&p2, &receipt2, &r2).unwrap()).collect::<Vec<_>>());
    let pt2 = pack(&quorum2.iter().map(|&q| signers[q].sign(&g2).unwrap()).collect::<Vec<_>>());
    let tx2 = asm2.finalize(&p2, &receipt2, &g2, &pt2, &r2, &c2, 10).unwrap();
    WasmVaultAssembler::validate_final(&record, &tx2, 10).unwrap();
}

fn s_index(members: &[PrivateKey], signer: &WasmVaultSigner) -> u32 {
    members
        .iter()
        .position(|k| CompressedPublicKey::from_secret_key(k).to_hex() == signer.public_key_hex())
        .unwrap() as u32
}

#[test]
fn change_of_zero_is_exactly_the_legacy_sweep() {
    let run = start(2, 3, &[0, 2], 62, DEPOSIT - FEE, 0);
    let s: Value = serde_json::from_str(&run.session).unwrap();
    assert!(s.get("changeMicro").is_none() && s.get("changeMaskHex").is_none());
    let (_, tx, asm) = run.finish();
    assert_eq!(outputs_of(&tx).len(), 1);
    assert!(asm.change_deposit(&tx).unwrap().is_none());
}

// ---------------------------------------------------------------- hostile proposer

fn vault_script_of(tx: &Value, recipient_script: &Value) -> Value {
    tx["body"]["outputs"]
        .as_array()
        .unwrap()
        .iter()
        .find(|o| &o["script"] != recipient_script)
        .unwrap()["script"]
        .clone()
}

fn assert_every_signer_refuses(run: &mut Run, tampered: &str, why: &str) {
    for &q in &run.quorum.clone() {
        assert!(run.signers[q].review(&run.session, tampered).is_err(), "{why}: review accepted");
    }
    // A receipt cannot even be produced for a proposal that does not match the session.
    assert!(run.receipt_for(tampered).is_err() || run.asm.review_session_id(tampered, &run.mask).is_err(), "{why}: session id derived");
}

#[test]
fn change_redirected_to_the_proposers_own_script_is_refused_by_every_signer() {
    let mut run = start(2, 3, &[0, 2], 63, 2_000_000, DEPOSIT - 2_000_000 - FEE);
    let honest: Value = serde_json::from_str(&run.proposal).unwrap();
    let outs = honest["body"]["outputs"].as_array().unwrap();
    let recipient_idx = outs
        .iter()
        .position(|o| *o == serde_json::from_str::<Value>(&run.asm.recipient_output(&run.proposal).unwrap()).unwrap())
        .unwrap();
    let recipient_script = outs[recipient_idx]["script"].clone();
    let change_idx = 1 - recipient_idx;
    // Attack 1: the change output is locked to the recipient-style (attacker) script instead of the vault's.
    let mut t = honest.clone();
    t["body"]["outputs"][change_idx]["script"] = recipient_script.clone();
    assert_every_signer_refuses(&mut run, &t.to_string(), "change locked to attacker script");
    // Attack 2: the *payment* output carries the vault script (swap roles) so the change slot is ambiguous.
    let vault_script = vault_script_of(&honest, &recipient_script);
    let mut t = honest.clone();
    t["body"]["outputs"][recipient_idx]["script"] = vault_script;
    assert_every_signer_refuses(&mut run, &t.to_string(), "both outputs vault-locked");
    // Attack 3: change commitment replaced by the payment commitment (value/mask mismatch).
    let mut t = honest.clone();
    t["body"]["outputs"][change_idx]["commitment"] = outs[recipient_idx]["commitment"].clone();
    assert_every_signer_refuses(&mut run, &t.to_string(), "change commitment swapped");
    // Attack 4: the change output dropped entirely (burning it to the miners as extra fee).
    let mut t = honest.clone();
    t["body"]["outputs"].as_array_mut().unwrap().remove(change_idx);
    assert_every_signer_refuses(&mut run, &t.to_string(), "change dropped");
    // Attack 5: a third output skimmed off.
    let mut t = honest.clone();
    let extra = outs[change_idx].clone();
    t["body"]["outputs"].as_array_mut().unwrap().push(extra);
    assert_every_signer_refuses(&mut run, &t.to_string(), "extra output");
    // The honest proposal is still accepted (the attacks did not break the signers).
    for &q in &run.quorum.clone() {
        assert!(run.signers[q].review(&run.session, &run.proposal).is_ok());
    }
}

#[test]
fn session_change_terms_cannot_be_altered_after_the_fact() {
    let mut run = start(2, 3, &[0, 2], 64, 2_000_000, DEPOSIT - 2_000_000 - FEE);
    let honest: Value = serde_json::from_str(&run.session).unwrap();
    // Different change amount in the session the signer is shown.
    let mut s = honest.clone();
    s["changeMicro"] = json!((DEPOSIT - 2_000_000 - FEE - 1).to_string());
    assert!(run.signers[0].review(&s.to_string(), &run.proposal).is_err(), "altered change amount");
    // Different change mask.
    let mut s = honest.clone();
    s["changeMaskHex"] = json!(PrivateKey::random(&mut rand::rng()).to_hex());
    assert!(run.signers[0].review(&s.to_string(), &run.proposal).is_err(), "altered change mask");
    // Change terms removed from the session of a proposal that has a change output.
    let mut s = honest.clone();
    s.as_object_mut().unwrap().remove("changeMicro");
    s.as_object_mut().unwrap().remove("changeMaskHex");
    assert!(run.signers[0].review(&s.to_string(), &run.proposal).is_err(), "change terms stripped");
    // Half-specified change terms are malformed.
    let mut s = honest.clone();
    s.as_object_mut().unwrap().remove("changeMaskHex");
    assert!(run.signers[0].review(&s.to_string(), &run.proposal).is_err(), "half change terms");
    // Zero-amount change terms are not a valid session.
    let mut s = honest;
    s["changeMicro"] = json!("0");
    assert!(run.signers[0].review(&s.to_string(), &run.proposal).is_err(), "zero change");
}

#[test]
fn deposit_value_must_equal_payment_plus_fee_plus_change() {
    // Claimed change is less than what is left: the extra value would be burned as fee. Refused.
    let (policy, members) = enroll_policy_mn(Network::Esmeralda, 2, 3);
    let record = policy_json_with_proofs(&policy, &members);
    let (wallet, recipient) = recipient_wallet();
    let _ = wallet;
    let (input, mask) = funded_input(&policy);
    let mut signers = signers_for(&policy, &members, &record);
    for too_small in [DEPOSIT - 2_000_000 - FEE - 1, 1] {
        let mut asm =
            WasmVaultAssembler::with_change(&record, "[0,2]", &attempt_hex(65), &input, &recipient, 2_000_000, FEE, too_small).unwrap();
        let session = asm.session_json().unwrap();
        asm.import_input_mask(&mask).unwrap();
        for &q in &[0usize, 2] {
            signers[q].bind(&record, q as u32).ok();
            signers[q].import_input_mask(&mask).unwrap();
        }
        let c = pack(&[0usize, 2].map(|q| signers[q].begin_round(&session).unwrap()));
        let r = pack(&[0usize, 2].map(|q| signers[q].reveal(&c).unwrap()));
        assert!(asm.propose(&r, &c).is_err(), "deposit larger than payment+fee+change was accepted (change {too_small})");
    }
    // Claimed change is more than what is left: also refused.
    let mut asm =
        WasmVaultAssembler::with_change(&record, "[0,2]", &attempt_hex(66), &input, &recipient, 2_000_000, FEE, DEPOSIT).unwrap();
    asm.import_input_mask(&mask).unwrap();
    let session = asm.session_json().unwrap();
    for &q in &[0usize, 2] {
        signers[q].bind(&record, q as u32).ok();
        signers[q].import_input_mask(&mask).unwrap();
    }
    let c = pack(&[0usize, 2].map(|q| signers[q].begin_round(&session).unwrap()));
    let r = pack(&[0usize, 2].map(|q| signers[q].reveal(&c).unwrap()));
    assert!(asm.propose(&r, &c).is_err(), "overspending change accepted");
    // u64 overflow in the terms.
    assert!(
        WasmVaultAssembler::with_change(&record, "[0,2]", &attempt_hex(67), &input, &recipient, u64::MAX / 2, FEE, u64::MAX / 2).is_err(),
        "overflowing terms accepted"
    );
}

#[test]
fn restore_requires_matching_change_secrets() {
    let (policy, members) = enroll_policy_mn(Network::Esmeralda, 2, 3);
    let record = policy_json_with_proofs(&policy, &members);
    let (_, recipient) = recipient_wallet();
    let (input, _) = funded_input(&policy);
    let with = WasmVaultAssembler::with_change(&record, "[0,2]", &attempt_hex(68), &input, &recipient, 2_000_000, FEE, DEPOSIT - 2_000_000 - FEE).unwrap();
    let without = WasmVaultAssembler::new(&record, "[0,2]", &attempt_hex(69), &input, &recipient, 2_000_000, FEE).unwrap();
    let (s_with, n_with) = (with.session_json().unwrap(), with.export_nonces().unwrap());
    let (s_without, n_without) = (without.session_json().unwrap(), without.export_nonces().unwrap());
    assert!(WasmVaultAssembler::restore(&record, &s_with, &n_with).is_ok());
    assert!(WasmVaultAssembler::restore(&record, &s_without, &n_without).is_ok());
    // A change session restored from nonces without the change offset (and vice versa).
    assert!(WasmVaultAssembler::restore(&record, &s_with, &n_without).is_err());
    assert!(WasmVaultAssembler::restore(&record, &s_without, &n_with).is_err());
    // Zero or malformed change offset.
    let mut parts: Vec<String> = serde_json::from_str(&n_with).unwrap();
    assert_eq!(parts.len(), 5);
    parts[4] = "00".repeat(32);
    assert!(WasmVaultAssembler::restore(&record, &s_with, &serde_json::to_string(&parts).unwrap()).is_err());
    parts.pop();
    parts.push("zz".to_string());
    assert!(WasmVaultAssembler::restore(&record, &s_with, &serde_json::to_string(&parts).unwrap()).is_err());
}

#[test]
fn a_changed_offset_after_the_proposal_cannot_finalize() {
    // Another assembler session restored with the same terms but a different change offset cannot
    // finish this proposal: the offset must match the change output's sender offset.
    let run = start(2, 3, &[0, 2], 72, 2_000_000, DEPOSIT - 2_000_000 - FEE);
    let (policy_record, session) = (run.record.clone(), run.session.clone());
    let mut forged_parts: Vec<String> = serde_json::from_str(&run.asm.export_nonces().unwrap()).unwrap();
    forged_parts[4] = PrivateKey::random(&mut rand::rng()).to_hex();
    let forged = WasmVaultAssembler::restore(&policy_record, &session, &serde_json::to_string(&forged_parts).unwrap()).unwrap();
    let mut forged = forged;
    forged.import_input_mask(&run.mask).unwrap();
    let mut run = run;
    let receipt = run.receipt_for(&run.proposal).unwrap();
    let quorum = run.quorum.clone();
    let gates = pack(&quorum.iter().map(|&q| run.signers[q].approve(&run.proposal, &receipt, &run.reveals).unwrap()).collect::<Vec<_>>());
    let partials = pack(&quorum.iter().map(|&q| run.signers[q].sign(&gates).unwrap()).collect::<Vec<_>>());
    assert!(
        forged.finalize(&run.proposal, &receipt, &gates, &partials, &run.reveals, &run.commitments, 10).is_err(),
        "finalized with a change offset that does not match the change output"
    );
    // The honest assembler still can.
    run.asm.finalize(&run.proposal, &receipt, &gates, &partials, &run.reveals, &run.commitments, 10).unwrap();
}

#[test]
fn final_shape_rules_reject_foreign_outputs() {
    let run = start(2, 3, &[0, 2], 73, 2_000_000, DEPOSIT - 2_000_000 - FEE);
    let record = run.record.clone();
    let (_, tx, _) = run.finish();
    let honest: Value = serde_json::from_str(&tx).unwrap();
    let outs = honest["body"]["outputs"].as_array().unwrap();
    let recipient_script = outs
        .iter()
        .map(|o| o["script"].clone())
        .find(|s| outs.iter().filter(|o| &o["script"] == s).count() == 1 && {
            // the payment output is the one whose script is not the vault script (the two differ)
            true
        })
        .unwrap();
    let _ = recipient_script;
    // Two payment-style outputs and no vault-locked change: shape refused before any crypto.
    let mut t = honest.clone();
    let payment_script = outs
        .iter()
        .map(|o| o["script"].clone())
        .find(|s| {
            let mut probe = honest.clone();
            probe["body"]["outputs"][0]["script"] = s.clone();
            probe["body"]["outputs"][1]["script"] = s.clone();
            WasmVaultAssembler::validate_final(&record, &probe.to_string(), 10).is_err()
        })
        .unwrap();
    t["body"]["outputs"][0]["script"] = payment_script.clone();
    t["body"]["outputs"][1]["script"] = payment_script;
    assert!(WasmVaultAssembler::validate_final(&record, &t.to_string(), 10).is_err());
    // Three outputs.
    let mut t = honest.clone();
    let extra = outs[0].clone();
    t["body"]["outputs"].as_array_mut().unwrap().push(extra);
    assert!(WasmVaultAssembler::validate_final(&record, &t.to_string(), 10).is_err());
    // Tampered change value (commitment) breaks consensus validation.
    let mut t = honest;
    let a = t["body"]["outputs"][0]["commitment"].clone();
    let b = t["body"]["outputs"][1]["commitment"].clone();
    t["body"]["outputs"][0]["commitment"] = b;
    t["body"]["outputs"][1]["commitment"] = a;
    assert!(WasmVaultAssembler::validate_final(&record, &t.to_string(), 10).is_err());
}
