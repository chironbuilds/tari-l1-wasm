// m-of-n tests: full sweeps with larger policies plus size/threshold abuse. Child of `wasm::tests`.
use super::*;

fn sweep_mn(m: usize, n: usize, quorum: &[usize], tag: u8) -> Result<String, String> {
    let (policy, members) = enroll_policy_mn(Network::Esmeralda, m, n);
    let record = policy_json_with_proofs(&policy, &members);
    let (recipient_wallet, recipient) = recipient_wallet();
    let (input, input_mask) = funded_input(&policy);
    let mut signers = signers_for(&policy, &members, &record);
    let mut asm = WasmVaultAssembler::new(
        &record,
        &serde_json::to_string(quorum).unwrap(),
        &attempt_hex(tag),
        &input,
        &recipient,
        4_999_000,
        1000,
    )
    .map_err(|e| format!("assembler: {e}"))?;
    let session = asm.session_json().unwrap();
    asm.import_input_mask(&input_mask).unwrap();
    for &q in quorum {
        signers[q].import_input_mask(&input_mask).unwrap();
    }
    let commitments: Vec<String> = quorum
        .iter()
        .map(|&q| signers[q].begin_round(&session))
        .collect::<Result<_, _>>()
        .map_err(|e| format!("commit: {e}"))?;
    let commitments = pack(&commitments);
    let reveals: Vec<String> = quorum
        .iter()
        .map(|&q| signers[q].reveal(&commitments))
        .collect::<Result<_, _>>()
        .map_err(|e| format!("reveal: {e}"))?;
    let reveals = pack(&reveals);
    let proposal = asm.propose(&reveals, &commitments).map_err(|e| format!("propose: {e}"))?;
    let pv: Value = serde_json::from_str(&proposal).unwrap();
    let out = serde_json::to_string(&pv["body"]["outputs"][0]).unwrap();
    let sid = asm.review_session_id(&proposal, &input_mask).unwrap();
    let receipt = recipient_wallet
        .confirm_vault_recipient(&sid, &recipient, &out, 4_999_000)
        .map_err(|e| format!("receipt: {e:?}"))?;
    let gates: Vec<String> = quorum
        .iter()
        .map(|&q| signers[q].approve(&proposal, &receipt, &reveals))
        .collect::<Result<_, _>>()
        .map_err(|e| format!("approve: {e}"))?;
    let gates = pack(&gates);
    let partials: Vec<String> = quorum
        .iter()
        .map(|&q| signers[q].sign(&gates))
        .collect::<Result<_, _>>()
        .map_err(|e| format!("sign: {e}"))?;
    let partials = pack(&partials);
    let tx = asm
        .finalize(&proposal, &receipt, &gates, &partials, &reveals, &commitments, 10)
        .map_err(|e| format!("finalize: {e}"))?;
    WasmVaultAssembler::validate_final(&record, &tx, 10)?;
    Ok(tx)
}

#[test]
fn mn_three_of_five_sweeps_for_several_quorums() {
    for (tag, q) in [(1u8, vec![0usize, 1, 2]), (2, vec![2, 3, 4]), (3, vec![0, 2, 4]), (4, vec![1, 3, 4])] {
        sweep_mn(3, 5, &q, tag).unwrap_or_else(|e| panic!("3-of-5 quorum {q:?}: {e}"));
    }
}

#[test]
fn mn_five_of_seven_sweeps() {
    sweep_mn(5, 7, &[0, 1, 2, 3, 4], 5).unwrap_or_else(|e| panic!("5-of-7: {e}"));
    sweep_mn(5, 7, &[2, 3, 4, 5, 6], 6).unwrap_or_else(|e| panic!("5-of-7 (high): {e}"));
    sweep_mn(5, 7, &[0, 2, 3, 5, 6], 7).unwrap_or_else(|e| panic!("5-of-7 (sparse): {e}"));
}

#[test]
fn mn_unanimous_and_twelve_member_policies_sweep() {
    sweep_mn(4, 4, &[0, 1, 2, 3], 8).unwrap_or_else(|e| panic!("4-of-4: {e}"));
    sweep_mn(7, 12, &[0, 1, 3, 5, 8, 10, 11], 9).unwrap_or_else(|e| panic!("7-of-12: {e}"));
}

#[test]
fn mn_two_of_three_still_works_and_legacy_two_member_threshold_rules() {
    sweep_mn(2, 3, &[0, 2], 10).unwrap();
}

#[test]
fn mn_wrong_quorum_size_is_rejected_everywhere() {
    let (policy, members) = enroll_policy_mn(Network::Esmeralda, 3, 5);
    let record = policy_json_with_proofs(&policy, &members);
    let (_, recipient) = recipient_wallet();
    let (input, _) = funded_input(&policy);
    for q in ["[0,1]", "[0,1,2,3]", "[0,1,2,3,4]", "[0,0,1]", "[2,1,0]", "[0,1,5]", "[]", "[0,1,\"2\"]"] {
        assert!(
            WasmVaultAssembler::new(&record, q, &attempt_hex(1), &input, &recipient, 1000, 10).is_err(),
            "quorum {q} accepted by a 3-of-5 policy"
        );
    }
    assert!(WasmVaultAssembler::new(&record, "[0,1,2]", &attempt_hex(1), &input, &recipient, 1000, 10).is_ok());
}

#[test]
fn mn_threshold_and_member_bounds_in_enrollment() {
    let net = Network::Esmeralda;
    let make = |m: usize, n: usize| -> Option<VaultPolicy> {
        let mut members: Vec<PrivateKey> = (0..n).map(|_| PrivateKey::random(&mut rand::rng())).collect();
        members.sort_by_key(|k| CompressedPublicKey::from_secret_key(k).to_hex());
        let public: Vec<CompressedPublicKey> = members.iter().map(CompressedPublicKey::from_secret_key).collect();
        let id = VaultPolicy::enrollment_id(net, m, &public);
        let proofs: Vec<_> = members
            .iter()
            .map(|k| WalletMessageSchnorrSignature::sign(k, id.as_bytes(), &mut rand::rng()).unwrap())
            .collect();
        VaultPolicy::enroll(net, m, public, &proofs)
    };
    assert!(make(0, 3).is_none() && make(1, 3).is_none(), "threshold below 2 accepted");
    assert!(make(4, 3).is_none(), "threshold above n accepted");
    assert!(make(2, 2).is_some(), "2-of-2 must be allowed");
    assert!(make(6, 13).is_none(), "more than 12 members accepted");
    assert!(make(2, 12).is_some() && make(12, 12).is_some());
    // proof count mismatch
    let (policy, members) = enroll_policy_mn(net, 3, 5);
    let mut v: Value = serde_json::from_str(&policy_json_with_proofs(&policy, &members)).unwrap();
    v["proofs"].as_array_mut().unwrap().pop();
    assert!(parse_policy_record(&v.to_string()).is_err());
    // the threshold is bound into the policy id: same keys, other threshold => other id (and the record's proofs no longer verify)
    let mut w: Value = serde_json::from_str(&policy_json_with_proofs(&policy, &members)).unwrap();
    w["threshold"] = json!(2);
    assert!(parse_policy_record(&w.to_string()).is_err(), "threshold downgrade accepted with old proofs");
    w["threshold"] = json!(4);
    assert!(parse_policy_record(&w.to_string()).is_err());
    w["threshold"] = json!("3");
    assert!(parse_policy_record(&w.to_string()).is_err());
    let mut x: Value = serde_json::from_str(&policy_json_with_proofs(&policy, &members)).unwrap();
    x.as_object_mut().unwrap().remove("threshold");
    assert!(parse_policy_record(&x.to_string()).is_err(), "missing threshold must not default");
}

#[test]
fn mn_fewer_than_threshold_cannot_complete() {
    let (policy, members) = enroll_policy_mn(Network::Esmeralda, 3, 5);
    let record = policy_json_with_proofs(&policy, &members);
    let (_, recipient) = recipient_wallet();
    let (input, mask) = funded_input(&policy);
    let mut signers = signers_for(&policy, &members, &record);
    let mut asm = WasmVaultAssembler::new(&record, "[0,1,2]", &attempt_hex(3), &input, &recipient, 4_999_000, 1000).unwrap();
    let session = asm.session_json().unwrap();
    asm.import_input_mask(&mask).unwrap();
    for s in signers.iter_mut() {
        s.import_input_mask(&mask).unwrap();
    }
    // only two of the three required signers commit; the third slot is filled with a copy
    let c0 = signers[0].begin_round(&session).unwrap();
    let c1 = signers[1].begin_round(&session).unwrap();
    assert!(signers[0].reveal(&pack(&[c0.clone(), c1.clone()])).is_err(), "reveal with m-1 commitments accepted");
    assert!(signers[1].reveal(&pack(&[c0.clone(), c1.clone(), c1.clone()])).is_err(), "duplicated commitment accepted");
    // a signer outside the quorum cannot open a round
    assert!(signers[3].begin_round(&session).is_err());
}

// ---- restore: any holder of the group secrets can finish a session ----
#[test]
fn restored_assembler_finishes_the_same_session_and_rejects_bad_nonces() {
    let amount = 4_999_000;
    let (policy, members) = enroll_policy_mn(Network::Esmeralda, 2, 3);
    let record = policy_json_with_proofs(&policy, &members);
    let (wallet, recipient) = recipient_wallet();
    let (input, mask) = funded_input(&policy);
    let mut signers = signers_for(&policy, &members, &record);
    let original = WasmVaultAssembler::new(&record, "[0,2]", &attempt_hex(40), &input, &recipient, amount, 1000).unwrap();
    let session = original.session_json().unwrap();
    let nonces = original.export_nonces().unwrap();
    drop(original); // the proposer's tab is gone
    let mut asm = WasmVaultAssembler::restore(&record, &session, &nonces).unwrap();
    asm.import_input_mask(&mask).unwrap();
    for q in [0usize, 2] {
        signers[q].import_input_mask(&mask).unwrap();
    }
    let commitments = pack(&[0usize, 2].map(|q| signers[q].begin_round(&session).unwrap()));
    let reveals = pack(&[0usize, 2].map(|q| signers[q].reveal(&commitments).unwrap()));
    let proposal = asm.propose(&reveals, &commitments).unwrap();
    let pv: Value = serde_json::from_str(&proposal).unwrap();
    let out = serde_json::to_string(&pv["body"]["outputs"][0]).unwrap();
    let sid = asm.review_session_id(&proposal, &mask).unwrap();
    let receipt = wallet.confirm_vault_recipient(&sid, &recipient, &out, amount).unwrap();
    let gates = pack(&[0usize, 2].map(|q| signers[q].approve(&proposal, &receipt, &reveals).unwrap()));
    let partials = pack(&[0usize, 2].map(|q| signers[q].sign(&gates).unwrap()));
    let tx = asm.finalize(&proposal, &receipt, &gates, &partials, &reveals, &commitments, 10).unwrap();
    WasmVaultAssembler::validate_final(&record, &tx, 10).unwrap();
    // nonces from another session, truncated, garbage: all refused
    let other = WasmVaultAssembler::new(&record, "[0,2]", &attempt_hex(41), &input, &recipient, amount, 1000).unwrap();
    assert!(WasmVaultAssembler::restore(&record, &session, &other.export_nonces().unwrap()).is_err());
    assert!(WasmVaultAssembler::restore(&record, &session, "[]").is_err());
    assert!(WasmVaultAssembler::restore(&record, &session, "[\"00\",\"00\",\"00\",\"00\"]").is_err());
    // session of a different policy
    let (p2, m2) = enroll_policy_mn(Network::Esmeralda, 2, 3);
    assert!(WasmVaultAssembler::restore(&policy_json_with_proofs(&p2, &m2), &session, &nonces).is_err());
}
