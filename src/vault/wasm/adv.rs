// Adversarial tests for the vault protocol (PR #3). Child module of `wasm::tests`.
use super::*;
use std::panic::{AssertUnwindSafe, catch_unwind};

struct Flow {
    record: String,
    policy: VaultPolicy,
    members: [PrivateKey; 3],
    recipient_wallet: WasmWallet,
    recipient: String,
    input: String,
    input_mask: String,
    signers: Vec<WasmVaultSigner>,
    asm: WasmVaultAssembler,
    session: String,
    pair: [usize; 2],
    commitments: String,
    reveals: String,
    proposal: String,
}

fn flow(pair: [usize; 2], amount: u64, fee: u64, tag: u8) -> Flow {
    let (policy, members) = enroll_policy(Network::Esmeralda);
    let record = policy_json_with_proofs(&policy, &members);
    let (recipient_wallet, recipient) = recipient_wallet();
    let (input, input_mask) = funded_input(&policy);
    let mut signers = signers_for(&policy, &members, &record);
    let mut asm = WasmVaultAssembler::new(
        &record,
        &serde_json::to_string(&pair).unwrap(),
        &attempt_hex(tag),
        &input,
        &recipient,
        amount,
        fee,
    )
    .unwrap();
    let session = asm.session_json().unwrap();
    asm.import_input_mask(&input_mask).unwrap();
    for s in signers.iter_mut() {
        s.import_input_mask(&input_mask).unwrap();
    }
    let ca = signers[pair[0]].begin_round(&session).unwrap();
    let cb = signers[pair[1]].begin_round(&session).unwrap();
    let commitments = pack(&[ca, cb]);
    let ra = signers[pair[0]].reveal(&commitments).unwrap();
    let rb = signers[pair[1]].reveal(&commitments).unwrap();
    let reveals = pack(&[ra, rb]);
    let proposal = asm.propose(&reveals, &commitments).unwrap();
    Flow {
        record,
        policy,
        members,
        recipient_wallet,
        recipient,
        input,
        input_mask,
        signers,
        asm,
        session,
        pair,
        commitments,
        reveals,
        proposal,
    }
}

impl Flow {
    fn receipt_for(&self, proposal: &str, amount: u64) -> Result<String, String> {
        let v: Value = serde_json::from_str(proposal).unwrap();
        let out = serde_json::to_string(&v["body"]["outputs"][0]).unwrap();
        let sid = self
            .asm
            .review_session_id(proposal, &self.input_mask)
            .map_err(|e| e.to_string())?;
        self.recipient_wallet
            .confirm_vault_recipient(&sid, &self.recipient, &out, amount)
            .map_err(|e| format!("{e:?}"))
    }
    fn receipt(&self, amount: u64) -> String {
        self.receipt_for(&self.proposal, amount).unwrap()
    }
}

fn tamper(proposal: &str, f: impl FnOnce(&mut Value)) -> String {
    let mut v: Value = serde_json::from_str(proposal).unwrap();
    f(&mut v);
    v.to_string()
}

// ---- A: coordinator tampers with the proposal after the signers' terms were fixed ----
#[test]
fn adv_tampered_proposals_are_never_approved() {
    let amount = 4_999_000;
    let mut f = flow([0, 1], amount, 1000, 11);
    let receipt = f.receipt(amount);
    let cases: Vec<(&str, String)> = vec![
        ("fee+1", tamper(&f.proposal, |v| {
            let fee = v["body"]["kernels"][0]["fee"].as_u64().unwrap();
            v["body"]["kernels"][0]["fee"] = json!(fee + 1);
        })),
        ("output commitment flipped", tamper(&f.proposal, |v| {
            let c = v["body"]["outputs"][0]["commitment"].as_str().unwrap().to_string();
            let mut b: Vec<char> = c.chars().collect();
            b[5] = if b[5] == 'a' { 'b' } else { 'a' };
            v["body"]["outputs"][0]["commitment"] = json!(b.into_iter().collect::<String>());
        })),
        ("offset zeroed", tamper(&f.proposal, |v| {
            v["offset"] = json!("0".repeat(64));
        })),
        ("script_offset changed", tamper(&f.proposal, |v| {
            v["script_offset"] = json!("01".to_string() + &"0".repeat(62));
        })),
        ("duplicate output", tamper(&f.proposal, |v| {
            let o = v["body"]["outputs"][0].clone();
            v["body"]["outputs"].as_array_mut().unwrap().push(o);
        })),
        ("no outputs", tamper(&f.proposal, |v| {
            v["body"]["outputs"] = json!([]);
        })),
        ("lock height", tamper(&f.proposal, |v| {
            v["body"]["kernels"][0]["lock_height"] = json!(1_000_000);
        })),
    ];
    for (name, bad) in cases {
        let r = f.signers[0].approve(&bad, &receipt, &f.reveals);
        assert!(r.is_err(), "tampered proposal '{name}' was APPROVED");
        // signer must also not be usable afterwards with the same state (it was consumed -> idle)
    }
}

// ---- B: equivocation: coordinator shows signer A a different reveal for B ----
#[test]
fn adv_equivocated_reveals_are_rejected() {
    let amount = 4_999_000;
    let mut f = flow([0, 1], amount, 1000, 12);
    let receipt = f.receipt(amount);
    // run a second, independent round to harvest a *validly formed* alternative reveal for slot 1
    let mut g = flow([0, 1], amount, 1000, 12);
    let alt: Value = serde_json::from_str(&g.reveals).unwrap();
    let mine: Value = serde_json::from_str(&f.reveals).unwrap();
    let forged = serde_json::to_string(&json!([mine[0], alt[1]])).unwrap();
    assert!(f.signers[0].approve(&f.proposal, &receipt, &forged).is_err(), "equivocated reveal accepted");
}

// ---- B2: same reveal presented twice (A,A) / swapped order ----
#[test]
fn adv_duplicate_or_swapped_reveals_rejected() {
    let amount = 4_999_000;
    let mut f = flow([0, 1], amount, 1000, 13);
    let receipt = f.receipt(amount);
    let r: Value = serde_json::from_str(&f.reveals).unwrap();
    let dup = serde_json::to_string(&json!([r[0], r[0]])).unwrap();
    let swapped = serde_json::to_string(&json!([r[1], r[0]])).unwrap();
    assert!(f.signers[0].approve(&f.proposal, &receipt, &dup).is_err());
    assert!(f.signers[0].approve(&f.proposal, &receipt, &swapped).is_err());
}

// ---- C: enrollment attacks (rogue key, duplicates, wrong proofs) ----
#[test]
fn adv_enrollment_rejects_rogue_and_duplicate_members() {
    let net = Network::Esmeralda;
    let (policy, members) = enroll_policy(net);
    let pk: Vec<CompressedPublicKey> = members.iter().map(CompressedPublicKey::from_secret_key).collect();
    let good: Vec<WalletMessageSchnorrSignature> = members
        .iter()
        .map(|m| WalletMessageSchnorrSignature::sign(m, policy.id().as_bytes(), &mut rand::rng()).unwrap())
        .collect();
    // proof signed by an unrelated key
    let stranger = PrivateKey::random(&mut rand::rng());
    let bad = WalletMessageSchnorrSignature::sign(&stranger, policy.id().as_bytes(), &mut rand::rng()).unwrap();
    let members_arr = [pk[0].clone(), pk[1].clone(), pk[2].clone()];
    assert!(VaultPolicy::enroll(net, 2, members_arr.clone().to_vec(), &[good[0].clone(), good[1].clone(), bad.clone()]).is_none());
    // proof for a *different* policy id (replay a PoP from another enrollment)
    let (_, other_members) = enroll_policy(net);
    let other_id = VaultPolicy::enrollment_id(net, 2, &other_members.iter().map(CompressedPublicKey::from_secret_key).collect::<Vec<_>>());
    let wrong_ctx = WalletMessageSchnorrSignature::sign(&members[2], other_id.as_bytes(), &mut rand::rng()).unwrap();
    assert!(VaultPolicy::enroll(net, 2, members_arr.clone().to_vec(), &[good[0].clone(), good[1].clone(), wrong_ctx]).is_none());
    // duplicate member key
    let dup = [pk[0].clone(), pk[0].clone(), pk[1].clone()];
    let dup_id = VaultPolicy::enrollment_id(net, 2, &dup);
    let dp: Vec<_> = [&members[0], &members[0], &members[1]]
        .iter()
        .map(|m| WalletMessageSchnorrSignature::sign(m, dup_id.as_bytes(), &mut rand::rng()).unwrap())
        .collect();
    assert!(VaultPolicy::enroll(net, 2, dup.to_vec(), &[dp[0].clone(), dp[1].clone(), dp[2].clone()]).is_none());
    // opposite keys: pk and -pk sum to the identity -> degenerate quorum
    let neg = PrivateKey::default() - &members[0];
    let negpk = CompressedPublicKey::from_secret_key(&neg);
    let mut trio = [pk[0].clone(), negpk, pk[1].clone()];
    trio.sort_by_key(|k| k.to_hex());
    let tid = VaultPolicy::enrollment_id(net, 2, &trio);
    let secret_for = |k: &CompressedPublicKey| {
        [&members[0], &neg, &members[1]]
            .into_iter()
            .find(|s| &CompressedPublicKey::from_secret_key(s) == k)
            .unwrap()
            .clone()
    };
    let tp: Vec<_> = trio
        .iter()
        .map(|k| WalletMessageSchnorrSignature::sign(&secret_for(k), tid.as_bytes(), &mut rand::rng()).unwrap())
        .collect();
    assert!(VaultPolicy::enroll(net, 2, trio.to_vec(), &[tp[0].clone(), tp[1].clone(), tp[2].clone()]).is_none(),
        "policy with pk + (-pk) quorum accepted");
    // cross-network: same members enrolled under mainnet id must not verify as esmeralda
    let mid = VaultPolicy::enrollment_id(Network::MainNet, 2, &members_arr);
    assert_ne!(mid, *policy.id());
    let mp: Vec<_> = members.iter().map(|m| WalletMessageSchnorrSignature::sign(m, mid.as_bytes(), &mut rand::rng()).unwrap()).collect();
    assert!(VaultPolicy::enroll(net, 2, members_arr.to_vec(), &[mp[0].clone(), mp[1].clone(), mp[2].clone()]).is_none());
}

// ---- D/E: nonce safety: a signer must never sign twice ----
#[test]
fn adv_signer_cannot_sign_twice_or_restart() {
    let amount = 4_999_000;
    let mut f = flow([0, 1], amount, 1000, 14);
    let receipt = f.receipt(amount);
    let ga = f.signers[0].approve(&f.proposal, &receipt, &f.reveals).unwrap();
    let gb = f.signers[1].approve(&f.proposal, &receipt, &f.reveals).unwrap();
    let gates = pack(&[ga.clone(), gb.clone()]);
    let p1 = f.signers[0].sign(&gates).unwrap();
    // identical bytes => identical cached response (no fresh nonce)
    assert_eq!(p1, f.signers[0].sign(&gates).unwrap());
    // same content, different whitespace => must NOT yield a second signature
    let spaced = format!(" {} ", gates.replace(',', ", "));
    assert!(f.signers[0].sign(&spaced).is_err(), "re-sign with reformatted request produced a 2nd partial");
    // different (mutated) gates after signing
    assert!(f.signers[0].sign(&pack(&[gb.clone(), ga.clone()])).is_err());
    // restarting a round / new session after signing
    assert!(f.signers[0].begin_round(&f.session).is_ok(), "cached replay is allowed");
    let other = flow([0, 1], amount, 1000, 15);
    let _ = other;
    // brand new session text must be refused while state is Signed
    let (_, r2) = recipient_wallet();
    let a2 = WasmVaultAssembler::new(&f.record, "[0,1]", &attempt_hex(77), &f.input, &r2, amount, 1000).unwrap();
    assert!(f.signers[0].begin_round(&a2.session_json().unwrap()).is_err());
    // re-approve with a different request after Revealed->Signed
    assert!(f.signers[0].approve(&f.proposal, &receipt, &spaced_json(&f.reveals)).is_err());
}
fn spaced_json(s: &str) -> String { format!(" {s}") }

// ---- F: bad / swapped partials; assembler lifecycle ----
#[test]
fn adv_bad_partials_rejected_and_assembler_state() {
    let amount = 4_999_000;
    let mut f = flow([0, 1], amount, 1000, 16);
    let receipt = f.receipt(amount);
    let ga = f.signers[0].approve(&f.proposal, &receipt, &f.reveals).unwrap();
    let gb = f.signers[1].approve(&f.proposal, &receipt, &f.reveals).unwrap();
    let gates = pack(&[ga, gb]);
    let pa = f.signers[0].sign(&gates).unwrap();
    let pb = f.signers[1].sign(&gates).unwrap();
    // swapped partial order must fail
    let swapped = pack(&[pb.clone(), pa.clone()]);
    assert!(f.asm.finalize(&f.proposal, &receipt, &gates, &swapped, &f.reveals, &f.commitments, 10).is_err());
    // tampered paired offset must fail
    let mut v: Value = serde_json::from_str(&pa).unwrap();
    v["pairedOffsetHex"] = json!("01".to_string() + &"0".repeat(62));
    let bad = pack(&[v.to_string(), pb.clone()]);
    assert!(f.asm.finalize(&f.proposal, &receipt, &gates, &bad, &f.reveals, &f.commitments, 10).is_err());
    // a partial from a different (honest) round must fail
    let mut other = flow([0, 1], amount, 1000, 17);
    let orc = other.receipt(amount);
    let oa = other.signers[0].approve(&other.proposal, &orc, &other.reveals).unwrap();
    let ob = other.signers[1].approve(&other.proposal, &orc, &other.reveals).unwrap();
    let og = pack(&[oa, ob]);
    let opa = other.signers[0].sign(&og).unwrap();
    assert!(f.asm.finalize(&f.proposal, &receipt, &gates, &pack(&[opa, pb.clone()]), &f.reveals, &f.commitments, 10).is_err());
    // after failed attempts the coordinator must still be able to finish with honest partials
    let honest = pack(&[pa.clone(), pb.clone()]);
    let tx = f.asm
        .finalize(&f.proposal, &receipt, &gates, &honest, &f.reveals, &f.commitments, 10)
        .expect("assembler must survive rejected partials");
    WasmVaultAssembler::validate_final(&f.record, &tx, 10).unwrap();
    // and it is one-shot afterwards, except for the byte-identical cached replay
    assert_eq!(tx, f.asm.finalize(&f.proposal, &receipt, &gates, &honest, &f.reveals, &f.commitments, 10).unwrap());
    assert!(f.asm.finalize(&f.proposal, &receipt, &gates, &(honest.clone() + " "), &f.reveals, &f.commitments, 10).is_err());
}

// ---- F2: a failed finalize can name the signer who sent the bad partial ----
#[test]
fn adv_bad_partials_are_blamed_on_the_right_member() {
    let amount = 4_999_000;
    let mut f = flow([0, 1], amount, 1000, 18);
    let receipt = f.receipt(amount);
    let ga = f.signers[0].approve(&f.proposal, &receipt, &f.reveals).unwrap();
    let gb = f.signers[1].approve(&f.proposal, &receipt, &f.reveals).unwrap();
    let gates = pack(&[ga, gb]);
    let pa = f.signers[0].sign(&gates).unwrap();
    let pb = f.signers[1].sign(&gates).unwrap();
    let blame = |f: &Flow, partials: &str| -> Vec<usize> {
        serde_json::from_str(&f.asm.bad_partials(&f.proposal, &receipt, &gates, partials, &f.reveals, &f.commitments).unwrap()).unwrap()
    };
    assert!(blame(&f, &pack(&[pa.clone(), pb.clone()])).is_empty(), "honest partials: nobody is blamed");
    // a tampered partial blames its sender and only its sender
    let tamper = |p: &str| {
        let mut v: Value = serde_json::from_str(p).unwrap();
        v["pairedOffsetHex"] = json!("01".to_string() + &"0".repeat(62));
        v.to_string()
    };
    assert_eq!(blame(&f, &pack(&[tamper(&pa), pb.clone()])), vec![0]);
    assert_eq!(blame(&f, &pack(&[pa.clone(), tamper(&pb)])), vec![1]);
    assert_eq!(blame(&f, &pack(&[tamper(&pa), tamper(&pb)])), vec![0, 1]);
    // swapped partials: each slot holds the other signer's partial, so both fail
    assert_eq!(blame(&f, &pack(&[pb.clone(), pa.clone()])), vec![0, 1]);
    // a partial from another round is blamed on the slot that carried it
    let mut other = flow([0, 1], amount, 1000, 19);
    let orc = other.receipt(amount);
    let oa = other.signers[0].approve(&other.proposal, &orc, &other.reveals).unwrap();
    let ob = other.signers[1].approve(&other.proposal, &orc, &other.reveals).unwrap();
    let opa = other.signers[0].sign(&pack(&[oa, ob])).unwrap();
    assert_eq!(blame(&f, &pack(&[opa, pb.clone()])), vec![0]);
    // blaming must not consume the one-time nonces: an honest finalize still works afterwards
    let tx = f.asm.finalize(&f.proposal, &receipt, &gates, &pack(&[pa, pb]), &f.reveals, &f.commitments, 10).unwrap();
    WasmVaultAssembler::validate_final(&f.record, &tx, 10).unwrap();
    // if the round itself is broken (a wrong gate set), nobody can be blamed
    let wrong_gates = pack(&[gates_first(&gates), gates_first(&gates)]);
    assert!(other.asm.bad_partials(&f.proposal, &receipt, &wrong_gates, &pack(&[]), &f.reveals, &f.commitments).is_err());
}

fn gates_first(gates: &str) -> String {
    serde_json::from_str::<Vec<Value>>(gates).unwrap()[0].to_string()
}

// ---- G: binding ----
#[test]
fn adv_bind_rejects_wrong_slot_and_foreign_policy() {
    let (policy, members) = enroll_policy(Network::Esmeralda);
    let record = policy_json_with_proofs(&policy, &members);
    let mut s = WasmVaultSigner::from_secret_key_hex("esmeralda", &members[0].to_hex()).unwrap();
    assert!(s.bind(&record, 1).is_err());
    assert!(s.bind(&record, 3).is_err());
    assert!(s.bind(&record, u32::MAX).is_err());
    let mut outsider = WasmVaultSigner::new("esmeralda").unwrap();
    assert!(outsider.bind(&record, 0).is_err());
    let mut wrong_net = WasmVaultSigner::from_secret_key_hex("mainnet", &members[0].to_hex()).unwrap();
    assert!(wrong_net.bind(&record, 0).is_err());
    // tampered policy record: swap a member pubkey
    let mut v: Value = serde_json::from_str(&record).unwrap();
    v["members"][1] = v["members"][2].clone();
    assert!(s.bind(&v.to_string(), 0).is_err());
    // zero secret
    assert!(WasmVaultSigner::from_secret_key_hex("esmeralda", &"0".repeat(64)).is_err());
}

// ---- H: fee abuse is rejected ----
#[test]
fn adv_extreme_fee_is_rejected() {
    assert!(run_wasm_sweep([0, 1], 1, 4_999_999, 18).is_err(), "fee burning the vault accepted");
    assert!(run_wasm_sweep([0, 1], 2_000_000, 1_000_001, 18).is_err(), "fee above absolute cap accepted");
    assert!(run_wasm_sweep([0, 1], 4_999_000, 1000, 18).is_ok());
}

// ---- I: gate from a non-quorum member ----
#[test]
fn adv_non_quorum_gate_rejected() {
    let amount = 4_999_000;
    let mut f = flow([0, 1], amount, 1000, 19);
    let receipt = f.receipt(amount);
    let ga = f.signers[0].approve(&f.proposal, &receipt, &f.reveals).unwrap();
    // member 2 produces a gate over the same policy id (it is a constant message)
    let mut other = WasmVaultSigner::from_secret_key_hex("esmeralda", &f.members[2].to_hex()).unwrap();
    other.bind(&f.record, 2).unwrap();
    let _ = &f.policy;
    let id = f.policy.id().as_bytes().to_vec();
    let sig = tari_script::CheckSigSchnorrSignature::sign(&f.members[2], &id, &mut rand::rng()).unwrap();
    let c = tari_script::CompressedCheckSigSchnorrSignature::new_from_schnorr(sig);
    let gc = check_sig_to_json(&c).to_string();
    let gb = f.signers[1].approve(&f.proposal, &receipt, &f.reveals).unwrap();
    let evil = pack(&[ga.clone(), gc]);
    assert!(f.signers[0].sign(&evil).is_err(), "signer produced a partial for a non-quorum gate");
    let _ = gb;
}

// ---- K/O: wrong input / wrong network recipient ----
#[test]
fn adv_wrong_input_script_or_network_rejected() {
    let (policy, members) = enroll_policy(Network::Esmeralda);
    let record = policy_json_with_proofs(&policy, &members);
    let (_, recipient) = recipient_wallet();
    // input not locked to the policy script
    let funding = KeyManager::new_random().unwrap();
    let out = create_self_utxo_impl(&funding, 5_000_000).unwrap().to_transaction_output().unwrap();
    let plain = serde_json::to_string(&out).unwrap();
    assert!(WasmVaultAssembler::new(&record, "[0,1]", &attempt_hex(1), &plain, &recipient, 1000, 10).is_err());
    // zero amount, zero attempt, overflow, bad quorum
    let (input, _) = funded_input(&policy);
    assert!(WasmVaultAssembler::new(&record, "[0,1]", &attempt_hex(1), &input, &recipient, 0, 10).is_err());
    assert!(WasmVaultAssembler::new(&record, "[0,1]", &"00".repeat(32), &input, &recipient, 1000, 10).is_err());
    assert!(WasmVaultAssembler::new(&record, "[0,1]", &attempt_hex(1), &input, &recipient, u64::MAX, 10).is_err());
    for q in ["[1,0]", "[0,0]", "[0,3]", "[2,2]", "[0]", "[0,1,2]", "[-1,1]", "[1.5,2]"] {
        assert!(WasmVaultAssembler::new(&record, q, &attempt_hex(1), &input, &recipient, 1000, 10).is_err(), "quorum {q}");
    }
    // mainnet recipient in an esmeralda vault
    let parsed = tari_common_types::tari_address::TariAddress::from_base58(&recipient).unwrap();
    let main_addr = tari_common_types::tari_address::TariAddress::new_dual_address_with_default_features(
        parsed.public_view_key().unwrap().clone(),
        parsed.public_spend_key().clone(),
        Network::MainNet,
    )
    .unwrap()
    .to_base58();
    assert!(WasmVaultAssembler::new(&record, "[0,1]", &attempt_hex(1), &input, &main_addr, 1000, 10).is_err());
}

// ---- L: receipt replay / mismatch ----
#[test]
fn adv_receipt_cannot_be_reused_or_forged() {
    let amount = 4_999_000;
    let mut f = flow([0, 1], amount, 1000, 20);
    let good = f.receipt(amount);
    // receipt from a different round
    let g = flow([0, 1], amount, 1000, 20);
    assert!(f.signers[0].approve(&f.proposal, &g.receipt(amount), &f.reveals).is_err(), "receipt from other session accepted");
    // zeroed receipt
    let z = json!({"nonceHex": "0".repeat(64), "signatureHex": "0".repeat(64)}).to_string();
    assert!(f.signers[0].approve(&f.proposal, &z, &f.reveals).is_err());
    // scalar tampered
    let mut v: Value = serde_json::from_str(&good).unwrap();
    v["signatureHex"] = json!("01".to_string() + &"0".repeat(62));
    assert!(f.signers[0].approve(&f.proposal, &v.to_string(), &f.reveals).is_err());
    // the honest receipt does not verify for another address, session or amount
    let rv: Value = serde_json::from_str(&good).unwrap();
    let sid = f.asm.review_session_id(&f.proposal, &f.input_mask).unwrap();
    let pv: Value = serde_json::from_str(&f.proposal).unwrap();
    let out: TransactionOutput = serde_json::from_value(pv["body"]["outputs"][0].clone()).unwrap();
    let out_hash = crate::wallet::vault_recipient_output_hash(out).to_hex();
    let verify = |addr: &str, sid: &str, amt: u64| {
        crate::wallet::verify_vault_recipient_confirmation(
            "esmeralda", addr, sid, &out_hash, amt,
            rv["nonceHex"].as_str().unwrap(), rv["signatureHex"].as_str().unwrap(),
        ).unwrap()
    };
    assert!(verify(&f.recipient, &sid, amount));
    assert!(!verify(&f.recipient, &sid, amount - 1));
    assert!(!verify(&f.recipient, &"00".repeat(32), amount));
    let (_, other_addr) = recipient_wallet();
    assert!(!verify(&other_addr, &sid, amount));
}

// ---- N: no panics on malformed input to any entry point ----
fn mutate(s: &str, seed: u64) -> String {
    let mut x = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
    let mut next = || { x ^= x << 13; x ^= x >> 7; x ^= x << 17; x };
    let mut b: Vec<u8> = s.bytes().collect();
    if b.is_empty() { return s.into(); }
    match next() % 6 {
        0 => { let i = (next() as usize) % b.len(); b[i] = b"0123456789abcdefg\"{}[],: -"[(next() as usize) % 26]; }
        1 => { let n = (next() as usize) % b.len(); b.truncate(n); }
        2 => { let i = (next() as usize) % b.len(); b.remove(i); }
        3 => { let i = (next() as usize) % b.len(); b.insert(i, b'9'); }
        4 => { let i = (next() as usize) % b.len(); let j = (next() as usize) % b.len(); b.swap(i, j); }
        _ => { for _ in 0..4 { let i = (next() as usize) % b.len(); b[i] = b'0'; } }
    }
    String::from_utf8_lossy(&b).into_owned()
}

#[test]
fn adv_no_panics_on_malformed_inputs() {
    let amount = 4_999_000;
    let f = flow([0, 1], amount, 1000, 21);
    let receipt = f.receipt(amount);
    let mut panics: Vec<String> = Vec::new();
    let mut run = |name: &str, i: u64, body: &mut dyn FnMut()| {
        if catch_unwind(AssertUnwindSafe(|| body())).is_err() {
            panics.push(format!("{name}#{i}"));
        }
    };
    let prev = std::panic::take_hook();
    std::panic::set_hook(Box::new(|_| {}));
    for i in 0..120u64 {
        let m_session = mutate(&f.session, i);
        let m_record = mutate(&f.record, i + 1000);
        let m_comm = mutate(&f.commitments, i + 2000);
        let m_rev = mutate(&f.reveals, i + 3000);
        let m_prop = mutate(&f.proposal, i + 4000);
        let m_rcpt = mutate(&receipt, i + 5000);
        run("policy-bind", i, &mut || {
            let mut s = WasmVaultSigner::from_secret_key_hex("esmeralda", &f.members[0].to_hex()).unwrap();
            let _ = s.bind(&m_record, 0);
        });
        run("begin_round", i, &mut || {
            let mut s = signers_for(&f.policy, &f.members, &f.record);
            let _ = s[0].begin_round(&m_session);
        });
        run("assembler-new", i, &mut || {
            let _ = WasmVaultAssembler::new(&m_record, &mutate("[0,1]", i), &mutate(&attempt_hex(1), i), &mutate(&f.input, i + 9), &mutate(&f.recipient, i + 7), 1000, 10);
        });
        run("reveal", i, &mut || {
            let mut s = signers_for(&f.policy, &f.members, &f.record);
            let _ = s[0].begin_round(&f.session);
            let _ = s[0].reveal(&m_comm);
        });
        run("approve", i, &mut || {
            let mut s = signers_for(&f.policy, &f.members, &f.record);
            s[0].import_input_mask(&f.input_mask).unwrap();
            let _ = s[0].begin_round(&f.session);
            let _ = s[0].reveal(&f.commitments);
            let _ = s[0].approve(&m_prop, &m_rcpt, &m_rev);
        });
        run("review", i, &mut || {
            let mut s = signers_for(&f.policy, &f.members, &f.record);
            s[0].import_input_mask(&f.input_mask).unwrap();
            let _ = s[0].review(&m_session, &m_prop);
        });
        run("propose", i, &mut || { let _ = f.asm.propose(&m_rev, &m_comm); });
        run("validate_final", i, &mut || { let _ = WasmVaultAssembler::validate_final(&m_record, &m_prop, 10); });
        run("sign", i, &mut || {
            let mut s = signers_for(&f.policy, &f.members, &f.record);
            let _ = s[0].sign(&m_comm);
        });
    }
    std::panic::set_hook(prev);
    assert!(panics.is_empty(), "PANICS on malformed input: {panics:?}");
}
