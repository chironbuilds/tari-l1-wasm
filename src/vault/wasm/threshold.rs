// Threshold (FROST-keyed) vault tests. The key comes from the library's DKG; the spend goes through
// the same round as a multisig vault, with each signer using its share weighted for the quorum.
// Child of `wasm::tests`.
use super::{audit::{audit_pair, deposit, sweep, signers_with_secret, World, DEPOSIT, FEE}, *};
use crate::vault::frost_spike::{dkg, tari_public, tari_secret};
use frost_ristretto255 as frost;

fn id(i: usize) -> frost::Identifier {
    frost::Identifier::try_from(i as u16).unwrap()
}

/// A real DKG, then a policy record whose proofs are each share's proof of possession.
pub(super) fn threshold_world(m: usize, n: usize) -> World {
    threshold_world_with(m, n, None)
}

pub(super) fn threshold_world_with(m: usize, n: usize, audit: Option<(PrivateKey, CompressedPublicKey)>) -> World {
    let audit_pub = audit.as_ref().map(|(_, p)| p.clone());
    let (packages, public) = dkg(m as u16, n as u16);
    let group = tari_public(&public.verifying_key().serialize().unwrap());
    let shares: Vec<PrivateKey> = (1..=n).map(|i| tari_secret(&packages[&id(i)].signing_share().serialize())).collect();
    let public_shares: Vec<CompressedPublicKey> =
        (1..=n).map(|i| tari_public(&packages[&id(i)].verifying_share().serialize().unwrap())).collect();
    let pid = VaultPolicy::enrollment_id_threshold(Network::Esmeralda, m, &group, &public_shares, audit_pub.as_ref());
    let proofs: Vec<_> = shares.iter().map(|k| WalletMessageSchnorrSignature::sign(k, pid.as_bytes(), &mut rand::rng()).unwrap()).collect();
    let policy = VaultPolicy::enroll_threshold(Network::Esmeralda, m, group.clone(), public_shares, audit_pub.clone(), &proofs).expect("honest DKG output enrols");
    let mut value: Value = serde_json::from_str(&policy_json_with_proofs(&policy, &shares)).unwrap();
    value["groupKeyHex"] = json!(group.to_hex());
    if let Some(p) = &audit_pub {
        value["auditKeyHex"] = json!(p.to_hex());
    }
    World { secret: audit.map(|(k, _)| k).unwrap_or_default(), record: value.to_string(), policy, members: shares }
}

fn record_with(w: &World, edit: impl FnOnce(&mut Value)) -> String {
    let mut v: Value = serde_json::from_str(&w.record).unwrap();
    edit(&mut v);
    v.to_string()
}

#[test]
fn a_threshold_policy_looks_like_a_single_key_output_and_parses_back() {
    let w = threshold_world(2, 3);
    assert_eq!(w.policy.script().unwrap().to_string().matches("PushPubKey").count(), 1, "one key, no multisig opcode");
    assert!(w.policy.is_threshold() && w.policy.group().is_some());
    let parsed = parse_policy_record(&w.record).unwrap();
    assert_eq!(parsed.id(), w.policy.id());
    assert_eq!(parsed.group(), w.policy.group());
}

#[test]
fn every_quorum_of_a_threshold_vault_spends_and_passes_consensus_validation() {
    for (m, n, tag) in [(2usize, 3usize, 100u8), (3, 5, 110), (2, 2, 120)] {
        let w = threshold_world(m, n);
        // every m-subset of members, as policy indexes
        let mut checked = 0;
        for mask in 0u32..(1 << n) {
            if mask.count_ones() as usize != m {
                continue;
            }
            let quorum: Vec<usize> = (0..n).filter(|i| mask & (1 << i) != 0).collect();
            let amount = DEPOSIT - FEE;
            let s = sweep(&w, signers_with_secret(&w, false), &quorum, tag.wrapping_add(checked as u8), amount, 0);
            let (tx, _) = s.finish(amount);
            WasmVaultAssembler::validate_final(&w.record, &tx, 10).unwrap_or_else(|e| panic!("{m}-of-{n} quorum {quorum:?}: {e}"));
            checked += 1;
        }
        assert!(checked >= 1);
    }
}

#[test]
fn a_threshold_vault_pays_with_change_and_the_change_is_spendable_again() {
    let w = threshold_world(2, 3);
    let amount = 2_000_000;
    let change = DEPOSIT - amount - FEE;
    let s = sweep(&w, signers_with_secret(&w, false), &[0, 2], 130, amount, change);
    let (tx, asm) = s.finish(amount);
    WasmVaultAssembler::validate_final(&w.record, &tx, 10).unwrap();
    let dep: Value = serde_json::from_str(&asm.change_deposit(&tx).unwrap().expect("change deposit")).unwrap();
    assert_eq!(dep["valueMicro"], json!(change.to_string()));
}

#[test]
fn a_threshold_policy_rejects_every_kind_of_tampering() {
    let w = threshold_world(2, 3);
    let other = threshold_world(2, 3);
    // another vault's group key, with this vault's shares and proofs
    assert!(parse_policy_record(&record_with(&w, |v| v["groupKeyHex"] = json!(other.policy.group().unwrap().to_hex()))).is_err());
    // the group key removed: it must not silently become a multisig vault
    assert!(parse_policy_record(&record_with(&w, |v| { v.as_object_mut().unwrap().remove("groupKeyHex"); })).is_err());
    // a different threshold
    assert!(parse_policy_record(&record_with(&w, |v| v["threshold"] = json!(3))).is_err());
    // shares swapped between two slots (proofs no longer match their keys)
    assert!(parse_policy_record(&record_with(&w, |v| { let m = v["members"].as_array_mut().unwrap(); m.swap(0, 1); })).is_err());
    // one member's share replaced by another vault's, with that vault's proof
    let mixed = record_with(&w, |v| {
        v["members"][1] = serde_json::from_str::<Value>(&other.record).unwrap()["members"][1].clone();
        v["proofs"][1] = serde_json::from_str::<Value>(&other.record).unwrap()["proofs"][1].clone();
    });
    assert!(parse_policy_record(&mixed).is_err());
    // an audit key added or the group key reused as a share
    assert!(parse_policy_record(&record_with(&w, |v| v["auditKeyHex"] = json!(audit_pair_hex()))).is_err());
}

fn audit_pair_hex() -> String {
    CompressedPublicKey::from_secret_key(&PrivateKey::random(&mut rand::rng())).to_hex()
}

#[test]
fn shares_that_do_not_lie_on_one_polynomial_are_refused_even_with_valid_proofs() {
    // 2-of-3 shares from two different sharings: every proof of possession is valid, but the shares do
    // not interpolate to one group key, so the policy must not enrol.
    let a = threshold_world(2, 3);
    let b = threshold_world(2, 3);
    let group = a.policy.group().unwrap().clone();
    let mut shares: Vec<CompressedPublicKey> = a.policy.members().to_vec();
    shares[2] = b.policy.members()[2].clone();
    let mut secrets = a.members.clone();
    secrets[2] = b.members[2].clone();
    let pid = VaultPolicy::enrollment_id_threshold(Network::Esmeralda, 2, &group, &shares, None);
    let proofs: Vec<_> = secrets.iter().map(|k| WalletMessageSchnorrSignature::sign(k, pid.as_bytes(), &mut rand::rng()).unwrap()).collect();
    assert!(VaultPolicy::enroll_threshold(Network::Esmeralda, 2, group, shares, None, &proofs).is_none());
}

#[test]
fn a_member_outside_the_quorum_cannot_join_and_a_wrong_share_cannot_bind() {
    let w = threshold_world(2, 3);
    let mut signers = signers_with_secret(&w, false);
    // a signer bound to slot 1 tries to start a round for the quorum [0, 2]
    let s = sweep(&w, signers_with_secret(&w, false), &[0, 2], 140, DEPOSIT - FEE, 0);
    assert!(signers[1].begin_round(&s.session).is_err(), "member 1 is not in quorum [0,2]");
    // a share that does not match the slot's public share
    let mut wrong = WasmVaultSigner::from_secret_key_hex("esmeralda", &PrivateKey::random(&mut rand::rng()).to_hex()).unwrap();
    assert!(wrong.bind(&w.record, 0).is_err());
    // someone else's share in this slot
    let mut other_share = WasmVaultSigner::from_secret_key_hex("esmeralda", &w.members[1].to_hex()).unwrap();
    assert!(other_share.bind(&w.record, 0).is_err());
}

#[test]
fn a_bad_partial_in_a_threshold_vault_is_blamed_on_its_sender() {
    let w = threshold_world(2, 3);
    let mut s = sweep(&w, signers_with_secret(&w, false), &[0, 2], 150, DEPOSIT - FEE, 0);
    let receipt = s.receipt(DEPOSIT - FEE);
    let gates = pack(&s.quorum.iter().map(|&q| s.signers[q].approve(&s.proposal, &receipt, &s.reveals).unwrap()).collect::<Vec<_>>());
    let partials: Vec<String> = s.quorum.iter().map(|&q| s.signers[q].sign(&gates).unwrap()).collect();
    let bad = |p: &str| { let mut v: Value = serde_json::from_str(p).unwrap(); v["pairedOffsetHex"] = json!("01".to_string() + &"0".repeat(62)); v.to_string() };
    let blame = |ps: &[String]| -> Vec<usize> {
        serde_json::from_str(&s.asm.bad_partials(&s.proposal, &receipt, &gates, &pack(ps), &s.reveals, &s.commitments).unwrap()).unwrap()
    };
    assert!(blame(&partials).is_empty());
    assert_eq!(blame(&[partials[0].clone(), bad(&partials[1])]), vec![2]);
    let _ = &mut s;
}

// ---------------------------------------------------------------- the key setup (WasmDkg)

use crate::vault::dkg::WasmDkg;

fn json_map(entries: &[(usize, String)]) -> String {
    let mut m = serde_json::Map::new();
    for (k, v) in entries {
        m.insert(k.to_string(), Value::String(v.clone()));
    }
    Value::Object(m).to_string()
}

struct Run {
    dkgs: Vec<WasmDkg>,
    r1: Vec<String>,
    /// r2[sender][recipient index] as hex
    r2: Vec<std::collections::BTreeMap<usize, String>>,
}

fn others_r1(run: &Run, me: usize) -> String {
    json_map(&run.r1.iter().enumerate().filter(|(i, _)| *i != me).map(|(i, p)| (i + 1, p.clone())).collect::<Vec<_>>())
}

fn start(m: usize, n: usize) -> Run {
    let dkgs: Vec<WasmDkg> = (1..=n).map(|i| WasmDkg::new("esmeralda", i as u32, n as u32, m as u32).unwrap()).collect();
    let r1: Vec<String> = dkgs.iter().map(|d| d.round1_package()).collect();
    let mut run = Run { dkgs, r1, r2: vec![] };
    for me in 0..n {
        let input = others_r1(&run, me);
        let out: Value = serde_json::from_str(&run.dkgs[me].round2(&input).unwrap()).unwrap();
        run.r2.push(out.as_object().unwrap().iter().map(|(k, v)| (k.parse::<usize>().unwrap(), v.as_str().unwrap().to_string())).collect());
    }
    run
}

fn inbox(run: &Run, me: usize) -> Vec<(usize, String)> {
    (0..run.r2.len()).filter(|s| *s != me).map(|s| (s + 1, run.r2[s][&(me + 1)].clone())).collect()
}

#[test]
fn an_honest_key_setup_gives_everyone_the_same_key_and_a_vault_that_spends() {
    for (m, n) in [(2usize, 3usize), (3, 5)] {
        let mut run = start(m, n);
        let mut results = vec![];
        for me in 0..n {
            let (r1, r2) = (others_r1(&run, me), json_map(&inbox(&run, me)));
            results.push(run.dkgs[me].finish(&r1, &r2).unwrap());
        }
        assert!(results.windows(2).all(|p| p[0] == p[1]), "every member gets the same group key and public shares");
        let public: Value = serde_json::from_str(&results[0]).unwrap();
        let group = CompressedPublicKey::from_hex(public["groupKeyHex"].as_str().unwrap()).unwrap();
        let shares_pub: Vec<CompressedPublicKey> = public["sharesHex"].as_array().unwrap().iter().map(|s| CompressedPublicKey::from_hex(s.as_str().unwrap()).unwrap()).collect();
        let secrets: Vec<PrivateKey> = run.dkgs.iter().map(|d| PrivateKey::from_hex(&d.export_share().unwrap()).unwrap()).collect();
        // each member's exported secret matches its public share
        for (s, p) in secrets.iter().zip(&shares_pub) {
            assert_eq!(CompressedPublicKey::from_secret_key(s), *p);
        }
        // enrol with proofs made by the members' shares, then spend with the first m members
        let pid = VaultPolicy::enrollment_id_threshold(Network::Esmeralda, m, &group, &shares_pub, None);
        let proofs: Vec<_> = secrets.iter().map(|k| WalletMessageSchnorrSignature::sign(k, pid.as_bytes(), &mut rand::rng()).unwrap()).collect();
        let policy = VaultPolicy::enroll_threshold(Network::Esmeralda, m, group.clone(), shares_pub, None, &proofs).unwrap();
        let mut value: Value = serde_json::from_str(&policy_json_with_proofs(&policy, &secrets)).unwrap();
        value["groupKeyHex"] = json!(group.to_hex());
        let w = World { secret: PrivateKey::default(), record: value.to_string(), policy, members: secrets };
        let quorum: Vec<usize> = (0..m).collect();
        let (tx, _) = sweep(&w, signers_with_secret(&w, false), &quorum, 160, DEPOSIT - FEE, 0).finish(DEPOSIT - FEE);
        WasmVaultAssembler::validate_final(&w.record, &tx, 10).unwrap();
    }
}

#[test]
fn a_bad_share_is_caught_and_the_sender_is_named() {
    let mut run = start(2, 3);
    // member 2 sends member 1 a share that has been altered in transit (or was never right)
    let mut to_me = inbox(&run, 0);
    let (sender, good) = to_me[0].clone();
    let mut bytes = hex_to_vec(&good);
    let last = bytes.len() - 1;
    bytes[last] ^= 1;
    to_me[0] = (sender, tari_utilities::hex::to_hex(&bytes));
    let r1 = others_r1(&run, 0);
    let err = run.dkgs[0].finish(&r1, &json_map(&to_me)).unwrap_err();
    assert!(err.contains("dkg"), "{err}");
    assert!(err.contains("Invalid secret share") && err.contains(&format!("member {sender}")), "the error must name the sender: {err}");
}

fn hex_to_vec(h: &str) -> Vec<u8> {
    use tari_utilities::hex::Hex;
    Vec::<u8>::from_hex(h).unwrap()
}

#[test]
fn another_members_round_one_package_cannot_be_replayed_as_your_own() {
    let mut dkgs: Vec<WasmDkg> = (1..=3).map(|i| WasmDkg::new("esmeralda", i, 3, 2).unwrap()).collect();
    let p1 = dkgs[0].round1_package();
    let p2 = dkgs[1].round1_package();
    // member 3 is handed member 1's package labelled as member 2's: its proof of possession names identifier 1
    let result = dkgs[2].round2(&json_map(&[(1, p1.clone()), (2, p1)]));
    assert!(result.is_err(), "a replayed package must not pass: {result:?}");
    let _ = p2;
}

#[test]
fn malformed_setup_input_is_refused() {
    assert!(WasmDkg::new("esmeralda", 0, 3, 2).is_err(), "identifier 0");
    assert!(WasmDkg::new("esmeralda", 4, 3, 2).is_err(), "identifier above n");
    assert!(WasmDkg::new("esmeralda", 1, 3, 1).is_err(), "threshold 1");
    assert!(WasmDkg::new("esmeralda", 1, 3, 4).is_err(), "threshold above n");
    assert!(WasmDkg::new("esmeralda", 1, 13, 2).is_err(), "more than 12 members");
    let mut run = start(2, 3);
    let r1 = others_r1(&run, 0);
    // a missing package, an extra package, my own package, garbage
    let missing = json_map(&inbox(&run, 0)[..1]);
    assert!(run.dkgs[0].finish(&r1, &missing).is_err());
    let mut extra = inbox(&run, 0);
    extra.push((9, "00".to_string()));
    assert!(run.dkgs[0].finish(&r1, &json_map(&extra)).is_err());
    let inbox0 = json_map(&inbox(&run, 0));
    assert!(run.dkgs[0].finish("not json", &inbox0).is_err());
    assert!(run.dkgs[0].export_share().is_err(), "no share before a successful finish");
    let mut fresh = WasmDkg::new("esmeralda", 1, 3, 2).unwrap();
    let own = json_map(&[(1, fresh.round1_package()), (2, fresh.round1_package())]);
    assert!(fresh.round2(&own).is_err(), "my own package among the others");
}

#[test]
fn members_with_different_thresholds_cannot_finish_a_key_together() {
    let a = WasmDkg::new("esmeralda", 1, 3, 2).unwrap();
    let b = WasmDkg::new("esmeralda", 2, 3, 2).unwrap();
    let mut c = WasmDkg::new("esmeralda", 3, 3, 3).unwrap();
    let result = c.round2(&json_map(&[(1, a.round1_package()), (2, b.round1_package())]));
    assert!(result.is_err(), "a member who expects a different threshold must refuse: {result:?}");
}

#[test]
fn the_wallet_call_for_a_threshold_proof_enrols_the_policy() {
    let w = threshold_world(2, 3);
    let shares_json = serde_json::to_string(&w.policy.members().iter().map(|k| json!({ "publicKeyHex": k.to_hex() })).collect::<Vec<_>>()).unwrap();
    let group = w.policy.group().unwrap().to_hex();
    let proofs: Vec<WalletMessageSchnorrSignature> = w.members.iter().map(|k| {
        let signer = WasmVaultSigner::from_secret_key_hex("esmeralda", &k.to_hex()).unwrap();
        wallet_sig_from_json(&serde_json::from_str(&signer.enrollment_proof_threshold(&shares_json, 2, &group, "").unwrap()).unwrap()).unwrap()
    }).collect();
    assert!(VaultPolicy::enroll_threshold(Network::Esmeralda, 2, w.policy.group().unwrap().clone(), w.policy.members().to_vec(), None, &proofs).is_some());
    // a proof for another threshold, or with a different group key, does not enrol
    let signer = WasmVaultSigner::from_secret_key_hex("esmeralda", &w.members[0].to_hex()).unwrap();
    let other = wallet_sig_from_json(&serde_json::from_str(&signer.enrollment_proof_threshold(&shares_json, 3, &group, "").unwrap()).unwrap()).unwrap();
    let mut mixed = proofs.clone();
    mixed[0] = other;
    assert!(VaultPolicy::enroll_threshold(Network::Esmeralda, 2, w.policy.group().unwrap().clone(), w.policy.members().to_vec(), None, &mixed).is_none());
}

// ---------------------------------------------------------------- threshold vault with an audit key

#[test]
fn a_threshold_vault_with_an_audit_key_pays_with_change_and_the_audit_secret_reads_it() {
    let w = threshold_world_with(2, 3, Some(audit_pair()));
    assert!(w.policy.audit().is_some() && w.policy.is_threshold());
    assert!(parse_policy_record(&w.record).is_ok());
    let amount = 2_000_000;
    let change = DEPOSIT - amount - FEE;
    let s = sweep(&w, signers_with_secret(&w, true), &[0, 2], 170, amount, change);
    let (tx, asm) = s.finish(amount);
    WasmVaultAssembler::validate_final(&w.record, &tx, 10).unwrap();
    let outs: Vec<Value> = serde_json::from_str::<Value>(&tx).unwrap()["body"]["outputs"].as_array().unwrap().clone();
    let reads: Vec<Value> = outs.iter().map(|o| serde_json::from_str(&crate::wallet::vault_audit_open(&w.record, &w.secret.to_hex(), &o.to_string()).unwrap()).unwrap()).collect();
    let amounts: Vec<String> = reads.iter().filter(|r| !r.is_null()).map(|r| r["valueMicro"].as_str().unwrap().to_string()).collect();
    assert_eq!(amounts, vec![change.to_string()], "the audit secret reads the change and only the change");
    let _ = asm;
}

#[test]
fn a_threshold_signer_without_the_audit_secret_refuses_change() {
    let w = threshold_world_with(2, 3, Some(audit_pair()));
    let amount = 2_000_000;
    let mut s = sweep(&w, signers_with_secret(&w, false), &[0, 2], 171, amount, DEPOSIT - amount - FEE);
    let receipt = s.receipt(amount);
    assert!(s.signers[0].approve(&s.proposal, &receipt, &s.reveals).is_err());
}

#[test]
fn a_threshold_policy_rejects_a_bad_audit_key() {
    let base = threshold_world(2, 3);
    let group = base.policy.group().unwrap().clone();
    let shares = base.policy.members().to_vec();
    let enrol = |audit: CompressedPublicKey| {
        let pid = VaultPolicy::enrollment_id_threshold(Network::Esmeralda, 2, &group, &shares, Some(&audit));
        let proofs: Vec<_> = base.members.iter().map(|k| WalletMessageSchnorrSignature::sign(k, pid.as_bytes(), &mut rand::rng()).unwrap()).collect();
        VaultPolicy::enroll_threshold(Network::Esmeralda, 2, group.clone(), shares.clone(), Some(audit), &proofs)
    };
    assert!(enrol(audit_pair().1).is_some());
    assert!(enrol(group.clone()).is_none(), "audit key equal to the group key");
    assert!(enrol(shares[1].clone()).is_none(), "audit key equal to a member's public share");
    assert!(enrol(CompressedPublicKey::from_secret_key(&PrivateKey::default())).is_none(), "identity audit key");
    // proofs made without the audit key do not enrol a policy that has one
    let pid = VaultPolicy::enrollment_id_threshold(Network::Esmeralda, 2, &group, &shares, None);
    let proofs: Vec<_> = base.members.iter().map(|k| WalletMessageSchnorrSignature::sign(k, pid.as_bytes(), &mut rand::rng()).unwrap()).collect();
    assert!(VaultPolicy::enroll_threshold(Network::Esmeralda, 2, group, shares, Some(audit_pair().1), &proofs).is_none());
}

#[test]
fn a_key_setup_survives_a_page_reload_at_every_stage() {
    // Member 0 is rebuilt from its exported state after round 1, and again after round 2; the others never reload.
    let n = 3;
    let mut dkgs: Vec<WasmDkg> = (1..=n).map(|i| WasmDkg::new("esmeralda", i as u32, n as u32, 2).unwrap()).collect();
    let r1: Vec<String> = dkgs.iter().map(|d| d.round1_package()).collect();
    let others = |me: usize| json_map(&r1.iter().enumerate().filter(|(i, _)| *i != me).map(|(i, p)| (i + 1, p.clone())).collect::<Vec<_>>());
    // reload 1: after round 1, before round 2
    let state = dkgs[0].export_state().unwrap();
    assert_eq!(WasmDkg::from_state(&state).unwrap().round1_package(), r1[0], "the restored member has the same round 1 package");
    dkgs[0] = WasmDkg::from_state(&state).unwrap();
    let mut outs = vec![];
    for me in 0..n {
        let o: Value = serde_json::from_str(&dkgs[me].round2(&others(me)).unwrap()).unwrap();
        outs.push(o);
    }
    // reload 2: after round 2 was computed, before it was posted
    let state2 = dkgs[0].export_state().unwrap();
    dkgs[0] = WasmDkg::from_state(&state2).unwrap();
    assert_eq!(serde_json::from_str::<Value>(&dkgs[0].round2_output()).unwrap(), outs[0], "the restored member still has the packages it must send");
    assert!(dkgs[0].round2(&others(0)).is_err(), "round 2 is not run twice");
    let inbox = |me: usize| json_map(&(0..n).filter(|s| *s != me).map(|s| (s + 1, outs[s][(me + 1).to_string()].as_str().unwrap().to_string())).collect::<Vec<_>>());
    let results: Vec<String> = (0..n).map(|me| dkgs[me].finish(&others(me), &inbox(me)).unwrap()).collect();
    assert!(results.windows(2).all(|p| p[0] == p[1]), "the reloaded member ends with the same key as everyone else");
    assert!(dkgs[0].export_state().is_err(), "no state export once the share exists");
}

#[test]
fn damaged_saved_state_is_refused() {
    let d = WasmDkg::new("esmeralda", 1, 3, 2).unwrap();
    let state = d.export_state().unwrap();
    assert!(WasmDkg::from_state(&state).is_ok());
    let mut v: Value = serde_json::from_str(&state).unwrap();
    for (k, val) in [("me", json!(9)), ("m", json!(1)), ("n", json!(13)), ("round1Secret", json!(null)), ("round1Secret", json!("zz")), ("network", json!("nope"))] {
        let mut w = v.clone();
        w[k] = val;
        assert!(WasmDkg::from_state(&w.to_string()).is_err(), "{k}");
    }
    v["round2Secret"] = v["round1Secret"].clone();
    assert!(WasmDkg::from_state(&v.to_string()).is_err(), "both secrets at once");
    assert!(WasmDkg::from_state("not json").is_err());
}

// --- seed-recoverable key generation ------------------------------------------------------------------

fn def(tag: u8) -> String {
    tari_utilities::hex::to_hex(&[tag; 32])
}

/// Runs a key setup where every member's part comes from its wallet seed and the vault definition.
fn start_seeded(wallets: &[WasmWallet], m: usize, definition: &str) -> Run {
    let n = wallets.len();
    let dkgs: Vec<WasmDkg> = wallets.iter().enumerate().map(|(i, w)| WasmDkg::from_seed(w, (i + 1) as u32, n as u32, m as u32, definition).unwrap()).collect();
    let r1: Vec<String> = dkgs.iter().map(|d| d.round1_package()).collect();
    let mut run = Run { dkgs, r1, r2: vec![] };
    for me in 0..n {
        let input = others_r1(&run, me);
        let out: Value = serde_json::from_str(&run.dkgs[me].round2(&input).unwrap()).unwrap();
        run.r2.push(out.as_object().unwrap().iter().map(|(k, v)| (k.parse::<usize>().unwrap(), v.as_str().unwrap().to_string())).collect());
    }
    run
}

fn restored(w: &WasmWallet) -> WasmWallet {
    WasmWallet::from_backup_hex(&w.get_backup_hex().unwrap(), "esmeralda").unwrap()
}

#[test]
fn a_seeded_member_reproduces_its_round_one_package_exactly() {
    let w = WasmWallet::new("esmeralda").unwrap();
    let a = WasmDkg::from_seed(&w, 2, 3, 2, &def(1)).unwrap();
    let b = WasmDkg::from_seed(&restored(&w), 2, 3, 2, &def(1)).unwrap();
    assert_eq!(a.round1_package(), b.round1_package(), "same seed and definition: same commitments and the same proof");
    // anything else in the derivation gives an unrelated package
    let other_def = WasmDkg::from_seed(&w, 2, 3, 2, &def(2)).unwrap();
    let other_slot = WasmDkg::from_seed(&w, 3, 3, 2, &def(1)).unwrap();
    let other_m = WasmDkg::from_seed(&w, 2, 3, 3, &def(1)).unwrap();
    let other_wallet = WasmDkg::from_seed(&WasmWallet::new("esmeralda").unwrap(), 2, 3, 2, &def(1)).unwrap();
    for (what, d) in [("definition", &other_def), ("slot", &other_slot), ("threshold", &other_m), ("wallet", &other_wallet)] {
        assert_ne!(a.round1_package(), d.round1_package(), "a different {what} must give a different contribution");
    }
    assert!(WasmDkg::from_seed(&w, 2, 3, 2, &tari_utilities::hex::to_hex(&[0u8; 32])).is_err(), "an all-zero definition hash");
    assert!(WasmDkg::from_seed(&w, 2, 3, 2, "abcd").is_err(), "a short definition hash");
    assert!(WasmDkg::from_seed(&w, 0, 3, 2, &def(1)).is_err(), "identifier 0");
}

#[test]
fn a_seeded_share_is_rebuilt_from_the_seed_and_the_others_packages() {
    for (m, n) in [(2usize, 3usize), (3, 5)] {
        let wallets: Vec<WasmWallet> = (0..n).map(|_| WasmWallet::new("esmeralda").unwrap()).collect();
        let mut run = start_seeded(&wallets, m, &def(9));
        let mut results = vec![];
        for me in 0..n {
            let (r1, r2) = (others_r1(&run, me), json_map(&inbox(&run, me)));
            results.push(run.dkgs[me].finish(&r1, &r2).unwrap());
        }
        assert!(results.windows(2).all(|p| p[0] == p[1]));
        for lost in 0..n {
            let original = run.dkgs[lost].export_share().unwrap();
            // the browser and backup are gone: only the seed is left, plus what is on the board
            let mut again = WasmDkg::from_seed(&restored(&wallets[lost]), (lost + 1) as u32, n as u32, m as u32, &def(9)).unwrap();
            assert_eq!(again.round1_package(), run.r1[lost], "the rebuilt contribution matches the one on the board");
            again.round2(&others_r1(&run, lost)).unwrap();
            let public = again.finish(&others_r1(&run, lost), &json_map(&inbox(&run, lost))).unwrap();
            assert_eq!(again.export_share().unwrap(), original, "the same share comes back");
            assert_eq!(public, results[0], "and the same group key and public shares");
        }
    }
}

#[test]
fn a_rebuilt_share_refuses_a_changed_package_and_names_the_sender() {
    let wallets: Vec<WasmWallet> = (0..3).map(|_| WasmWallet::new("esmeralda").unwrap()).collect();
    let run = start_seeded(&wallets, 2, &def(5));
    let mut again = WasmDkg::from_seed(&restored(&wallets[0]), 1, 3, 2, &def(5)).unwrap();
    again.round2(&others_r1(&run, 0)).unwrap();
    // a board that swaps member 3's package for one meant for someone else
    let mut to_me = inbox(&run, 0);
    to_me[1].1 = run.r2[2][&2].clone();
    let err = again.finish(&others_r1(&run, 0), &json_map(&to_me)).unwrap_err();
    assert!(err.contains('3'), "the sender is named: {err}");
}

/// The attack the definition binding exists for: someone copies a real vault's id into a fake vault whose
/// other members are theirs, so the victim sends them evaluations of its polynomial (enough of them to
/// interpolate it). With the id alone in the derivation that polynomial would be the victim's real one.
/// Bound to the whole definition, the fake vault gets an unrelated polynomial: its constant (whose public
/// form is the first commitment) and every value it sends differ from the real ones.
#[test]
fn a_fake_vault_reusing_the_id_learns_nothing_about_the_real_contribution() {
    let victim = WasmWallet::new("esmeralda").unwrap();
    let honest: Vec<WasmWallet> = (0..2).map(|_| WasmWallet::new("esmeralda").unwrap()).collect();
    let attackers: Vec<WasmWallet> = (0..2).map(|_| WasmWallet::new("esmeralda").unwrap()).collect();
    let real = start_seeded(&[restored(&honest[0]), restored(&victim), restored(&honest[1])], 2, &def(7));
    let fake = start_seeded(&[restored(&attackers[0]), restored(&victim), restored(&attackers[1])], 2, &def(8));
    assert_ne!(first_commitment(&real.r1[1]), first_commitment(&fake.r1[1]), "the victim's contribution differs");
    for slot in [1usize, 3] {
        assert_ne!(real.r2[1][&slot], fake.r2[1][&slot], "the value sent to slot {slot} differs");
    }
    // the same definition again (a rerun of the real vault) is identical, so a rerun leaks nothing new either
    let rerun = start_seeded(&[restored(&honest[0]), restored(&victim), restored(&honest[1])], 2, &def(7));
    assert_eq!(rerun.r1, real.r1);
}

fn first_commitment(round1_hex: &str) -> Vec<u8> {
    let pkg = frost::keys::dkg::round1::Package::deserialize(&hex_to_vec(round1_hex)).unwrap();
    pkg.commitment().coefficients()[0].serialize().unwrap()
}
