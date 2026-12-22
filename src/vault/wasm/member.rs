// Address-key membership: login/bind signatures and sealed-key delivery. Child of `wasm::tests`.
use super::*;
use crate::wallet::{verify_vault_member, vault_wrap_secret};

fn parse(s: &str) -> Value {
    serde_json::from_str(s).unwrap()
}

#[test]
fn a_member_signature_verifies_only_for_its_address_purpose_and_message() {
    let (wallet, address) = recipient_wallet();
    let sig = parse(&wallet.sign_vault_member("item", "vault:abc:slot:1:challenge:xyz").map_err(|e| format!("{e:?}")).unwrap());
    let (n, s) = (sig["nonceHex"].as_str().unwrap(), sig["signatureHex"].as_str().unwrap());
    assert!(verify_vault_member(&address, "item", "vault:abc:slot:1:challenge:xyz", n, s).unwrap());
    // wrong purpose, message or signer
    assert!(!verify_vault_member(&address, "bind", "vault:abc:slot:1:challenge:xyz", n, s).unwrap());
    assert!(!verify_vault_member(&address, "item", "vault:abc:slot:1:challenge:xyZ", n, s).unwrap());
    let (_other, other_address) = recipient_wallet();
    assert!(!verify_vault_member(&other_address, "item", "vault:abc:slot:1:challenge:xyz", n, s).unwrap());
    // a tampered scalar
    let bad = format!("{:0>64}", "1");
    assert!(!verify_vault_member(&address, "item", "vault:abc:slot:1:challenge:xyz", n, &bad).unwrap());
}

#[test]
fn only_known_purposes_and_sane_messages_can_be_signed() {
    use crate::wallet::vault_member_message;
    let n = Network::Esmeralda;
    assert!(vault_member_message(n, "item", "x").is_some());
    assert!(vault_member_message(n, "bind", "x").is_some());
    // the recipient-receipt and any other purpose are refused, as are empty/huge/non-ascii messages
    assert!(vault_member_message(n, "receipt", "x").is_none());
    assert!(vault_member_message(n, "item", "").is_none());
    assert!(vault_member_message(n, "item", &"a".repeat(1025)).is_none());
    assert!(vault_member_message(n, "item", "caf\u{e9}").is_none());
    // the network is part of the signed text
    assert_ne!(vault_member_message(n, "item", "x"), vault_member_message(Network::MainNet, "item", "x"));
}

#[test]
fn the_vault_signing_key_is_derived_from_the_seed_and_the_vault() {
    let (wallet, _a) = recipient_wallet();
    let (other, _b) = recipient_wallet();
    let vid = "ab".repeat(32);
    let one = WasmVaultSigner::from_wallet(&wallet, &vid).unwrap();
    // same wallet, same vault: same key (this is what lets a restored seed rejoin)
    assert_eq!(one.public_key_hex(), WasmVaultSigner::from_wallet(&wallet, &vid).unwrap().public_key_hex());
    // another vault, or another wallet: unrelated keys
    assert_ne!(one.public_key_hex(), WasmVaultSigner::from_wallet(&wallet, &"cd".repeat(32)).unwrap().public_key_hex());
    assert_ne!(one.public_key_hex(), WasmVaultSigner::from_wallet(&other, &vid).unwrap().public_key_hex());
    // it is not the wallet's address key
    assert_ne!(one.public_key_hex(), wallet.public_spend_key_hex());
    // case of the id does not matter
    assert_eq!(one.public_key_hex(), WasmVaultSigner::from_wallet(&wallet, &vid.to_uppercase()).unwrap().public_key_hex());
}

#[test]
fn only_the_addressed_wallet_can_open_a_wrapped_secret() {
    let (wallet, address) = recipient_wallet();
    let (other, _other_address) = recipient_wallet();
    let wrapped = parse(&vault_wrap_secret(&address, "vault:abc").map_err(|e| format!("{e:?}")).unwrap());
    let (eph, shared) = (wrapped["ephemeralPubHex"].as_str().unwrap(), wrapped["sharedHex"].as_str().unwrap());
    assert_eq!(wallet.vault_unwrap_secret(eph, "vault:abc").ok().unwrap(), shared);
    assert_ne!(other.vault_unwrap_secret(eph, "vault:abc").map_err(|e| format!("{e:?}")).unwrap(), shared);
    // bound to its context
    assert_ne!(wallet.vault_unwrap_secret(eph, "vault:other").map_err(|e| format!("{e:?}")).unwrap(), shared);
    // fresh ephemeral each time
    let again = parse(&vault_wrap_secret(&address, "vault:abc").map_err(|e| format!("{e:?}")).unwrap());
    assert_ne!(again["sharedHex"], wrapped["sharedHex"]);
}

#[test]
fn the_relay_token_is_derived_per_vault_and_differs_from_the_signing_key() {
    let (wallet, _a) = recipient_wallet();
    let vid = "ab".repeat(32);
    let token = wallet.vault_relay_token(&vid).ok().unwrap();
    assert_eq!(token.len(), 64);
    assert_eq!(token, wallet.vault_relay_token(&vid).ok().unwrap());
    assert_ne!(token, wallet.vault_relay_token(&"cd".repeat(32)).ok().unwrap());
    assert_ne!(token, WasmVaultSigner::from_wallet(&wallet, &vid).unwrap().export_secret_key_hex());
}

#[test]
fn backup_keys_and_ids_are_stable_per_seed_and_unrelated_to_everything_else() {
    let a = WasmWallet::new("esmeralda").unwrap();
    let b = WasmWallet::new("esmeralda").unwrap();
    let key = |w: &WasmWallet, i: u32| w.vault_backup_key(i).unwrap();
    let id = |w: &WasmWallet, i: u32| w.vault_backup_id(i).unwrap();
    assert_eq!(key(&a, 0), key(&a, 0), "same seed and index: same key");
    assert_eq!(id(&a, 3), id(&a, 3));
    assert!(key(&a, 0) != key(&a, 1) && id(&a, 0) != id(&a, 1), "different index: different key and id");
    assert!(key(&a, 0) != key(&b, 0) && id(&a, 0) != id(&b, 0), "different wallet: different key and id");
    assert!(key(&a, 0) != id(&a, 0), "the name of a backup does not reveal its key");
    assert_eq!(key(&a, 0).len(), 64);
    // unrelated to the member signing key of any vault and to the relay token
    let vault = "ab".repeat(32);
    let signer = a.derive_vault_signing_key(&vault).unwrap().to_hex();
    assert!(key(&a, 0) != signer && id(&a, 0) != signer);
    assert!(a.derive_vault_signing_key(&vault).unwrap().to_hex() != key(&a, 0));
}
