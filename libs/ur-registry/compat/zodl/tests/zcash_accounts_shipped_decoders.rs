//! The Zcash wallets that shipped before the zcash-accounts extensions map still read the
//! seed fingerprint and accounts from an export that carries it.

use ur_registry::zcash::{
    zcash_accounts::ZcashAccounts, zcash_unified_full_viewing_key::ZcashUnifiedFullViewingKey,
};

const UFVK: &str = "uview1qqqqqqqqqqqqqq8rzd0efkm6ej5n0twzum9czt9kj5y7jxjm9qz3uq9qgpqqqqqqqqqqqqqq9en0hkucteqncqcfqcqcpz4wuwl";

/// An export with the device version and one account's Bonsai key reply, sized like a
/// real two-key `ZBKR` payload.
fn export_with_bonsai_keys() -> (Vec<u8>, Vec<u8>) {
    let seed_fingerprint = vec![0xd1; 32];
    let mut accounts = ZcashAccounts::new(
        seed_fingerprint.clone(),
        vec![ZcashUnifiedFullViewingKey::new(
            UFVK.to_string(),
            0,
            Some("Keystone".to_string()),
        )],
    );
    accounts.set_device_version("12.3.4".to_string());
    let mut reply = b"ZBKR\x01".to_vec();
    reply.resize(123, 0x5a);
    accounts.set_bonsai_keys(vec![reply]);
    (accounts.try_into().unwrap(), seed_fingerprint)
}

#[test]
fn zodl_ios_decoder_reads_an_export_with_bonsai_keys() {
    use ur_registry_zodl_ios::zcash::zcash_accounts::ZcashAccounts as Shipped;
    let (cbor, seed_fingerprint) = export_with_bonsai_keys();

    let decoded = Shipped::try_from(cbor).unwrap();

    assert_eq!(decoded.get_seed_fingerprint(), seed_fingerprint);
    let accounts = decoded.get_accounts();
    assert_eq!(accounts.len(), 1);
    assert_eq!(accounts[0].get_ufvk(), UFVK);
    assert_eq!(accounts[0].get_index(), 0);
    assert_eq!(accounts[0].get_name(), Some("Keystone".to_string()));
}

#[test]
fn zodl_android_decoder_reads_an_export_with_bonsai_keys() {
    use ur_registry_zodl_android::zcash::zcash_accounts::ZcashAccounts as Shipped;
    let (cbor, seed_fingerprint) = export_with_bonsai_keys();

    let decoded = Shipped::try_from(cbor).unwrap();

    assert_eq!(decoded.get_seed_fingerprint(), seed_fingerprint);
    let accounts = decoded.get_accounts();
    assert_eq!(accounts.len(), 1);
    assert_eq!(accounts[0].get_ufvk(), UFVK);
    assert_eq!(accounts[0].get_index(), 0);
    assert_eq!(accounts[0].get_name(), Some("Keystone".to_string()));
}
