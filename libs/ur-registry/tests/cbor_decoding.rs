use minicbor::{Decoder, Encoder};
use ur_registry::{crypto_hd_key::CryptoHDKey, crypto_key_path::CryptoKeyPath};

#[test]
fn preserves_public_key_path_vectors() {
    for (input, path) in [
        (
            "a3018a182cf51876f500f500f480f4021a782308040305",
            "44'/118'/0'/0/*",
        ),
        (
            "a3018a182cf51876f500f500f400f4021a782308040305",
            "44'/118'/0'/0/0",
        ),
    ] {
        let bytes = hex::decode(input).unwrap();
        let key: CryptoKeyPath = minicbor::decode(&bytes).unwrap();
        assert_eq!(key.get_path().as_deref(), Some(path));
        assert_eq!(key.get_depth(), Some(5));
        assert_eq!(key.get_source_fingerprint(), Some([120, 35, 8, 4]));
        assert_eq!(minicbor::to_vec(key).unwrap(), bytes);
    }
}

#[test]
fn skips_nested_extension_and_preserves_following_fields() {
    let mut e = Encoder::new(Vec::new());
    e.map(2).unwrap();
    e.u8(42).unwrap().array(1).unwrap().map(1).unwrap();
    e.str("label").unwrap().str("example").unwrap();
    e.u8(3).unwrap().u8(5).unwrap();
    let key: CryptoKeyPath = minicbor::decode(e.writer()).unwrap();
    assert_eq!(key.get_depth(), Some(5));
}

#[test]
fn empty_containers_end_before_the_next_item() {
    for input in ["a0", "bfff", "a10180", "a1019fff", "bf019fffff", "bf0180ff"] {
        let mut bytes = hex::decode(input).unwrap();
        bytes.push(7);
        let mut d = Decoder::new(&bytes);
        let path: CryptoKeyPath = d.decode().unwrap();
        assert!(path.get_components().is_empty());
        assert_eq!(d.u8().unwrap(), 7);
    }
}

#[test]
fn rejects_repeated_fields_and_incomplete_entries() {
    for input in [
        "a203010302",
        "bf0301180302ff",
        "a103",
        "bf182aff",
        "a1182aff",
    ] {
        let bytes = hex::decode(input).unwrap();
        assert!(
            minicbor::decode::<CryptoKeyPath>(&bytes).is_err(),
            "{input}"
        );
    }
}

#[test]
fn validates_path_component_pairs() {
    for input in [
        "a101829f01fff4",
        "a101828101f4",
        "a1018101",
        "a10181f4",
        "a101820102",
    ] {
        let bytes = hex::decode(input).unwrap();
        assert!(
            minicbor::decode::<CryptoKeyPath>(&bytes).is_err(),
            "{input}"
        );
    }
}

#[test]
fn checks_nested_registry_type() {
    let path = hex::decode("a106d90130a1018201f5").unwrap();
    let key: CryptoHDKey = minicbor::decode(&path).unwrap();
    assert_eq!(key.get_origin().unwrap().get_path().as_deref(), Some("1'"));
    let wrong_type = hex::decode("a106d90131a1018201f5").unwrap();
    assert!(minicbor::decode::<CryptoHDKey>(&wrong_type).is_err());
}
