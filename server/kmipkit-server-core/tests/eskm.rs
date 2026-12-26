//! A client of KMIP, this server and the ESKM plugin, with the fake ESKM of
//! the tests of the plugin at the end. `plugins/kmipkit-plugin-eskm/tests`
//! has what the plugin does alone.

#[path = "../../../plugins/kmipkit-plugin-eskm/tests/fake/mod.rs"]
mod fake;
mod lab;

use fake::{Fake, Fault};
use kmipkit::protocol::attributes::CryptographicParameters;
use kmipkit::protocol::operations::{
    CreateKeyPairRequest, CreateKeyPairResponse, SignRequest, SignResponse, SignatureVerifyRequest,
    SignatureVerifyResponse,
};
use kmipkit::spec::{HashingAlgorithm, PaddingMethod, ValidityIndicator};
use kmipkit_plugin_eskm::EskmPlugin;
use lab::*;

const V: Version = Version::V2_1;

fn lab(fake: &Fake) -> Lab {
    let backend = EskmPlugin.open(&Config::new(fake.settings().to_string()));
    Lab::real(Arc::new(EskmPlugin), backend.unwrap(), Settings::default())
}

/// The private and the public key of a pair that is Active.
fn pair(lab: &Lab, extractable: Option<bool>) -> Answer<(String, String)> {
    let active = Attribute::ActivationDate(lab::makings::COME);
    let mut private = vec![
        Attribute::CryptographicUsageMask(CryptographicUsageMask::SIGN),
        active.clone(),
    ];
    private.extend(extractable.map(Attribute::Extractable));
    let request = CreateKeyPairRequest {
        common_attributes: Some(vec![
            Attribute::CryptographicAlgorithm(CryptographicAlgorithm::Rsa.into()),
            Attribute::CryptographicLength(2048),
        ]),
        private_key_attributes: Some(private),
        public_key_attributes: Some(vec![
            Attribute::CryptographicUsageMask(CryptographicUsageMask::VERIFY),
            active,
        ]),
        ..CreateKeyPairRequest::default()
    };
    let item = RequestBatchItem::new(Operation::CreateKeyPair, request.encode(V).unwrap());
    let made = CreateKeyPairResponse::decode(&lab.one("lab", V, item)?, V).unwrap();
    Ok((
        made.private_key_unique_identifier.to_string(),
        made.public_key_unique_identifier.to_string(),
    ))
}

fn how(padding: PaddingMethod) -> CryptographicParameters {
    let mut how = CryptographicParameters::new()
        .hashing_algorithm(HashingAlgorithm::Sha256)
        .padding_method(padding);
    if padding == PaddingMethod::Pss {
        how.salt_length = Some(32);
    }
    how
}

fn sign(lab: &Lab, id: &str, padding: PaddingMethod, data: &[u8]) -> Answer<Vec<u8>> {
    let request = SignRequest {
        unique_identifier: Some(id.into()),
        cryptographic_parameters: Some(how(padding)),
        data: Some(data.to_vec().into()),
        ..SignRequest::default()
    };
    let item = RequestBatchItem::new(Operation::Sign, request.encode(V).unwrap());
    let signed = SignResponse::decode(&lab.one("lab", V, item)?, V).unwrap();
    Ok(signed.signature_data.unwrap())
}

#[test]
fn a_client_makes_keys_in_the_eskm_signs_with_them_and_destroys_them() {
    let fake = Fake::start();
    let lab = lab(&fake);

    let key = lab.create().unwrap();
    assert_eq!(fake.keys(), [format!("kmipkit-{key}")]);
    lab.get(V, &key, None).unwrap();
    let brought = makings::registered(&lab).unwrap();
    let ManagedObject::SymmetricKey(block) = lab.get(V, &brought, None).unwrap() else {
        panic!("not a symmetric key");
    };
    let ours = kmipkit::protocol::objects::KeyBlock::new(KeyFormatType::Raw, vec![7; 32]);
    assert_eq!(block.key_value, ours.key_value);

    let (private, public) = pair(&lab, None).unwrap();
    for padding in [PaddingMethod::Pkcs1V1_5, PaddingMethod::Pss] {
        let signature = sign(&lab, &private, padding, b"data").unwrap();
        let request = SignatureVerifyRequest {
            unique_identifier: Some(public.as_str().into()),
            cryptographic_parameters: Some(how(padding)),
            data: Some(b"data".to_vec().into()),
            signature_data: Some(signature),
            ..SignatureVerifyRequest::default()
        };
        let payload = request.encode(V).unwrap();
        let item = RequestBatchItem::new(Operation::SignatureVerify, payload);
        let said = SignatureVerifyResponse::decode(&lab.one("lab", V, item).unwrap(), V).unwrap();
        assert_eq!(
            said.validity_indicator,
            Some(ValidityIndicator::Valid.into())
        );
    }
    let long = sign(&lab, &private, PaddingMethod::Pkcs1V1_5, &[1; 1537]);
    assert_eq!(long, Err(ResultReason::ServerLimitExceeded));

    // By the reference of the ESKM there is no pair that must not leave.
    let refused = pair(&lab, Some(false)).unwrap_err();
    assert_eq!(refused, ResultReason::UnsupportedCryptographicParameters);
    assert_eq!(fake.keys().len(), 3);

    for id in [&key, &brought] {
        lab.destroy(id).unwrap();
    }
    lab.revoke(
        V,
        &private,
        Some(RevocationReasonCode::CessationOfOperation),
        None,
    )
    .unwrap();
    lab.destroy(&private).unwrap();
    assert_eq!(fake.keys(), [""; 0]);
}

#[test]
fn the_journal_settles_what_the_network_lost() {
    let fake = Fake::start();
    let lab = lab(&fake);
    for fault in [Fault::CutBefore, Fault::CutAfter] {
        fake.fail("POST", "key", fault);
        let refused = lab.create().unwrap_err();
        assert_eq!(refused, ResultReason::ProtectionStorageUnavailable);
        assert_eq!(fake.keys().len(), usize::from(fault == Fault::CutAfter));
        lab.pass();
        assert_eq!(fake.keys(), [""; 0], "{fault:?}");

        let key = lab.create().unwrap();
        fake.fail("DELETE", "key", fault);
        lab.destroy(&key).unwrap_err();
        lab.pass();
        assert_eq!(fake.keys(), [""; 0], "{fault:?}");
    }
    assert!(!lab.phases().contains(&"open".to_owned()));
}
