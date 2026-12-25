//! What the journal does with a backend that is not the fake one, whichever
//! it is: each way it has to make a key, cut at each step.

use kmipkit::protocol::attributes::CryptographicDomainParameters;
use kmipkit::protocol::objects::KeyBlock;
use kmipkit::protocol::operations::{CreateKeyPairRequest, CreateKeyPairResponse};
use kmipkit::spec::RecommendedCurve;

use super::*;

/// As in `tests/journal.rs`: the writes of the result of a creation, and of
/// the result of a destruction.
const RESULT: std::ops::RangeInclusive<u64> = 4..=7;
const DESTROYED: std::ops::RangeInclusive<u64> = 5..=8;

const V: Version = Version::V2_1;

pub fn pair(lab: &Lab) -> Answer<String> {
    let uses = |mask| Some(vec![Attribute::CryptographicUsageMask(mask)]);
    let request = CreateKeyPairRequest {
        common_attributes: Some(vec![
            Attribute::CryptographicAlgorithm(CryptographicAlgorithm::Ec.into()),
            Attribute::CryptographicDomainParameters(CryptographicDomainParameters {
                recommended_curve: Some(RecommendedCurve::P256.into()),
                ..CryptographicDomainParameters::default()
            }),
        ]),
        private_key_attributes: uses(CryptographicUsageMask::SIGN),
        public_key_attributes: uses(CryptographicUsageMask::VERIFY),
        ..CreateKeyPairRequest::default()
    };
    let item = RequestBatchItem::new(Operation::CreateKeyPair, request.encode(V).unwrap());
    let fields = lab.one("lab", V, item)?;
    let response = CreateKeyPairResponse::decode(&fields, V).unwrap();
    match response.private_key_unique_identifier {
        Identifier::Id(id) => Ok(id),
        other => panic!("not an identifier: {other:?}"),
    }
}

pub fn registered(lab: &Lab) -> Answer<String> {
    let block = KeyBlock::new(KeyFormatType::Raw, vec![7; 32])
        .cryptographic_algorithm(CryptographicAlgorithm::Aes)
        .cryptographic_length(256);
    let key = ManagedObject::SymmetricKey(block);
    let uses = CryptographicUsageMask::ENCRYPT | CryptographicUsageMask::DECRYPT;
    lab.register(V, &key, vec![Attribute::CryptographicUsageMask(uses)])
}

/// How to make a key, and the call of the contract that makes it.
pub type Making = (&'static str, fn(&Lab) -> Answer<String>);

/// The ways this backend declares.
pub fn makings(lab: &Lab) -> Vec<Making> {
    let all: [(Call, Making); 3] = [
        (Call::CreateKey, ("create_key", Lab::create)),
        (Call::CreateKeyPair, ("create_key_pair", pair)),
        (Call::ImportKey, ("import_key", registered)),
    ];
    let capabilities = lab.truth.capabilities();
    let declared = |(call, making)| capabilities.declares(call).then_some(making);
    all.into_iter().filter_map(declared).collect()
}

pub fn a_key_that_is_made_and_not_saved_is_not_left(lab: &Lab) {
    for (call, make) in makings(lab) {
        println!("real: {call}");
        let before = lab.objects().len();
        // The catalogue does not save it: destroyed before the answer. A
        // pair is saved in more writes, and these are its first.
        for write in RESULT {
            lab.store.fail_at(write);
            assert_eq!(make(lab).unwrap_err(), ResultReason::GeneralFailure);
            assert!(lab.keys().is_empty(), "{call}, write {write}");
        }
        lab.store.fail_at(0);
        // The plugin does it, and nobody hears it: the task finds the key by
        // its label.
        for cut in [Cut::AnswerLost, Cut::Panic, Cut::RequestLost] {
            let is_made = matches!(cut, Cut::AnswerLost);
            lab.cuts.next(call, cut);
            make(lab).unwrap_err();
            assert_eq!(lab.keys().len(), usize::from(is_made));
            assert_eq!(lab.phases().last().unwrap(), "open");
            lab.pass();
            assert!(lab.keys().is_empty(), "{call}");
        }
        // It cannot be destroyed at once.
        lab.store.fail_at(*RESULT.start());
        let away = Cut::Refused(ErrorKind::Unavailable);
        lab.cuts.next("destroy_key", away);
        make(lab).unwrap_err();
        lab.store.fail_at(0);
        assert_eq!(lab.keys().len(), 1);
        lab.pass();
        assert!(lab.keys().is_empty());
        assert_eq!(lab.objects().len(), before);
    }
    lab.settled();
}

pub fn a_destruction_that_is_cut_is_finished(lab: &Lab) {
    for (call, make) in makings(lab) {
        println!("real: destroy, after {call}");
        for write in DESTROYED {
            let id = make(lab).unwrap();
            lab.store.fail_at(write);
            assert_eq!(lab.destroy(&id).unwrap_err(), ResultReason::GeneralFailure);
            lab.store.fail_at(0);
            assert!(lab.keys().is_empty(), "write {write}");
            lab.pass();
            assert_eq!(lab.destroy(&id).unwrap_err(), ResultReason::ObjectDestroyed);
        }
        for cut in [Cut::AnswerLost, Cut::RequestLost, Cut::Panic] {
            let id = make(lab).unwrap();
            lab.cuts.next("destroy_key", cut);
            assert_eq!(lab.destroy(&id).unwrap_err(), ResultReason::GeneralFailure);
            assert_eq!(lab.phases().last().unwrap(), "open");
            lab.pass();
            assert!(lab.keys().is_empty());
            assert_eq!(lab.destroy(&id).unwrap_err(), ResultReason::ObjectDestroyed);
        }
    }
    lab.settled();
}
