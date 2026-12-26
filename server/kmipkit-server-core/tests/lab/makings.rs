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
    pair_with(lab, vec![], vec![]).map(|ids| ids.0)
}

/// A pair whose private and whose public key have these attributes too: the
/// identifiers of the two.
pub fn pair_with(
    lab: &Lab,
    private: Vec<Attribute>,
    public: Vec<Attribute>,
) -> Answer<(String, String)> {
    let uses = |mask, mut more: Vec<Attribute>| {
        more.push(Attribute::CryptographicUsageMask(mask));
        Some(more)
    };
    let request = CreateKeyPairRequest {
        common_attributes: Some(vec![
            Attribute::CryptographicAlgorithm(CryptographicAlgorithm::Ec.into()),
            Attribute::CryptographicDomainParameters(CryptographicDomainParameters {
                recommended_curve: Some(RecommendedCurve::P256.into()),
                ..CryptographicDomainParameters::default()
            }),
        ]),
        private_key_attributes: uses(CryptographicUsageMask::SIGN, private),
        public_key_attributes: uses(CryptographicUsageMask::VERIFY, public),
        ..CreateKeyPairRequest::default()
    };
    let item = RequestBatchItem::new(Operation::CreateKeyPair, request.encode(V).unwrap());
    let fields = lab.one("lab", V, item)?;
    let response = CreateKeyPairResponse::decode(&fields, V).unwrap();
    match (
        response.private_key_unique_identifier,
        response.public_key_unique_identifier,
    ) {
        (Identifier::Id(private), Identifier::Id(public)) => Ok((private, public)),
        other => panic!("not two identifiers: {other:?}"),
    }
}

pub fn registered(lab: &Lab) -> Answer<String> {
    registered_with(lab, vec![])
}

pub fn registered_with(lab: &Lab, mut more: Vec<Attribute>) -> Answer<String> {
    let block = KeyBlock::new(KeyFormatType::Raw, vec![7; 32])
        .cryptographic_algorithm(CryptographicAlgorithm::Aes)
        .cryptographic_length(256);
    let key = ManagedObject::SymmetricKey(block);
    let uses = CryptographicUsageMask::ENCRYPT | CryptographicUsageMask::DECRYPT;
    more.push(Attribute::CryptographicUsageMask(uses));
    lab.register(V, &key, more)
}

/// How to make a key, and the call of the contract that makes it.
pub type Making = (&'static str, fn(&Lab) -> Answer<String>);

/// The ways this backend declares.
pub fn makings(lab: &Lab) -> Vec<Making> {
    declared(lab, [Lab::create, pair, registered])
}

/// The same, of a key whose *Activation Date* has come.
fn active(lab: &Lab) -> Vec<Making> {
    fn come() -> Vec<Attribute> {
        vec![Attribute::ActivationDate(COME)]
    }
    declared(
        lab,
        [
            |lab| lab.create_with(V, come()),
            |lab| pair_with(lab, come(), vec![]).map(|ids| ids.0),
            |lab| registered_with(lab, come()),
        ],
    )
}

/// An *Activation Date* that has come.
pub const COME: i64 = 1_000_000;

fn declared(lab: &Lab, [create, pair, import]: [fn(&Lab) -> Answer<String>; 3]) -> Vec<Making> {
    let all: [(Call, Making); 3] = [
        (Call::CreateKey, ("create_key", create)),
        (Call::CreateKeyPair, ("create_key_pair", pair)),
        (Call::ImportKey, ("import_key", import)),
    ];
    let capabilities = lab.truth.capabilities();
    let declared = |(call, making)| capabilities.declares(call).then_some(making);
    let makings: Vec<Making> = all.into_iter().filter_map(declared).collect();
    // Or a test that goes over them would pass and prove nothing.
    assert!(!makings.is_empty(), "the plugin makes no keys");
    makings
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

/// For a backend that keeps *State*. A key whose *Activation Date* has come
/// is Active in both, or it is in neither: cut at each step, and its undo
/// too.
pub fn a_key_is_born_active_or_is_not_left(lab: &Lab) {
    /// The writes of a creation of two calls: the row says that the second
    /// is sent, and then the result.
    const STEPS: std::ops::RangeInclusive<u64> = 4..=9;
    let away = || Cut::Refused(ErrorKind::Unavailable);
    for (call, make) in active(lab) {
        println!("real: {call}, Active");
        let before = lab.objects().len();
        let gone = |why: &str| {
            assert!(lab.keys().is_empty(), "{call}: {why}");
            assert_eq!(lab.phases().last().unwrap(), "undone", "{call}: {why}");
        };
        for write in STEPS {
            lab.store.fail_at(write);
            assert_eq!(make(lab).unwrap_err(), ResultReason::GeneralFailure);
            lab.store.fail_at(0);
            gone(&format!("write {write}"));
        }
        // The backend does not activate it, and says so: undone before the
        // answer.
        for (kind, reason) in [
            (ErrorKind::WrongState, ResultReason::WrongKeyLifecycleState),
            (ErrorKind::Denied, ResultReason::PermissionDenied),
        ] {
            lab.cuts.next("set_state", Cut::Refused(kind));
            assert_eq!(make(lab).unwrap_err(), reason);
            gone("a clear no");
        }
        // Nobody knows whether it did: the task asks, and undoes either.
        for cut in [Cut::AnswerLost, Cut::RequestLost, Cut::Panic] {
            lab.cuts.next("set_state", cut);
            make(lab).unwrap_err();
            assert_eq!(lab.keys().len(), 1);
            assert_eq!(lab.phases().last().unwrap(), "open");
            lab.pass();
            gone("an unknown");
        }
        // The undo is cut too, in each of its calls. What is left is a row
        // that is open, and never a key that nobody knows.
        for (undo, cut) in [
            ("describe_key", away()),
            ("set_state", away()),
            ("set_state", Cut::AnswerLost),
            ("set_state", Cut::RequestLost),
            ("destroy_key", away()),
            // The activation arrived after it was asked for its state.
            ("destroy_key", Cut::Refused(ErrorKind::WrongState)),
        ] {
            lab.cuts.next("set_state", Cut::AnswerLost);
            make(lab).unwrap_err();
            lab.cuts.next(undo, cut);
            lab.pass();
            assert_eq!(lab.keys().len(), 1, "{call}: {undo}");
            assert_eq!(lab.phases().last().unwrap(), "open", "{call}: {undo}");
            lab.pass();
            gone(undo);
        }
        assert_eq!(lab.objects().len(), before);

        // And whole: Active in both, with the date the client gave.
        let id = make(lab).unwrap();
        assert_eq!(lab.state(&id), State::Active);
        assert_eq!(lab.backend_state(&id), State::Active);
        let date = lab.attributes_as("lab", V, &id, &[Tag::ActivationDate]);
        assert_eq!(date.unwrap(), [Attribute::ActivationDate(COME)]);
        // It is deactivated and destroyed as any other.
        let reason = Some(RevocationReasonCode::CessationOfOperation);
        lab.revoke(V, &id, reason, None).unwrap();
        lab.destroy(&id).unwrap();
        assert!(lab.keys().is_empty());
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
