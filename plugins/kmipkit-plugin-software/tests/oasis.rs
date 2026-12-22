//! Known answers: the plugin gives, byte for byte, what the OASIS test
//! cases of KMIP say a server gives.
//!
//! The table is `vectors/oasis.rs`. It was made by a script, from the
//! files of OASIS and not by hand:
//!
//! - *KMIP Profiles Version 3.0*, test cases, `mandatory/CS-BC-M-*-30`:
//!   AES in ECB, in CBC with PKCS5 padding and in GCM, ChaCha20 and
//!   ChaCha20-Poly1305. CS-BC-M-CHACHA20-4-30 is the one with a nonce of
//!   eight bytes that is not zero.
//! - *KMIP Test Cases Version 3.0*, `TC-STREAM-ENC-2-30` and
//!   `TC-STREAM-ENCDEC-1-30`: long data in pieces, and the one known
//!   answer of 3DES. No CS-BC case has a 3DES key.
//!
//! A case whose key the server creates has no known answer, and is not
//! here: CS-BC-M-1, 2, 3 and 14, and TC-STREAM-ENC-1. CS-BC-M-13 asks for
//! a random IV; `tests/plugin.rs` has it.

mod common;

use kmipkit_plugin::kmipkit::protocol::attributes::CryptographicParameters;
use kmipkit_plugin::kmipkit::spec::{
    BlockCipherMode, CryptographicAlgorithm, Enumeration, PaddingMethod, ResultReason,
};
use kmipkit_plugin::{Crypt, Direction, ErrorKind, StreamRef};

struct Case {
    name: &'static str,
    /// The steps of the case that are not in the table.
    skipped: u32,
    steps: &'static [Step],
}

enum Step {
    /// A key the case registers. The steps after it use it.
    Key {
        algorithm: &'static str,
        bits: u32,
        material: &'static str,
    },
    Crypt(Op),
}

/// One Encrypt or Decrypt of a case: what it sends, and what it expects.
struct Op {
    decrypt: bool,
    mode: Option<&'static str>,
    padding: Option<&'static str>,
    tag_length: Option<i32>,
    piece: Piece,
    data: &'static str,
    iv: Option<&'static str>,
    aad: Option<&'static str>,
    tag: Option<&'static str>,
    answer: Answer,
}

enum Piece {
    Whole,
    Begin,
    Continue,
    Finish,
}

enum Answer {
    Data {
        data: &'static str,
        tag: Option<&'static str>,
    },
    /// The *Result Reason* the case expects of the server.
    Refused(&'static str),
}

const CASES: &[Case] = &include!("vectors/oasis.rs");

/// The value of a KMIP enumeration, by the name the cases write.
fn named<T: Enumeration>(name: &str) -> T {
    let entry = T::ENTRIES.iter().find(|entry| entry.wire_name == name);
    entry.unwrap_or_else(|| panic!("{name}")).item
}

#[test]
fn the_known_answers_of_the_oasis_cases() {
    let backend = common::backend("oasis", "");
    let mut steps = 0;
    for case in CASES {
        let mut key = None;
        let mut stream: Option<StreamRef> = None;
        for (number, step) in case.steps.iter().enumerate() {
            let at = format!("{}, step {number} of the table", case.name);
            let op = match step {
                Step::Key {
                    algorithm,
                    bits,
                    material,
                } => {
                    let id = common::id(&format!("{}-{number}", case.name));
                    let algorithm: CryptographicAlgorithm = named(algorithm);
                    let material = common::unhex(material);
                    let created = common::import(&*backend, &id, algorithm, *bits, &material);
                    key = Some((id, created.key));
                    continue;
                }
                Step::Crypt(op) => op,
            };
            steps += 1;
            let (id, key) = key.as_ref().expect(&at);

            let mut parameters = CryptographicParameters::new();
            if let Some(mode) = op.mode {
                parameters = parameters.block_cipher_mode(named::<BlockCipherMode>(mode));
            }
            if let Some(padding) = op.padding {
                parameters = parameters.padding_method(named::<PaddingMethod>(padding));
            }
            if let Some(bytes) = op.tag_length {
                parameters = parameters.tag_length(bytes);
            }
            let direction = match op.decrypt {
                true => Direction::Decrypt,
                false => Direction::Encrypt,
            };
            let (data, iv) = (common::unhex(op.data), op.iv.map(common::unhex));
            let (aad, tag) = (op.aad.map(common::unhex), op.tag.map(common::unhex));
            let mut request = Crypt::new(direction, &parameters, &data);
            (request.iv, request.aad, request.tag) =
                (iv.as_deref(), aad.as_deref(), tag.as_deref());
            request.step = match op.piece {
                Piece::Whole => kmipkit_plugin::Step::Whole,
                Piece::Begin => kmipkit_plugin::Step::Begin,
                Piece::Continue => kmipkit_plugin::Step::Continue(stream.take().expect(&at)),
                Piece::Finish => kmipkit_plugin::Step::Finish(stream.take().expect(&at)),
            };

            let answer = backend.crypt(&common::ctx(), id, key, &request);
            match (&op.answer, answer) {
                (Answer::Data { data, tag }, Ok(answer)) => {
                    assert_eq!(common::hex(&answer.data), *data, "{at}");
                    assert_eq!(
                        answer.tag.as_deref().map(common::hex).as_deref(),
                        *tag,
                        "{at}"
                    );
                    assert_eq!(answer.iv, None, "{at}");
                    stream = answer.stream;
                    let last = matches!(op.piece, Piece::Whole | Piece::Finish);
                    assert_eq!(stream.is_none(), last, "{at}");
                }
                (Answer::Data { .. }, Err(refused)) => panic!("{at}: {refused}"),
                (Answer::Refused(reason), Err(refused)) => {
                    let kind = match *reason {
                        // The server answers these two itself, before the
                        // plugin: a field of the message that is missing
                        // (the IV), and a length of tag that cannot be. The
                        // plugin refuses both as parameters that cannot be
                        // (docs/contract-notes.md).
                        "InvalidMessage" | "GeneralFailure" => ErrorKind::BadParameters,
                        "CryptographicFailure" => {
                            let reason = refused.kind.result_reason(false);
                            assert_eq!(reason, Some(ResultReason::CryptographicFailure), "{at}");
                            ErrorKind::CryptoFailure
                        }
                        other => panic!("{at}: the table has no reason {other}"),
                    };
                    assert_eq!(refused.kind, kind, "{at}: {refused}");
                }
                (Answer::Refused(reason), Ok(_)) => panic!("{at}: not refused as {reason}"),
            }
        }
    }

    // The whole table was read, and the case the design names is in it.
    assert_eq!(steps, 105);
    assert_eq!(CASES.iter().map(|case| case.skipped).sum::<u32>(), 3);
    for name in [
        "CS-BC-M-CHACHA20-4-30",
        "CS-BC-M-GCM-3-30",
        "TC-STREAM-ENC-2-30",
    ] {
        assert!(CASES.iter().any(|case| case.name == name), "{name}");
    }
}
