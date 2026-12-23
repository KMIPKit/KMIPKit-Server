//! *Sign* and *Signature Verify* (KMIP 2.0 and 2.1, sections 6.1.55 and
//! 6.1.56; 3.0, sections 6.1.63 and 6.1.64), with a key pair (decision
//! 0033).
//!
//! The backend signs with the private key it holds, and verifies with the
//! public key the catalogue keeps. The core says whether the key may be
//! used (the module `crypt`), and settles how: KMIP lets a client write the
//! same signature in several ways, and a plugin is told it in one
//! ([`settled`], and the contract, `kmipkit_plugin::Sign`).
//!
//! Nothing here writes the data, its digest or a signature anywhere but in
//! the call to the backend and in the answer: `Asked` is never formatted.

use std::time::Instant;

use kmipkit::Secret;
use kmipkit::protocol::attributes::{Attribute as Given, CryptographicParameters};
use kmipkit::protocol::operations::{
    Payload, SignRequest, SignResponse, SignatureVerifyRequest, SignatureVerifyResponse,
};
use kmipkit::protocol::{Enumerated, Identifier};
use kmipkit::s2c::Refusal;
use kmipkit::spec::{
    CryptographicAlgorithm, DigitalSignatureAlgorithm, HashingAlgorithm, MaskGenerator,
    PaddingMethod, ResultReason, ValidityIndicator,
};
use kmipkit::ttlv::Ttlv;
use kmipkit_plugin::{BackendError, ErrorKind, KeyRef, ObjectId, Sign, Step, ToSign, Verify};

use super::crypt::{
    Correlation, GoesOn, Part, Piece, Stream, Use, given, key_of, name_of, no_such_stream,
};
use super::operations::{first, invalid, named, refusal, too_large};
use super::{Core, backend_refusal, catalogue_refusal, journal, material};
use crate::door::Call;

/// The hashes that sign, with their bytes: those of FIPS 180-4 and FIPS
/// 202 that NIST SP 800-131A Rev. 2, section 9, finds acceptable for any
/// use.
const HASHES: [(HashingAlgorithm, i32); 10] = [
    (HashingAlgorithm::Sha224, 28),
    (HashingAlgorithm::Sha256, 32),
    (HashingAlgorithm::Sha384, 48),
    (HashingAlgorithm::Sha512, 64),
    (HashingAlgorithm::Sha512_224, 28),
    (HashingAlgorithm::Sha512_256, 32),
    (HashingAlgorithm::Sha3_224, 28),
    (HashingAlgorithm::Sha3_256, 32),
    (HashingAlgorithm::Sha3_384, 48),
    (HashingAlgorithm::Sha3_512, 64),
];

/// The smallest RSA key that signs, in bits (NIST SP 800-131A Rev. 2,
/// section 3).
const RSA_SIGNS: i32 = 2048;

fn unsupported(why: impl Into<String>) -> Refusal {
    refusal(ResultReason::UnsupportedCryptographicParameters, why)
}

fn bad(why: impl Into<String>) -> Refusal {
    refusal(ResultReason::BadCryptographicParameters, why)
}

/// What a *Digital Signature Algorithm* says: the algorithm of the key,
/// the padding of RSA and the hash. *RSASSA-PSS* names no hash (KMIP 2.1,
/// section 11.12).
type Said = (
    CryptographicAlgorithm,
    Option<PaddingMethod>,
    Option<HashingAlgorithm>,
);

fn said_by(signature: DigitalSignatureAlgorithm) -> Option<Said> {
    use DigitalSignatureAlgorithm as S;
    use HashingAlgorithm as H;
    let rsa = |hash| {
        let padding = Some(PaddingMethod::Pkcs1V1_5);
        Some((CryptographicAlgorithm::Rsa, padding, Some(hash)))
    };
    let ec = |hash| Some((CryptographicAlgorithm::Ec, None, Some(hash)));
    match signature {
        S::Sha1WithRsaEncryption => rsa(H::Sha1),
        S::Sha224WithRsaEncryption => rsa(H::Sha224),
        S::Sha256WithRsaEncryption => rsa(H::Sha256),
        S::Sha384WithRsaEncryption => rsa(H::Sha384),
        S::Sha512WithRsaEncryption => rsa(H::Sha512),
        S::Sha3_256WithRsaEncryption => rsa(H::Sha3_256),
        S::Sha3_384WithRsaEncryption => rsa(H::Sha3_384),
        S::Sha3_512WithRsaEncryption => rsa(H::Sha3_512),
        S::RsassaPss => Some((CryptographicAlgorithm::Rsa, Some(PaddingMethod::Pss), None)),
        S::EcdsaWithSha1 => ec(H::Sha1),
        S::EcdsaWithSha224 => ec(H::Sha224),
        S::EcdsaWithSha256 => ec(H::Sha256),
        S::EcdsaWithSha384 => ec(H::Sha384),
        S::EcdsaWithSha512 => ec(H::Sha512),
        _ => None,
    }
}

/// The value of a field that may be said twice, by itself and inside the
/// *Digital Signature Algorithm*: alike, or the parameters are bad.
fn one<T: PartialEq + Copy>(
    field: Option<Enumerated<T>>,
    inside: Option<T>,
    name: &str,
) -> Result<Option<Enumerated<T>>, Refusal>
where
    Enumerated<T>: PartialEq + Copy + From<T>,
{
    let inside = inside.map(Enumerated::from);
    match (field, inside) {
        (Some(field), Some(inside)) if field != inside => Err(bad(format!(
            "the Digital Signature Algorithm says another {name}"
        ))),
        (field, inside) => Ok(field.or(inside)),
    }
}

/// How a request signs, in the one form a plugin is told
/// (`kmipkit_plugin::Sign`), or why it cannot.
///
/// - The algorithm is that of the key, and what the parameters say agrees.
/// - The hash, and the padding of RSA, have no default in KMIP: "if there
///   are no Cryptographic Parameters associated with the Managed
///   Cryptographic Object and the algorithm requires parameters then the
///   operation SHALL return with a Result Status of Operation Failed".
/// - PSS has defaults (KMIP 2.1, table 59): the mask is MGF1, with SHA-1,
///   and the salt has "the block size of the Mask Generator Hashing
///   Algorithm", 64 bytes. **To sign, this server does not take the last
///   two.** FIPS 186-5, section 5.4, has a salt no longer than the hash of
///   the data, and SHA-1 signs nothing here: the mask is made with the hash
///   of the data, and the salt has its length. A client that wants others
///   says them. To verify, what is not said is left to the backend, which
///   finds it in the signature: the one of the test case CS-AC-M-2 is not
///   by those defaults, and the case does not say it.
fn settled(
    said: &CryptographicParameters,
    kept: &[Given],
    signs: bool,
    sha1: bool,
) -> Result<CryptographicParameters, Refusal> {
    let of_the_key = first!(kept, CryptographicAlgorithm).and_then(Enumerated::known);
    let named = said.digital_signature_algorithm;
    let inside = named.map(|named| {
        let known = named.known().and_then(said_by);
        known.ok_or_else(|| unsupported(format!("this server does not sign with {named}")))
    });
    let (algorithm, padding, hash) = match inside.transpose()? {
        Some((algorithm, padding, hash)) => (Some(algorithm), padding, hash),
        None => (None, None, None),
    };
    // ECDSA is what a key on a curve does when it signs.
    let field =
        said.cryptographic_algorithm
            .map(|named| match named == CryptographicAlgorithm::Ecdsa {
                true => CryptographicAlgorithm::Ec.into(),
                false => named,
            });
    let algorithm = one(field, algorithm, "Cryptographic Algorithm")?;
    let key = of_the_key.ok_or_else(|| catalogue_refusal("the key has no algorithm"))?;
    if algorithm.is_some_and(|named| named != key) {
        return Err(bad("the parameters name another algorithm than the key's"));
    }

    let hash = one(said.hashing_algorithm, hash, "Hashing Algorithm")?
        .ok_or_else(|| bad("a signature needs a Hashing Algorithm"))?;
    let length_of = |named: Enumerated<HashingAlgorithm>| {
        let known = HASHES.iter().find(|(known, _)| named == *known);
        match known {
            Some((_, length)) => Ok(*length),
            None if named == HashingAlgorithm::Sha1 && !signs && sha1 => Ok(20),
            None => {
                let what = if signs { "sign" } else { "verify a signature" };
                let why = format!("this server does not {what} with {named}");
                Err(unsupported(why))
            }
        }
    };
    let length = length_of(hash)?;
    let mut settled = CryptographicParameters {
        cryptographic_algorithm: Some(key.into()),
        hashing_algorithm: Some(hash),
        ..CryptographicParameters::default()
    };
    // KMIP 3.0 alone: what no signature of these is made with.
    if said.deterministic == Some(true) || said.context_string.is_some() {
        return Err(unsupported(
            "this server signs with no Context String, and not deterministically",
        ));
    }
    if key != CryptographicAlgorithm::Rsa {
        return Ok(settled);
    }

    if signs && first!(kept, CryptographicLength).is_some_and(|bits| bits < RSA_SIGNS) {
        let why = format!("an RSA key signs from {RSA_SIGNS} bits");
        return Err(unsupported(why));
    }
    let padding = one(said.padding_method, padding, "Padding Method")?
        .ok_or_else(|| bad("a signature of RSA needs a Padding Method"))?;
    settled.padding_method = Some(padding);
    if padding != PaddingMethod::Pss {
        return Ok(settled);
    }
    // PKCS#1, appendix A.2.3: the one there is.
    if said.trailer_field.is_some_and(|field| field != 1) {
        return Err(unsupported("the Trailer Field of PSS is 1"));
    }
    let mask = said.mask_generator_hashing_algorithm;
    mask.map(length_of).transpose()?;
    settled.mask_generator = said.mask_generator.or(Some(MaskGenerator::Mgf1.into()));
    settled.mask_generator_hashing_algorithm = mask.or(signs.then_some(hash));
    settled.salt_length = said.salt_length.or(signs.then_some(length));
    Ok(settled)
}

/// What a request asks. It has no `Debug`: it holds the data.
struct Asked {
    id: ObjectId,
    parameters: Option<CryptographicParameters>,
    data: Secret<Vec<u8>>,
    /// Whether the data is its digest, made by the client.
    digested: bool,
    /// The signature to verify.
    proof: Option<Vec<u8>>,
    part: Part,
}

/// The data of a request, or its digest.
fn input(
    data: Option<kmipkit::protocol::operations::Data>,
    digest: Option<Vec<u8>>,
    part: &Part,
) -> Result<(Secret<Vec<u8>>, bool), Refusal> {
    let Some(digest) = digest else {
        return Ok((given(data, part)?, false));
    };
    // The digest is of the whole data (KMIP 2.1, table 334: "the digested
    // data to be signed"), so nothing can come with it or after it.
    match data.is_none() && *part == Part::Whole {
        true => Ok((Secret::new(digest), true)),
        false => {
            let why = "Digested Data comes alone, in one request and with no Data";
            Err(refusal(ResultReason::InvalidField, why))
        }
    }
}

impl Asked {
    fn sign(call: &Call<'_>) -> Result<Asked, Refusal> {
        let request = SignRequest::decode(&call.item.payload, call.version).map_err(invalid)?;
        let part = Part::of(
            request.correlation_value,
            request.init_indicator,
            request.final_indicator,
        )?;
        let (data, digested) = input(request.data, request.digested_data, &part)?;
        Ok(Asked {
            id: named(call, request.unique_identifier)?,
            parameters: request.cryptographic_parameters,
            data,
            digested,
            proof: None,
            part,
        })
    }

    fn verify(call: &Call<'_>) -> Result<Asked, Refusal> {
        let request =
            SignatureVerifyRequest::decode(&call.item.payload, call.version).map_err(invalid)?;
        let part = Part::of(
            request.correlation_value,
            request.init_indicator,
            request.final_indicator,
        )?;
        let (data, digested) = input(request.data, request.digested_data, &part)?;
        Ok(Asked {
            id: named(call, request.unique_identifier)?,
            parameters: request.cryptographic_parameters,
            data,
            digested,
            proof: request.signature_data,
            part,
        })
    }
}

/// What a request is done with.
struct Work {
    key: Key,
    parameters: CryptographicParameters,
    /// The proof, once it is known.
    proof: Option<Vec<u8>>,
    begun: GoesOn,
}

enum Key {
    /// In the backend.
    Private(KeyRef),
    /// In the clear, a DER *SubjectPublicKeyInfo*.
    Public(Vec<u8>),
}

/// The end result of a use.
enum Done {
    Signature(Vec<u8>),
    Valid(bool),
}

impl Core {
    /// *Sign*.
    pub(super) fn sign(&self, call: &mut Call<'_>) -> Result<Vec<Ttlv>, Refusal> {
        self.signature(call, Use::Sign, Asked::sign(call))
    }

    /// *Signature Verify*.
    pub(super) fn signature_verify(&self, call: &mut Call<'_>) -> Result<Vec<Ttlv>, Refusal> {
        self.signature(call, Use::Verify, Asked::verify(call))
    }

    fn signature(
        &self,
        call: &Call<'_>,
        what: Use,
        read: Result<Asked, Refusal>,
    ) -> Result<Vec<Ttlv>, Refusal> {
        let mut asked = match read {
            Ok(asked) => asked,
            Err(refused) => return self.refuse(call, refused),
        };
        let proof = asked.proof.take();
        let piece = Piece {
            id: &asked.id,
            what,
            part: &asked.part,
            bytes: asked.data.len(),
        };
        self.using(
            call,
            piece,
            |object, kept| {
                let key = match what {
                    Use::Verify => {
                        let shell = object.public.as_deref();
                        let key = shell.and_then(material::public_key_of);
                        Key::Public(key.ok_or_else(|| {
                            unsupported("this server does not verify with a key of this kind")
                        })?)
                    }
                    _ => Key::Private(key_of(object)?),
                };
                self.signature_work(call, piece, &asked, proof, kept, key)
            },
            |work| self.signature_part(call, piece, &asked, work),
        )
    }

    /// What a request goes on with: new data, or the long data it names.
    fn signature_work(
        &self,
        call: &Call<'_>,
        piece: Piece<'_>,
        asked: &Asked,
        proof: Option<Vec<u8>>,
        kept: &[Given],
        key: Key,
    ) -> Result<Work, Refusal> {
        let settle = |said: &CryptographicParameters| {
            let signs = piece.what == Use::Sign;
            settled(said, kept, signs, self.settings.verify_sha1)
        };
        let begun = self.take_stream(call, piece)?;
        let (parameters, proof) = match &begun {
            // Those of the request, whole, or else those of the key.
            None => {
                let parameters = asked.parameters.clone();
                let parameters = parameters.or_else(|| first!(kept, CryptographicParameters));
                let parameters = settle(&parameters.unwrap_or_default())?;
                self.may_begin(call, piece)?;
                (parameters, proof)
            }
            Some((_, stream)) => {
                // A client may say the parameters again, and not others.
                if let Some(said) = &asked.parameters
                    && settle(said)? != stream.parameters
                {
                    let why = "the parameters are those of the request that began";
                    return Err(refusal(ResultReason::InvalidField, why));
                }
                // The signature is in the first request in the test case
                // TC-STREAM-SIGNVFY-1, and table 337 of KMIP 2.1 does not
                // say in which: it is taken in any, once.
                let proof = match (proof, &stream.proof) {
                    (Some(_), Some(_)) => {
                        let why = "the signature came already, in an earlier request";
                        return Err(refusal(ResultReason::InvalidField, why));
                    }
                    (proof, before) => proof.or_else(|| before.clone()),
                };
                (stream.parameters.clone(), proof)
            }
        };
        let ends = matches!(piece.part, Part::Whole | Part::Last(_));
        if ends && piece.what == Use::Verify && proof.is_none() {
            let why = "there is no Signature Data to verify";
            return Err(refusal(ResultReason::InvalidMessage, why));
        }
        Ok(Work {
            key,
            parameters,
            proof,
            begun,
        })
    }

    /// The call to the backend, and the answer: as `run_part` of the module
    /// `crypt`.
    fn signature_part(
        &self,
        call: &Call<'_>,
        piece: Piece<'_>,
        asked: &Asked,
        work: Work,
    ) -> Result<(Vec<Ttlv>, GoesOn), Refusal> {
        let Work {
            key,
            parameters,
            proof,
            begun,
        } = work;
        let step = match (piece.part, &begun) {
            (Part::First, _) => Step::Begin,
            (Part::Next(_), Some((_, stream))) => Step::Continue(stream.backend.clone()),
            (Part::Last(_), Some((_, stream))) => Step::Finish(stream.backend.clone()),
            _ => Step::Whole,
        };
        let ends = matches!(step, Step::Whole | Step::Finish(_));
        let input = match asked.digested {
            true => ToSign::Digest(&asked.data),
            false => ToSign::Data(&asked.data),
        };

        let deadline = Instant::now() + self.settings.call_timeout;
        let asker = journal::Asked::of(call);
        let context = asker.context(deadline);
        let answer = match &key {
            Key::Private(key) => {
                let mut request = Sign::new(&parameters, input);
                request.step = step;
                let signed = self.gate.call(deadline, |backend| {
                    backend.sign(&context, piece.id, key, &request)
                });
                signed.map(|signed| (signed.signature.map(Done::Signature), signed.stream))
            }
            Key::Public(key) => {
                let mut request = Verify::new(key, &parameters, input, &[]);
                request.step = step;
                request.signature = proof.as_deref().filter(|_| ends);
                let verified = self
                    .gate
                    .call(deadline, |backend| backend.verify(&context, &request));
                verified.map(|verified| (verified.valid.map(Done::Valid), verified.stream))
            }
        };
        let name = begun.as_ref().map(|(name, _)| *name);
        let (done, backend) =
            answer.map_err(|error| not_done(call, piece, name.as_ref(), &error))?;

        let goes_on = match ends {
            true => None,
            false => {
                let mut stream = match begun {
                    Some((_, stream)) => stream,
                    None => Stream::new(call, piece, parameters, None),
                };
                stream.proof = proof;
                stream.went_on(backend, piece.bytes)?;
                Some((name_of(name)?, stream))
            }
        };
        let correlation_value = goes_on.as_ref().map(|(name, _)| name.to_vec());
        let unique_identifier = Some(Identifier::Id(piece.id.0.clone()));
        let payload = match (piece.what, done) {
            (Use::Verify, done) => {
                let validity = done.map(|done| match done {
                    Done::Valid(true) => ValidityIndicator::Valid,
                    _ => ValidityIndicator::Invalid,
                });
                SignatureVerifyResponse {
                    unique_identifier,
                    validity_indicator: validity.map(Into::into),
                    correlation_value,
                    ..SignatureVerifyResponse::default()
                }
                .encode(call.version)
            }
            (_, done) => SignResponse {
                unique_identifier,
                signature_data: match done {
                    Some(Done::Signature(signature)) => Some(signature),
                    _ => None,
                },
                correlation_value,
                ..SignResponse::default()
            }
            .encode(call.version),
        };
        let payload = payload.map_err(|_| catalogue_refusal("the server failed"))?;
        match call.fits(&payload) {
            true => Ok((payload, goes_on)),
            false => Err(too_large()),
        }
    }
}

/// What a client is told when the backend did not use the key.
fn not_done(
    call: &Call<'_>,
    piece: Piece<'_>,
    begun: Option<&Correlation>,
    error: &BackendError,
) -> Refusal {
    // The kind, and not the detail: a plugin that quoted the data in it
    // would write the data in the log.
    log::debug!(
        "request {}: the backend did not {:?} with {}: {:?}",
        call.correlation,
        piece.what,
        piece.id.0,
        error.kind
    );
    match (begun, error.kind) {
        // The parameters were good when the data began, so what is not is
        // the reference: the backend forgot the data before us.
        (Some(_), ErrorKind::BadParameters) => no_such_stream(),
        _ => backend_refusal(error, false),
    }
}
