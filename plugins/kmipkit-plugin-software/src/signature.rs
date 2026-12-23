//! Private keys and signatures: which key a PKCS#8 holds, how a request
//! asks to sign, and OpenSSL doing it (decision 0033).
//!
//! | Key | Makes | Signs | Verifies |
//! |---|---|---|---|
//! | RSA | 2048, 3072 and 4096 bits | from 2048 to 8192 bits | from 1024 to 8192 bits |
//! | EC | P-256, P-384 and P-521 | the same | the same |
//!
//! RSA signs with PKCS#1 v1.5 or PSS, and a curve with ECDSA, both with
//! SHA-224, SHA-256, SHA-384 or SHA-512. SHA-1 and RSA of less than 2048
//! bits verify and never sign: NIST SP 800-131A Rev. 2, sections 3 and 9,
//! allows them for "legacy use" alone. DSA keys are kept and do nothing.

use kmipkit_plugin::kmipkit::Secret;
use kmipkit_plugin::kmipkit::protocol::Enumerated;
use kmipkit_plugin::kmipkit::protocol::attributes::{CryptographicParameters, Digest};
use kmipkit_plugin::kmipkit::spec::{
    CryptographicAlgorithm, HashingAlgorithm, KeyFormatType, MaskGenerator, PaddingMethod,
    RecommendedCurve, Tag,
};
use kmipkit_plugin::kmipkit::ttlv::{self, Ttlv, Value};
use kmipkit_plugin::{BackendError, ErrorKind, KeyClass, KeySpec, ToSign};
use openssl::ec::{EcGroup, EcKey};
use openssl::error::ErrorStack;
use openssl::hash::{Hasher, MessageDigest};
use openssl::md::{Md, MdRef};
use openssl::nid::Nid;
use openssl::pkey::{HasPublic, Id, PKey, PKeyRef, Private, Public};
use openssl::pkey_ctx::{PkeyCtx, PkeyCtxRef};
use openssl::rsa::{Padding, Rsa};
use openssl::sign::RsaPssSaltlen;

use crate::error;

/// The RSA keys the plugin makes, in bits. Above 4096 the time to find the
/// primes is of tens of seconds.
pub(crate) const RSA_MADE: [u32; 3] = [2048, 3072, 4096];
/// The RSA keys that sign, and those that verify.
const RSA_SIGNS: std::ops::RangeInclusive<u32> = 2048..=8192;
const RSA_VERIFIES: std::ops::RangeInclusive<u32> = 1024..=8192;

/// The curves of the plugin: those of NIST that KMIP names, from 128 bits
/// of strength.
pub(crate) const CURVES: [(RecommendedCurve, Nid, u32); 3] = [
    (RecommendedCurve::P256, Nid::X9_62_PRIME256V1, 256),
    (RecommendedCurve::P384, Nid::SECP384R1, 384),
    (RecommendedCurve::P521, Nid::SECP521R1, 521),
];

/// A hash, for OpenSSL: its two libraries of them, and its bytes.
type Hash = (
    HashingAlgorithm,
    fn() -> MessageDigest,
    fn() -> &'static MdRef,
    usize,
);
const HASHES: [Hash; 5] = [
    (HashingAlgorithm::Sha1, MessageDigest::sha1, Md::sha1, 20),
    (
        HashingAlgorithm::Sha224,
        MessageDigest::sha224,
        Md::sha224,
        28,
    ),
    (
        HashingAlgorithm::Sha256,
        MessageDigest::sha256,
        Md::sha256,
        32,
    ),
    (
        HashingAlgorithm::Sha384,
        MessageDigest::sha384,
        Md::sha384,
        48,
    ),
    (
        HashingAlgorithm::Sha512,
        MessageDigest::sha512,
        Md::sha512,
        64,
    ),
];

fn unsupported(detail: impl Into<String>) -> BackendError {
    error(ErrorKind::UnsupportedParameters, detail)
}

fn bad(detail: impl Into<String>) -> BackendError {
    error(ErrorKind::BadParameters, detail)
}

/// Nothing of what OpenSSL says is in it: it is of a key.
fn failed(_: ErrorStack) -> BackendError {
    error(ErrorKind::Internal, "OpenSSL failed with a key")
}

// --- The keys -----------------------------------------------------------------

/// The curve of a key, if it is one of the plugin's.
fn curve_of<T: HasPublic>(key: &PKeyRef<T>) -> Option<RecommendedCurve> {
    let nid = key.ec_key().ok()?.group().curve_name()?;
    let curve = CURVES.iter().find(|(_, known, _)| *known == nid)?;
    Some(curve.0)
}

/// A private key, read by OpenSSL from the PKCS#8 of the contract.
pub(crate) struct PrivateKey {
    key: PKey<Private>,
    /// What it is, whoever said something else.
    pub(crate) spec: KeySpec,
}

/// What a private key says besides its bytes, in [`crate::KeyFacts`].
pub(crate) struct Said {
    pub(crate) spec: KeySpec,
    /// As a DER *SubjectPublicKeyInfo*.
    pub(crate) public_key: Vec<u8>,
    pub(crate) digest: Option<Digest>,
}

impl PrivateKey {
    /// `None` for what is not a PKCS#8 in the clear, or is a key the
    /// plugin does not keep.
    pub(crate) fn read(pkcs8: &[u8]) -> Option<PrivateKey> {
        PrivateKey::of(PKey::private_key_from_pkcs8(pkcs8).ok()?)
    }

    fn of(key: PKey<Private>) -> Option<PrivateKey> {
        let (algorithm, curve) = match key.id() {
            Id::RSA => (CryptographicAlgorithm::Rsa, None),
            Id::DSA => (CryptographicAlgorithm::Dsa, None),
            Id::EC => (CryptographicAlgorithm::Ec, Some(curve_of(&key)?)),
            _ => return None,
        };
        let mut spec = KeySpec::new(KeyClass::Private, Some(algorithm.into()), key.bits());
        spec.curve = curve.map(Enumerated::Known);
        Some(PrivateKey { key, spec })
    }

    /// Makes a pair. The class of `spec` was looked at already.
    pub(crate) fn new(spec: &KeySpec) -> Result<PrivateKey, BackendError> {
        let made = match (spec.algorithm.and_then(Enumerated::known), spec.curve) {
            (Some(CryptographicAlgorithm::Rsa), None) if RSA_MADE.contains(&spec.length_bits) => {
                Rsa::generate(spec.length_bits).and_then(PKey::from_rsa)
            }
            (Some(CryptographicAlgorithm::Ec), Some(curve)) => {
                let known = |entry: &&(RecommendedCurve, Nid, u32)| {
                    curve == entry.0 && spec.length_bits == entry.2
                };
                let (_, nid, _) = CURVES.iter().find(known).ok_or_else(|| not_made(spec))?;
                EcGroup::from_curve_name(*nid)
                    .and_then(|group| EcKey::generate(&group))
                    .and_then(PKey::from_ec_key)
            }
            _ => return Err(not_made(spec)),
        };
        PrivateKey::of(made.map_err(failed)?).ok_or_else(|| not_made(spec))
    }

    /// Its material, as the contract has it.
    pub(crate) fn pkcs8(&self) -> Result<Secret<Vec<u8>>, BackendError> {
        let pkcs8 = self.key.private_key_to_pkcs8().map_err(failed)?;
        Ok(Secret::new(pkcs8))
    }

    /// How a request signs with it.
    pub(crate) fn plan(&self, parameters: &CryptographicParameters) -> Result<Plan, BackendError> {
        Plan::of(&self.key, parameters, true)
    }

    pub(crate) fn said(&self) -> Result<Said, BackendError> {
        Ok(Said {
            spec: self.spec.clone(),
            public_key: self.key.public_key_to_der().map_err(failed)?,
            digest: self.digest()?,
        })
    }

    /// The *Digest* of KMIP (2.1, section 4.21): SHA-256 of the key in the
    /// default format of its algorithm (section 4.26, table 81), which only
    /// the plugin can compute of a key it made and nobody has seen. None
    /// for DSA, which it does not make: the server hashes what it is given.
    fn digest(&self) -> Result<Option<Digest>, BackendError> {
        let (format, bytes) = match self.spec.curve {
            None if self.key.id() == Id::RSA => {
                let rsa = self.key.rsa().map_err(failed)?;
                let pkcs1 = rsa.private_key_to_der().map_err(failed)?;
                (KeyFormatType::Pkcs1, Secret::new(pkcs1))
            }
            None => return Ok(None),
            // A structure is hashed as the TTLV of its Key Material.
            Some(curve) => {
                let ec = self.key.ec_key().map_err(failed)?;
                let d = ec.private_key();
                let d = d.to_vec_padded(d.num_bits() / 8 + 1).map_err(failed)?;
                let material = Ttlv::new(
                    Tag::KeyMaterial,
                    Value::Structure(vec![
                        Ttlv::new(Tag::RecommendedCurve, Value::Enumeration(curve.value())),
                        Ttlv::new(Tag::D, Value::BigInteger(d)),
                    ]),
                );
                let bytes = ttlv::encode(&material)
                    .map_err(|_| error(ErrorKind::Internal, "a key that KMIP cannot write"))?;
                (KeyFormatType::TransparentEcPrivateKey, Secret::new(bytes))
            }
        };
        Ok(Some(Digest {
            hashing_algorithm: HashingAlgorithm::Sha256.into(),
            digest_value: Some(openssl::sha::sha256(&bytes).to_vec()),
            key_format_type: Some(format.into()),
        }))
    }
}

fn not_made(spec: &KeySpec) -> BackendError {
    unsupported(format!("the plugin makes no pair like {spec:?}"))
}

/// The public key of a request that verifies.
pub(crate) fn public_key(spki: &[u8]) -> Result<PKey<Public>, BackendError> {
    PKey::public_key_from_der(spki).map_err(|_| bad("the public key is not one"))
}

// --- How to sign --------------------------------------------------------------

#[derive(Clone, Copy)]
enum Scheme {
    Pkcs1,
    /// The hashes the mask may have, and the salt, if they are said.
    Pss {
        mask: Option<Hash>,
        salt: Option<i32>,
    },
    Ecdsa,
}

/// The parameters of a request, checked against the key.
#[derive(Clone, Copy)]
pub(crate) struct Plan {
    hash: Hash,
    scheme: Scheme,
}

/// The hash a field names. SHA-1 is taken where it does not sign.
fn hash_of(named: Option<Enumerated<HashingAlgorithm>>, sha1: bool) -> Result<Hash, BackendError> {
    let named = named.ok_or_else(|| bad("a signature needs a Hashing Algorithm"))?;
    let known = |hash: &&Hash| named == hash.0 && (sha1 || hash.0 != HashingAlgorithm::Sha1);
    HASHES
        .iter()
        .find(known)
        .copied()
        .ok_or_else(|| unsupported(format!("the plugin does not do this with {named}")))
}

impl Plan {
    /// How a request signs, or verifies, with this key.
    pub(crate) fn of<T: HasPublic>(
        key: &PKeyRef<T>,
        parameters: &CryptographicParameters,
        signs: bool,
    ) -> Result<Plan, BackendError> {
        let algorithm = match key.id() {
            Id::RSA => CryptographicAlgorithm::Rsa,
            Id::EC if curve_of(key).is_some() => CryptographicAlgorithm::Ec,
            _ => return Err(unsupported("the plugin does not sign with a key like this")),
        };
        if !parameters
            .cryptographic_algorithm
            .is_some_and(|named| named == algorithm)
        {
            return Err(bad("the parameters name another algorithm than the key's"));
        }
        let hash = hash_of(parameters.hashing_algorithm, !signs)?;
        if algorithm == CryptographicAlgorithm::Ec {
            let scheme = Scheme::Ecdsa;
            return Ok(Plan { hash, scheme });
        }
        let sizes = if signs { RSA_SIGNS } else { RSA_VERIFIES };
        if !sizes.contains(&key.bits()) {
            return Err(unsupported(format!(
                "an RSA key of {} bits: the plugin does this with {} to {}",
                key.bits(),
                sizes.start(),
                sizes.end()
            )));
        }
        let padding = parameters
            .padding_method
            .ok_or_else(|| bad("a signature of RSA needs a Padding Method"))?;
        let scheme = match padding.known() {
            Some(PaddingMethod::Pkcs1V1_5) => Scheme::Pkcs1,
            Some(PaddingMethod::Pss) => {
                if !parameters
                    .mask_generator
                    .is_some_and(|named| named == MaskGenerator::Mgf1)
                {
                    return Err(unsupported("the plugin makes the mask of PSS with MGF1"));
                }
                let named = parameters.mask_generator_hashing_algorithm;
                let mask = named
                    .map(|named| hash_of(Some(named), !signs))
                    .transpose()?;
                let salt = parameters.salt_length;
                if salt.is_some_and(|salt| salt < 0) {
                    return Err(bad("the Salt Length is not a number of bytes"));
                }
                if signs && (mask.is_none() || salt.is_none()) {
                    return Err(bad("PSS signs with a mask and a salt that are said"));
                }
                Scheme::Pss { mask, salt }
            }
            _ => return Err(unsupported("the plugin signs with PKCS#1 v1.5 or PSS")),
        };
        Ok(Plan { hash, scheme })
    }

    /// The digest to sign, of whole data or already made.
    pub(crate) fn digest(&self, input: ToSign<'_>) -> Result<Vec<u8>, BackendError> {
        match input {
            ToSign::Data(data) => {
                let digest = openssl::hash::hash((self.hash.1)(), data);
                digest.map(|digest| digest.to_vec()).map_err(failed)
            }
            ToSign::Digest(digest) if digest.len() == self.hash.3 => Ok(digest.to_vec()),
            ToSign::Digest(digest) => Err(bad(format!(
                "a digest of {} bytes, and {:?} has {}",
                digest.len(),
                self.hash.0,
                self.hash.3
            ))),
        }
    }

    /// Begins to hash long data.
    pub(crate) fn hasher(&self) -> Result<Hasher, BackendError> {
        Hasher::new((self.hash.1)()).map_err(failed)
    }

    fn set<T>(&self, ctx: &mut PkeyCtxRef<T>, mask: Hash) -> Result<(), ErrorStack> {
        ctx.set_signature_md((self.hash.2)())?;
        match self.scheme {
            Scheme::Ecdsa => Ok(()),
            Scheme::Pkcs1 => ctx.set_rsa_padding(Padding::PKCS1),
            Scheme::Pss { salt, .. } => {
                ctx.set_rsa_padding(Padding::PKCS1_PSS)?;
                ctx.set_rsa_mgf1_md((mask.2)())?;
                // Where nobody said it, to verify, OpenSSL reads the length
                // in the signature.
                let salt = salt.map_or(RsaPssSaltlen::MAXIMUM_LENGTH, RsaPssSaltlen::custom);
                ctx.set_rsa_pss_saltlen(salt)
            }
        }
    }

    /// Signs a digest.
    pub(crate) fn sign(&self, key: &PrivateKey, digest: &[u8]) -> Result<Vec<u8>, BackendError> {
        let mask = match self.scheme {
            Scheme::Pss { mask, .. } => mask.unwrap_or(self.hash),
            _ => self.hash,
        };
        let mut signature = Vec::new();
        PkeyCtx::new(&key.key)
            .and_then(|mut ctx| {
                ctx.sign_init()?;
                self.set(&mut ctx, mask)?;
                ctx.sign_to_vec(digest, &mut signature)
            })
            // The key and each parameter are good by themselves: what is
            // left is a salt that does not fit in the key with the digest.
            .map_err(|_| bad("OpenSSL does not sign so: the salt may be too long for the key"))?;
        Ok(signature)
    }

    /// Whether this is the signature of a digest. What OpenSSL cannot read
    /// as a signature is a wrong one.
    pub(crate) fn verify(
        &self,
        key: &PKeyRef<Public>,
        digest: &[u8],
        signature: &[u8],
    ) -> Result<bool, BackendError> {
        // The mask nobody said is that of the data or, by the default of
        // KMIP (2.1, table 59), of SHA-1.
        let masks: &[Hash] = match &self.scheme {
            Scheme::Pss { mask: None, .. } => &[self.hash, HASHES[0]],
            Scheme::Pss {
                mask: Some(mask), ..
            } => std::slice::from_ref(mask),
            _ => std::slice::from_ref(&self.hash),
        };
        for mask in masks {
            let mut ctx = PkeyCtx::new(key).map_err(failed)?;
            ctx.verify_init().map_err(failed)?;
            self.set(&mut ctx, *mask).map_err(failed)?;
            if ctx.verify(digest, signature).unwrap_or(false) {
                return Ok(true);
            }
        }
        Ok(false)
    }
}
