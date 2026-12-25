//! Keys as PKCS#11 has them and as the contract does: references, templates,
//! and what is read of an object.

use cryptoki::error::Error;
use cryptoki::mechanism::MechanismType;
use cryptoki::object::{Attribute, AttributeType, KeyType, ObjectClass, ObjectHandle};
use cryptoki::session::Session;
use cryptoki::types::Ulong;
use kmipkit_plugin::kmipkit::protocol::Enumerated;
use kmipkit_plugin::kmipkit::protocol::attributes::Attribute as Kmip;
use kmipkit_plugin::kmipkit::spec::{
    CryptographicAlgorithm as A, CryptographicUsageMask, Mask, RecommendedCurve,
};
use kmipkit_plugin::{BackendError, ErrorKind, KeyClass, KeyFacts, KeyRef, KeySpec, ObjectId};
use kmipkit_plugin_common::signature::{CURVES, spec_of};
use openssl::bn::{BigNum, BigNumContext, BigNumRef};
use openssl::ec::{EcGroup, EcKey, EcPoint};
use openssl::error::ErrorStack;
use openssl::nid::Nid;
use openssl::pkey::{PKey, Private, Public};
use openssl::rsa::Rsa;
use zeroize::Zeroize;

use crate::able::{MACS, RSA_TAKEN, mac_key_bytes};
use crate::failure::{bad, error, read, unsupported};

/// The version of the format of a reference: its first byte.
const REFERENCE: u8 = 1;

/// What an object of the token is. The number is in its references, for
/// ever.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Kind {
    Aes = 1,
    Des3 = 2,
    /// The key of a MAC.
    Secret = 3,
    Rsa = 4,
    Ec = 5,
}

impl Kind {
    const ALL: [Kind; 5] = [Kind::Aes, Kind::Des3, Kind::Secret, Kind::Rsa, Kind::Ec];

    /// Of a key the plugin may be asked for, or it does not know it.
    pub(crate) fn of(spec: &KeySpec) -> Option<Kind> {
        let algorithm = spec.algorithm.and_then(Enumerated::known)?;
        let bits = spec.length_bits;
        let known = match (spec.class, algorithm) {
            (KeyClass::Symmetric, A::Aes) => [128, 192, 256].contains(&bits).then_some(Kind::Aes),
            (KeyClass::Symmetric, A::TripleDes) => (bits == 168).then_some(Kind::Des3),
            (KeyClass::Symmetric, mac) => mac_key_bytes(mac, bits).map(|_| Kind::Secret),
            (KeyClass::Private, A::Rsa) => RSA_TAKEN.contains(&bits).then_some(Kind::Rsa),
            (KeyClass::Private, A::Ec) => {
                let known = CURVES
                    .iter()
                    .any(|(curve, _, size)| spec.curve == Some((*curve).into()) && *size == bits);
                return known.then_some(Kind::Ec);
            }
            _ => None,
        };
        known.filter(|_| spec.curve.is_none())
    }

    pub(crate) fn class(self) -> ObjectClass {
        match self {
            Kind::Aes | Kind::Des3 | Kind::Secret => ObjectClass::SECRET_KEY,
            Kind::Rsa | Kind::Ec => ObjectClass::PRIVATE_KEY,
        }
    }

    fn key_type(self) -> KeyType {
        match self {
            Kind::Aes => KeyType::AES,
            Kind::Des3 => KeyType::DES3,
            Kind::Secret => KeyType::GENERIC_SECRET,
            Kind::Rsa => KeyType::RSA,
            Kind::Ec => KeyType::EC,
        }
    }
}

// --- References ---------------------------------------------------------------

/// What a reference says: which object, and what never changes of it. No
/// slot and no handle, which do.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Reference {
    pub(crate) kind: Kind,
    pub(crate) bits: u16,
    /// The `CKA_ID`.
    pub(crate) id: Vec<u8>,
}

impl Reference {
    pub(crate) fn write(&self, serial: &str) -> KeyRef {
        let mut bytes = vec![REFERENCE, self.kind as u8];
        bytes.extend(self.bits.to_be_bytes());
        // The serial number of a token has at most 16 bytes.
        bytes.push(serial.len() as u8);
        bytes.extend(serial.as_bytes());
        bytes.extend(&self.id);
        KeyRef(bytes)
    }

    pub(crate) fn read(key: &KeyRef, serial: &str) -> Result<Reference, BackendError> {
        let not_found = |why: &str| error(ErrorKind::KeyNotFound, why);
        let [REFERENCE, kind, high, low, length, rest @ ..] = key.0.as_slice() else {
            return Err(not_found("the reference is not one of this plugin"));
        };
        let kind = Kind::ALL.into_iter().find(|known| *known as u8 == *kind);
        let kind = kind.ok_or_else(|| not_found("the reference is not one of this plugin"))?;
        let (token, id) = rest
            .split_at_checked(usize::from(*length))
            .filter(|(_, id)| !id.is_empty())
            .ok_or_else(|| not_found("the reference is cut short"))?;
        if token != serial.as_bytes() {
            return Err(not_found("the reference is of a key in another token"));
        }
        Ok(Reference {
            kind,
            bits: u16::from_be_bytes([*high, *low]),
            id: id.to_vec(),
        })
    }

    /// What the key is, if it signs.
    pub(crate) fn signs(&self) -> Option<KeySpec> {
        let algorithm = match self.kind {
            Kind::Rsa => A::Rsa,
            Kind::Ec => A::Ec,
            _ => return None,
        };
        let bits = self.bits.into();
        let mut spec = KeySpec::new(KeyClass::Private, Some(algorithm.into()), bits);
        spec.curve = self.curve().map(Enumerated::Known);
        Some(spec)
    }

    /// The curve of a key on one.
    fn curve(&self) -> Option<RecommendedCurve> {
        let of = |(_, _, bits): &&(RecommendedCurve, Nid, u32)| {
            self.kind == Kind::Ec && *bits == u32::from(self.bits)
        };
        CURVES.iter().find(of).map(|(curve, ..)| *curve)
    }

    /// The search of this object. Its label is that of the object of the
    /// server it was made for.
    pub(crate) fn search(&self, id: &ObjectId) -> Vec<Attribute> {
        let mut search = self.search_any();
        search.push(Attribute::Label(id.0.clone().into_bytes()));
        search
    }

    /// The same, whatever its label is.
    pub(crate) fn search_any(&self) -> Vec<Attribute> {
        vec![
            Attribute::Class(self.kind.class()),
            Attribute::Token(true),
            Attribute::KeyType(self.kind.key_type()),
            Attribute::Id(self.id.clone()),
        ]
    }

    /// The search of the public object of a pair.
    pub(crate) fn search_public(&self, id: &ObjectId) -> Vec<Attribute> {
        let mut search = self.search(id);
        search[0] = Attribute::Class(ObjectClass::PUBLIC_KEY);
        search
    }
}

// --- What a key may be used for -----------------------------------------------

/// A use of KMIP, and the attribute of PKCS#11 that says it.
type Use = (CryptographicUsageMask, fn(bool) -> Attribute);

/// The uses PKCS#11 has an attribute for. A symmetric key makes MACs with
/// what PKCS#11 calls to sign and to verify.
fn uses(class: ObjectClass) -> &'static [Use] {
    use CryptographicUsageMask as M;
    if class == ObjectClass::PRIVATE_KEY {
        &[
            (M::SIGN, Attribute::Sign),
            (M::DECRYPT, Attribute::Decrypt),
            (M::UNWRAP_KEY, Attribute::Unwrap),
            (M::DERIVE_KEY, Attribute::Derive),
        ]
    } else {
        &[
            (M::ENCRYPT, Attribute::Encrypt),
            (M::DECRYPT, Attribute::Decrypt),
            (M::WRAP_KEY, Attribute::Wrap),
            (M::UNWRAP_KEY, Attribute::Unwrap),
            (M::MAC_GENERATE, Attribute::Sign),
            (M::MAC_VERIFY, Attribute::Verify),
            (M::DERIVE_KEY, Attribute::Derive),
        ]
    }
}

/// Every attribute that says this usage mask. A use PKCS#11 has no attribute
/// for is refused: the token could not hold the key to it.
pub(crate) fn usage_template(
    class: ObjectClass,
    mask: CryptographicUsageMask,
) -> Result<Vec<Attribute>, BackendError> {
    let uses = uses(class);
    let known = uses.iter().fold(0, |bits, (use_, _)| bits | use_.bits());
    if mask.bits() & !known != 0 {
        return Err(unsupported(format!(
            "PKCS#11 has no attribute for the uses {:#x} of a key of this class",
            mask.bits() & !known
        )));
    }
    let said = |(use_, attribute): &Use| attribute(mask.contains(*use_));
    Ok(uses.iter().map(said).collect())
}

fn usage_of(class: ObjectClass, attributes: &[Attribute]) -> CryptographicUsageMask {
    let bits = uses(class)
        .iter()
        .filter(|(_, attribute)| attributes.contains(&attribute(true)))
        .fold(0, |bits, (use_, _)| bits | use_.bits());
    CryptographicUsageMask::from_bits(bits)
}

// --- Templates ----------------------------------------------------------------

/// The attributes of a new object. Material is erased with it.
pub(crate) struct Template(pub(crate) Vec<Attribute>);

impl Drop for Template {
    fn drop(&mut self) {
        for attribute in &mut self.0 {
            match attribute {
                Attribute::Value(secret)
                | Attribute::PrivateExponent(secret)
                | Attribute::Prime1(secret)
                | Attribute::Prime2(secret)
                | Attribute::Exponent1(secret)
                | Attribute::Exponent2(secret)
                | Attribute::Coefficient(secret) => secret.zeroize(),
                _ => {}
            }
        }
    }
}

/// What a new key of the token is, made there or brought: it stays there
/// for ever, whatever the request says of leaving, and it is used for what
/// the mask says.
pub(crate) fn staying(
    kind: Kind,
    spec: &KeySpec,
    id: &ObjectId,
    cka_id: &[u8],
    usage: CryptographicUsageMask,
) -> Result<Vec<Attribute>, BackendError> {
    let mut template = vec![
        Attribute::Token(true),
        Attribute::Private(true),
        Attribute::Sensitive(true),
        Attribute::Extractable(false),
        Attribute::Label(id.0.clone().into_bytes()),
        Attribute::Id(cka_id.to_vec()),
    ];
    template.extend(usage_template(kind.class(), usage)?);
    if kind == Kind::Secret {
        // The token holds the key to its one MAC, and says which it is.
        let mac = MACS
            .iter()
            .find(|(mac, ..)| spec.algorithm == Some((*mac).into()))
            .ok_or_else(|| unsupported("the plugin does not know this MAC"))?;
        template.push(Attribute::AllowedMechanisms(vec![mac.1]));
    }
    if kind.class() == ObjectClass::PRIVATE_KEY {
        template.push(Attribute::SignRecover(false));
    }
    Ok(template)
}

/// The public object of a pair: a token needs it to say the point of a
/// curve. Nothing verifies with it.
pub(crate) fn public(id: &ObjectId, cka_id: &[u8]) -> Vec<Attribute> {
    vec![
        Attribute::Token(true),
        Attribute::Private(false),
        Attribute::Label(id.0.clone().into_bytes()),
        Attribute::Id(cka_id.to_vec()),
        Attribute::Verify(true),
        Attribute::Encrypt(false),
        Attribute::Wrap(false),
        Attribute::VerifyRecover(false),
    ]
}

/// What the public object of a new pair says, for the token to make it.
pub(crate) fn pair_of(spec: &KeySpec) -> Result<Vec<Attribute>, BackendError> {
    match spec.curve {
        None => {
            let bits = Ulong::try_from(spec.length_bits as usize).map_err(read)?;
            Ok(vec![
                Attribute::ModulusBits(bits),
                Attribute::PublicExponent(vec![1, 0, 1]),
            ])
        }
        Some(curve) => {
            let known = CURVES.iter().find(|(known, ..)| curve == *known);
            let (_, nid, _) = known.ok_or_else(|| unsupported("the plugin has no such curve"))?;
            Ok(vec![Attribute::EcParams(oid(*nid).to_vec())])
        }
    }
}

/// The name of a curve in PKCS#11: the DER of its object identifier (SEC 2,
/// and RFC 5480, section 2.1.1.1).
fn oid(curve: Nid) -> &'static [u8] {
    match curve {
        Nid::X9_62_PRIME256V1 => &[6, 8, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 3, 1, 7],
        Nid::SECP384R1 => &[6, 5, 0x2B, 0x81, 4, 0, 0x22],
        Nid::SECP521R1 => &[6, 5, 0x2B, 0x81, 4, 0, 0x23],
        _ => &[],
    }
}

/// A symmetric key that is brought, whose size was looked at.
pub(crate) fn secret_material(kind: Kind, bytes: &[u8]) -> Template {
    Template(vec![
        Attribute::Class(kind.class()),
        Attribute::KeyType(kind.key_type()),
        Attribute::Value(bytes.to_vec()),
    ])
}

/// A private key that is brought, as its PKCS#8: the material of its
/// private object, and what its public one says.
pub(crate) fn private_material(
    pkcs8: &[u8],
    spec: &KeySpec,
) -> Result<(Template, Vec<Attribute>), BackendError> {
    let key = PKey::private_key_from_pkcs8(pkcs8)
        .ok()
        .filter(|key| spec_of(key).as_ref() == Some(spec))
        .ok_or_else(|| bad("the material is not what the request says"))?;
    parts(&key).map_err(|_| error(ErrorKind::Internal, "OpenSSL failed with a key"))
}

fn parts(key: &PKey<Private>) -> Result<(Template, Vec<Attribute>), ErrorStack> {
    // Made whole before the secrets are written in it: a `Vec` that grows
    // leaves copies behind.
    let mut private = Template(Vec::with_capacity(16));
    let public = if let Ok(rsa) = key.rsa() {
        let (n, e) = (rsa.n().to_vec(), rsa.e().to_vec());
        private.0.extend([
            Attribute::Class(ObjectClass::PRIVATE_KEY),
            Attribute::KeyType(KeyType::RSA),
            Attribute::Modulus(n.clone()),
            Attribute::PublicExponent(e.clone()),
            Attribute::PrivateExponent(rsa.d().to_vec()),
        ]);
        type Part = fn(Vec<u8>) -> Attribute;
        let rest: [(Option<&BigNumRef>, Part); 5] = [
            (rsa.p(), Attribute::Prime1),
            (rsa.q(), Attribute::Prime2),
            (rsa.dmp1(), Attribute::Exponent1),
            (rsa.dmq1(), Attribute::Exponent2),
            (rsa.iqmp(), Attribute::Coefficient),
        ];
        for (part, attribute) in rest {
            private.0.extend(part.map(|part| attribute(part.to_vec())));
        }
        vec![Attribute::Modulus(n), Attribute::PublicExponent(e)]
    } else {
        let ec = key.ec_key()?;
        let group = ec.group();
        let params = oid(group.curve_name().unwrap_or(Nid::UNDEF)).to_vec();
        let bytes = field_bytes(ec.group().degree());
        private.0.extend([
            Attribute::Class(ObjectClass::PRIVATE_KEY),
            Attribute::KeyType(KeyType::EC),
            Attribute::EcParams(params.clone()),
            Attribute::Value(ec.private_key().to_vec_padded(bytes as i32)?),
        ]);
        let form = openssl::ec::PointConversionForm::UNCOMPRESSED;
        let mut numbers = BigNumContext::new()?;
        let point = ec.public_key().to_bytes(group, form, &mut numbers)?;
        vec![
            Attribute::EcParams(params),
            Attribute::EcPoint(octet_string(&point)),
        ]
    };
    let kind = match key.rsa() {
        Ok(_) => KeyType::RSA,
        Err(_) => KeyType::EC,
    };
    let mut said = vec![
        Attribute::Class(ObjectClass::PUBLIC_KEY),
        Attribute::KeyType(kind),
    ];
    said.extend(public);
    Ok((private, said))
}

/// The bytes of a number of the field of a curve of these bits.
pub(crate) fn field_bytes(bits: u32) -> usize {
    bits.div_ceil(8) as usize
}

/// A DER OCTET STRING of at most 255 bytes, which every point fits in.
fn octet_string(bytes: &[u8]) -> Vec<u8> {
    let mut der = vec![4];
    if bytes.len() > 0x7F {
        der.push(0x81);
    }
    der.push(bytes.len() as u8);
    der.extend(bytes);
    der
}

// --- What an object is --------------------------------------------------------

/// A key of the token, as the contract sees it.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Seen {
    pub(crate) reference: Reference,
    pub(crate) label: Option<ObjectId>,
    pub(crate) facts: KeyFacts,
}

/// Reads a key. `None`: one the plugin cannot refer to or does not know,
/// that another program put in the token.
pub(crate) fn see(session: &Session, handle: ObjectHandle) -> Result<Option<Seen>, BackendError> {
    use AttributeType as T;
    let asked = |wanted: &[T]| session.get_attributes(handle, wanted);
    let read_all = asked(&[
        T::Class,
        T::KeyType,
        T::Id,
        T::Label,
        T::Sensitive,
        T::Extractable,
        T::ValueLen,
        T::Modulus,
        T::PublicExponent,
        T::EcParams,
        T::Encrypt,
        T::Decrypt,
        T::Wrap,
        T::Unwrap,
        T::Sign,
        T::Verify,
        T::Derive,
    ]);
    let Some(mut attributes) = known(read_all)? else {
        return Ok(None);
    };
    if attributes.contains(&Attribute::KeyType(KeyType::GENERIC_SECRET)) {
        // Apart, because a mechanism of a vendor in it does not read.
        let allowed = known(asked(&[T::AllowedMechanisms]))?;
        attributes.extend(allowed.unwrap_or_default());
    }
    // The point of a curve is in the public object, and so is the exponent
    // of RSA in a token that does not say it of the private key.
    let private = attributes.contains(&Attribute::Class(ObjectClass::PRIVATE_KEY));
    let exponent = |it: &Attribute| matches!(it, Attribute::PublicExponent(e) if !e.is_empty());
    if private && !attributes.iter().any(exponent) {
        let same = |it: &&Attribute| matches!(it, Attribute::Id(_) | Attribute::Label(_));
        let mut search = vec![
            Attribute::Class(ObjectClass::PUBLIC_KEY),
            Attribute::Token(true),
        ];
        search.extend(attributes.iter().filter(same).cloned());
        if let [public] = session.find_objects(&search).map_err(read)?.as_slice() {
            let said = session.get_attributes(*public, &[T::EcPoint, T::PublicExponent]);
            attributes.extend(said.map_err(read)?);
        }
    }
    Ok(seen(&attributes))
}

/// What is left of a pair whose private object is gone: its public object,
/// read as the key it was of. Its reference is the one the pair had, so
/// `destroy_key` takes it away.
pub(crate) fn left(session: &Session, public: ObjectHandle) -> Result<Option<Seen>, BackendError> {
    use AttributeType as T;
    let asked = [
        T::KeyType,
        T::Id,
        T::Label,
        T::Modulus,
        T::PublicExponent,
        T::EcParams,
        T::EcPoint,
    ];
    let Some(mut attributes) = known(session.get_attributes(public, &asked))? else {
        return Ok(None);
    };
    attributes.push(Attribute::Class(ObjectClass::PRIVATE_KEY));
    Ok(seen(&attributes))
}

/// Attributes that were read. `None`: one has a value the crate has no name
/// for, such as a type of key of a vendor.
fn known(read_: Result<Vec<Attribute>, Error>) -> Result<Option<Vec<Attribute>>, BackendError> {
    match read_ {
        Ok(attributes) => Ok(Some(attributes)),
        Err(failed @ Error::Pkcs11(..)) => Err(read(failed)),
        Err(_) => Ok(None),
    }
}

fn seen(attributes: &[Attribute]) -> Option<Seen> {
    let (mut id, mut label, mut class, mut key_type) = (None, None, None, None);
    let (mut bytes, mut mac) = (None, None);
    let (mut sensitive, mut extractable) = (false, true);
    let (mut modulus, mut exponent, mut params, mut point) = (None, None, None, None);
    for attribute in attributes {
        match attribute {
            Attribute::Id(value) if !value.is_empty() => id = Some(value.clone()),
            // A label that is not text is not an identifier of the server.
            Attribute::Label(value) if !value.is_empty() => {
                label = String::from_utf8(value.clone()).ok().map(ObjectId);
            }
            Attribute::Class(value) => class = Some(*value),
            Attribute::KeyType(value) => key_type = Some(*value),
            Attribute::ValueLen(value) => bytes = u32::try_from(usize::from(*value)).ok(),
            Attribute::AllowedMechanisms(allowed) => mac = mac_of(allowed),
            Attribute::Sensitive(value) => sensitive = *value,
            Attribute::Extractable(value) => extractable = *value,
            Attribute::Modulus(value) if !value.is_empty() => modulus = Some(value),
            Attribute::PublicExponent(value) if !value.is_empty() => exponent = Some(value),
            Attribute::EcParams(value) => params = Some(value),
            Attribute::EcPoint(value) => point = Some(value),
            _ => {}
        }
    }
    let kind = Kind::ALL
        .into_iter()
        .find(|kind| Some(kind.class()) == class && Some(kind.key_type()) == key_type)?;
    let symmetric =
        |algorithm: A, bits| KeySpec::new(KeyClass::Symmetric, Some(algorithm.into()), bits);
    let (spec, public_key) = match kind {
        Kind::Aes => (symmetric(A::Aes, bytes?.checked_mul(8)?), None),
        Kind::Des3 => (symmetric(A::TripleDes, 168), None),
        Kind::Secret => (symmetric(mac?, bytes?.checked_mul(8)?), None),
        Kind::Rsa => {
            let n = BigNum::from_slice(modulus?).ok()?;
            let bits = u32::try_from(n.num_bits()).ok()?;
            let spec = KeySpec::new(KeyClass::Private, Some(A::Rsa.into()), bits);
            (spec, exponent.and_then(|e| rsa_public(n, e).ok()))
        }
        Kind::Ec => {
            let known = |(_, nid, _): &&(_, Nid, _)| Some(oid(*nid)) == params.map(Vec::as_slice);
            let (curve, nid, bits) = CURVES.iter().find(known)?;
            let mut spec = KeySpec::new(KeyClass::Private, Some(A::Ec.into()), *bits);
            spec.curve = Some((*curve).into());
            (spec, point.and_then(|point| ec_public(*nid, *bits, point)))
        }
    };
    let id = id?;
    let bits = u16::try_from(spec.length_bits).ok()?;
    // Its material is given to who asks PKCS#11 for it unless both say no.
    // The plugin has no call that asks.
    let mut facts = KeyFacts::new(spec, extractable || !sensitive);
    facts.public_key = public_key;
    facts.backend_id = Some(format!("CKA_ID {}", hex(&id)));
    let class = kind.class();
    facts.kept = vec![Kmip::CryptographicUsageMask(usage_of(class, attributes))];
    Some(Seen {
        reference: Reference { kind, bits, id },
        label,
        facts,
    })
}

/// The MAC of a key that is for one alone.
fn mac_of(allowed: &[MechanismType]) -> Option<A> {
    let [one] = allowed else { return None };
    let known = MACS.iter().find(|(_, mechanism, _)| mechanism == one)?;
    Some(known.0)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn rsa_public(n: BigNum, e: &[u8]) -> Result<Vec<u8>, ErrorStack> {
    let rsa = Rsa::from_public_components(n, BigNum::from_slice(e)?)?;
    PKey::from_rsa(rsa)?.public_key_to_der()
}

/// The public key of a point. `CKA_EC_POINT` is a DER OCTET STRING with the
/// point in it (PKCS#11 2.40, "Elliptic curve public key objects"), and
/// there are tokens that give the point alone. The point is as ANSI X9.62
/// writes it: its two numbers, or one and the sign of the other.
fn ec_public(curve: Nid, bits: u32, point: &[u8]) -> Option<Vec<u8>> {
    let field = field_bytes(bits);
    let point = [1 + 2 * field, 1 + field].into_iter().find_map(|whole| {
        if point.len() == whole {
            return Some(point);
        }
        let inside = point.get(point.len().checked_sub(whole)?..)?;
        (octet_string(inside) == point).then_some(inside)
    })?;
    let read = || -> Result<Vec<u8>, ErrorStack> {
        let group = EcGroup::from_curve_name(curve)?;
        let mut numbers = BigNumContext::new()?;
        let point = EcPoint::from_bytes(&group, point, &mut numbers)?;
        let key: EcKey<Public> = EcKey::from_public_key(&group, &point)?;
        key.check_key()?;
        PKey::from_ec_key(key)?.public_key_to_der()
    };
    read().ok()
}

/// Whether the token made what it was asked: a key that stays there. It is
/// read, and not assumed.
///
/// `made`: the token made the key, so it never was anywhere else, and the
/// token says so.
pub(crate) fn stays(
    session: &Session,
    handle: ObjectHandle,
    made: bool,
) -> Result<bool, BackendError> {
    use AttributeType as T;
    let mut wanted = vec![
        Attribute::Token(true),
        Attribute::Private(true),
        Attribute::Sensitive(true),
        Attribute::Extractable(false),
    ];
    let mut asked = vec![T::Token, T::Private, T::Sensitive, T::Extractable];
    if made {
        wanted.extend([
            Attribute::AlwaysSensitive(true),
            Attribute::NeverExtractable(true),
        ]);
        asked.extend([T::AlwaysSensitive, T::NeverExtractable]);
    }
    let said = session.get_attributes(handle, &asked).map_err(read)?;
    Ok(wanted.iter().all(|attribute| said.contains(attribute)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_reference_goes_and_comes_and_another_is_not_a_key() {
        let reference = Reference {
            kind: Kind::Ec,
            bits: 521,
            id: vec![1, 2, 3],
        };
        let key = reference.write("0042");
        assert_eq!(key.0, b"\x01\x05\x02\x09\x040042\x01\x02\x03");
        assert_eq!(Reference::read(&key, "0042").unwrap(), reference);
        assert_eq!(reference.curve(), Some(RecommendedCurve::P521));
        for (bytes, token) in [
            (&key.0[..], "0043"),
            (&key.0[..9], "0042"),
            (&key.0[..4], "0042"),
            (&[], "0042"),
            (b"\x02\x05\x02\x09\x040042\x01", "0042"),
            (b"\x01\x09\x02\x09\x040042\x01", "0042"),
        ] {
            let refused = Reference::read(&KeyRef(bytes.to_vec()), token).unwrap_err();
            assert_eq!(refused.kind, ErrorKind::KeyNotFound, "{bytes:?}");
        }
    }

    #[test]
    fn a_usage_mask_goes_to_attributes_and_back() {
        use CryptographicUsageMask as M;
        for (class, mask, other) in [
            (
                ObjectClass::SECRET_KEY,
                M::ENCRYPT | M::MAC_VERIFY | M::DERIVE_KEY,
                M::SIGN,
            ),
            (ObjectClass::PRIVATE_KEY, M::SIGN | M::DECRYPT, M::ENCRYPT),
        ] {
            let template = usage_template(class, mask).unwrap();
            assert_eq!(
                template.len(),
                uses(class).len(),
                "each use, or its absence"
            );
            assert_eq!(usage_of(class, &template), mask);
            let refused = usage_template(class, mask | other).unwrap_err();
            assert_eq!(refused.kind, ErrorKind::UnsupportedParameters);
        }
    }

    fn aes(sensitive: bool, extractable: bool) -> Vec<Attribute> {
        vec![
            Attribute::Class(ObjectClass::SECRET_KEY),
            Attribute::Id(vec![0xAB, 0x01]),
            Attribute::Label(b"an-object".to_vec()),
            Attribute::KeyType(KeyType::AES),
            Attribute::ValueLen(Ulong::try_from(32_usize).unwrap()),
            Attribute::Sensitive(sensitive),
            Attribute::Extractable(extractable),
            Attribute::Encrypt(true),
            Attribute::Decrypt(false),
        ]
    }

    #[test]
    fn the_facts_of_a_key_are_read_from_its_attributes() {
        let key = seen(&aes(true, false)).unwrap();
        assert_eq!(key.reference.id, [0xAB, 0x01]);
        assert_eq!(key.label, Some(ObjectId("an-object".to_owned())));
        assert_eq!(key.facts.spec.length_bits, 256);
        assert!(!key.facts.extractable);
        assert!(key.facts.digests.is_empty());
        assert_eq!(key.facts.backend_id.as_deref(), Some("CKA_ID ab01"));
        let mask = Kmip::CryptographicUsageMask(CryptographicUsageMask::ENCRYPT);
        assert_eq!(key.facts.kept, [mask]);
        // One attribute that lets it out is enough for it to be able to.
        for (sensitive, extractable) in [(true, true), (false, false), (false, true)] {
            let key = seen(&aes(sensitive, extractable)).unwrap();
            assert!(key.facts.extractable, "{sensitive} {extractable}");
        }
    }

    #[test]
    fn what_the_plugin_cannot_refer_to_is_not_a_key_of_its_own() {
        let without = |index: usize| {
            let mut attributes = aes(true, false);
            attributes.remove(index);
            seen(&attributes)
        };
        assert!(without(0).is_none());
        assert!(without(1).is_none());
        assert!(without(4).is_none());

        // A key of a MAC that does not say which, or says two.
        let mut secret = aes(true, false);
        secret[3] = Attribute::KeyType(KeyType::GENERIC_SECRET);
        assert!(seen(&secret).is_none());
        let sha256 = MechanismType::SHA256_HMAC;
        let two = vec![sha256, MechanismType::SHA512_HMAC];
        secret.push(Attribute::AllowedMechanisms(two));
        assert!(seen(&secret).is_none());
        secret.push(Attribute::AllowedMechanisms(vec![sha256]));
        let algorithm = seen(&secret).unwrap().facts.spec.algorithm;
        assert_eq!(algorithm, Some(A::HmacSha256.into()));

        // A label that is not text: the key is there, with no identifier.
        let mut not_text = aes(true, false);
        not_text[2] = Attribute::Label(vec![0xFF, 0xFE]);
        assert_eq!(seen(&not_text).unwrap().label, None);
    }

    /// The parts a private key is given to a token in, and what is read of
    /// them, are the same key: for each curve, and with a point that is in
    /// a DER OCTET STRING and one that is not.
    #[test]
    fn a_private_key_is_taken_apart_and_its_public_key_put_together() {
        let mut keys = vec![PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap()];
        for (_, nid, _) in CURVES {
            let group = EcGroup::from_curve_name(nid).unwrap();
            keys.push(PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap());
        }
        for key in keys {
            let spec = spec_of(&key).unwrap();
            let pkcs8 = key.private_key_to_pkcs8().unwrap();
            let (private, public) = private_material(&pkcs8, &spec).unwrap();
            let mut read = private.0.clone();
            read.push(Attribute::Id(vec![1]));
            read.extend(public.iter().skip(2).cloned());
            let facts = seen(&read).unwrap().facts;
            assert_eq!(facts.spec, spec);
            let spki = key.public_key_to_der().unwrap();
            assert_eq!(facts.public_key.as_ref(), Some(&spki));

            for attribute in &mut read {
                if let Attribute::EcPoint(point) = attribute {
                    let start = point.len() - 1 - 2 * field_bytes(spec.length_bits);
                    point.drain(..start);
                    assert_eq!(point[0], 4);
                }
            }
            assert_eq!(seen(&read).unwrap().facts.public_key, Some(spki.clone()));

            // With one number and the sign of the other, alone and in its
            // OCTET STRING.
            if let Ok(ec) = key.ec_key() {
                let mut numbers = BigNumContext::new().unwrap();
                let form = openssl::ec::PointConversionForm::COMPRESSED;
                let point = ec.public_key().to_bytes(ec.group(), form, &mut numbers);
                let point = point.unwrap();
                let nid = ec.group().curve_name().unwrap();
                for point in [point.clone(), octet_string(&point)] {
                    let read = ec_public(nid, spec.length_bits, &point);
                    assert_eq!(read, Some(spki.clone()));
                }
            }

            // Another key than the request says.
            let mut other = spec.clone();
            other.length_bits += 8;
            let refused = private_material(&pkcs8, &other).err().unwrap();
            assert_eq!(refused.kind, ErrorKind::BadParameters);
        }
        let half = ec_public(Nid::X9_62_PRIME256V1, 256, &[4, 65, 4, 1]);
        assert_eq!(half, None);
        let mut off_the_curve = vec![4; 65];
        off_the_curve[1] = 9;
        assert_eq!(ec_public(Nid::X9_62_PRIME256V1, 256, &off_the_curve), None);
    }
}
