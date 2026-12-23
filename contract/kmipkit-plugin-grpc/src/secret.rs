//! The message `Secret`, written by hand.

use std::hash::{Hash, Hasher};

use kmipkit_plugin::kmipkit;
use prost::bytes::{Buf, BufMut};
use prost::encoding::{self, DecodeContext, WireType};
use prost::{DecodeError, Message};

/// The message `Secret`: bytes that are never shown.
///
/// It is the one message that `prost` does not write, because what `prost`
/// writes for bytes shows them in `Debug`, leaves them in memory when it is
/// dropped, and may copy them once more while it reads. This one holds a
/// [`kmipkit::Secret`]: erased when dropped, never shown, and compared in
/// constant time. Every message with something to hide has it as a field.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Secret(pub kmipkit::Secret<Vec<u8>>);

/// `prost` asks for it in the messages that have a secret. The length is
/// enough to agree with `==`, and says nothing of the bytes.
impl Hash for Secret {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.0.len().hash(state);
    }
}

/// The number of the field `value`.
const VALUE: u32 = 1;

impl Message for Secret {
    fn encode_raw(&self, buf: &mut impl BufMut) {
        if !self.0.is_empty() {
            encoding::encode_key(VALUE, WireType::LengthDelimited, buf);
            encoding::encode_varint(self.0.len() as u64, buf);
            buf.put_slice(&self.0);
        }
    }

    fn encoded_len(&self) -> usize {
        match self.0.len() {
            0 => 0,
            bytes => encoding::key_len(VALUE) + encoding::encoded_len_varint(bytes as u64) + bytes,
        }
    }

    fn merge_field(
        &mut self,
        tag: u32,
        wire_type: WireType,
        buf: &mut impl Buf,
        ctx: DecodeContext,
    ) -> Result<(), DecodeError> {
        if tag != VALUE {
            return encoding::skip_field(wire_type, tag, buf, ctx);
        }
        encoding::check_wire_type(WireType::LengthDelimited, wire_type)?;
        let length = encoding::decode_varint(buf)?;
        // Before anything is reserved for it.
        let length = usize::try_from(length)
            .ok()
            .filter(|length| *length <= buf.remaining())
            .ok_or_else(too_short)?;
        // At its final size: a buffer that grows leaves a copy behind.
        let mut value = Vec::with_capacity(length);
        value.put(buf.take(length));
        self.0 = value.into();
        Ok(())
    }

    fn clear(&mut self) {
        self.0 = kmipkit::Secret::default();
    }
}

/// `prost` keeps its own way of making this error to itself, and has no
/// other for a message written by hand.
#[allow(deprecated)]
fn too_short() -> DecodeError {
    DecodeError::new("the message ends before its bytes do")
}
