// Recursive length prefix encoding, with a decoder that accepts only the one
// canonical encoding of each value.

use u256::U256;

/// Why some bytes aren't the RLP encoding of what was expected.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum RlpError {
    /// The input ends before the value does.
    TooShort,
    /// A shorter encoding of the same value exists.
    NotCanonical,
    /// A list in place of bytes, or bytes in place of a list.
    WrongKind,
    /// A number or a fixed-size value of the wrong length.
    WrongLength,
    /// Something follows the last expected value.
    TrailingBytes,
}

// Encoding. Each function appends to `out`.

#[rustfmt::skip]
#[cfg(not(cargo_build))]
mod frame;
#[cfg(cargo_build)]
mod frame {
    include!(concat!(env!("OUT_DIR"), "/frame.rs"));
}
#[rustfmt::skip]
#[cfg(not(cargo_build))]
mod model;

pub use frame::{Parts, first, put_bytes, put_list};

enum Head {
    Short,
    Invalid,
    Item(bool, usize, usize),
}

/// A number, as its big-endian bytes without leading zeros.
pub fn put_number(out: &mut Vec<u8>, bytes: &[u8]) {
    let mut skip = 0;
    while skip < bytes.len() && bytes[skip] == 0 {
        skip += 1;
    }
    put_bytes(out, &bytes[skip..]);
}

pub fn put_u64(out: &mut Vec<u8>, value: u64) {
    put_number(out, &value.to_be_bytes());
}

pub fn put_u256(out: &mut Vec<u8>, value: &U256) {
    put_number(out, &value.to_be_bytes());
}

/// How long what `put_bytes` adds is.
pub fn size_of_bytes(bytes: &[u8]) -> usize {
    if bytes.len() == 1 && bytes[0] < 0x80 {
        return 1;
    }
    size_of_list(bytes.len())
}

/// How long a list is whose elements have so many bytes.
pub fn size_of_list(size: usize) -> usize {
    let mut whole = size.saturating_add(1);
    if size >= 56 {
        // The length of the length comes first, and then the length.
        whole = whole.saturating_add(size.ilog2() as usize / 8 + 1);
    }
    whole
}

/// The start of a list, before the encodings of its elements, which have so many bytes.
pub fn start_list(out: &mut Vec<u8>, size: usize) {
    frame::put_header(out, true, size);
}

// Decoding.

/// The elements of a list that haven't been read yet.
#[derive(Clone, Copy)]
pub struct Reader<'a> {
    rest: &'a [u8],
}

/// One value: whether it is a list, what it holds, and all of its bytes.
struct Value<'a> {
    is_list: bool,
    payload: &'a [u8],
    whole: &'a [u8],
}

impl<'a> Reader<'a> {
    /// Reads `bytes` as the payload of a list.
    pub fn new(bytes: &'a [u8]) -> Reader<'a> {
        Reader { rest: bytes }
    }

    /// Reads `bytes`, which must be one whole list.
    pub fn of_list(bytes: &'a [u8]) -> Result<Reader<'a>, RlpError> {
        let mut outer = Reader { rest: bytes };
        let inner = outer.list()?;
        outer.finish()?;
        Ok(inner)
    }

    pub fn is_empty(&self) -> bool {
        self.rest.is_empty()
    }

    /// Checks that nothing is left.
    pub fn finish(&self) -> Result<(), RlpError> {
        if self.rest.is_empty() {
            Ok(())
        } else {
            Err(RlpError::TrailingBytes)
        }
    }

    /// The bytes that haven't been read yet.
    pub fn rest(&self) -> &'a [u8] {
        self.rest
    }

    /// Whether the next value is a list.
    pub fn next_is_list(&self) -> bool {
        !self.rest.is_empty() && self.rest[0] >= 0xc0
    }

    fn value(&mut self) -> Result<Value<'a>, RlpError> {
        let rest = self.rest;
        let (is_list, start, length) = match frame::head(rest) {
            Head::Short => return Err(RlpError::TooShort),
            Head::Invalid => return Err(RlpError::NotCanonical),
            Head::Item(list, start, size) => (list, start, size),
        };
        let payload = &rest[start..start + length];
        self.rest = &rest[start + length..];
        Ok(Value {
            is_list,
            payload,
            whole: &rest[..start + length],
        })
    }

    pub fn bytes(&mut self) -> Result<&'a [u8], RlpError> {
        let value = self.value()?;
        if value.is_list {
            return Err(RlpError::WrongKind);
        }
        Ok(value.payload)
    }

    pub fn list(&mut self) -> Result<Reader<'a>, RlpError> {
        let value = self.value()?;
        if !value.is_list {
            return Err(RlpError::WrongKind);
        }
        Ok(Reader {
            rest: value.payload,
        })
    }

    /// The whole encoding of the next value, with its header.
    pub fn raw(&mut self) -> Result<&'a [u8], RlpError> {
        Ok(self.value()?.whole)
    }

    pub fn u256(&mut self) -> Result<U256, RlpError> {
        let bytes = self.bytes()?;
        if bytes.len() > 32 {
            return Err(RlpError::WrongLength);
        }
        if !bytes.is_empty() && bytes[0] == 0 {
            return Err(RlpError::NotCanonical);
        }
        Ok(U256::from_be_slice(bytes))
    }

    pub fn u64(&mut self) -> Result<u64, RlpError> {
        match self.u256()?.to_u64() {
            Some(value) => Ok(value),
            None => Err(RlpError::WrongLength),
        }
    }

    pub fn hash(&mut self) -> Result<[u8; 32], RlpError> {
        let bytes = self.bytes()?;
        if bytes.len() != 32 {
            return Err(RlpError::WrongLength);
        }
        let mut out = [0u8; 32];
        out.copy_from_slice(bytes);
        Ok(out)
    }

    pub fn address(&mut self) -> Result<[u8; 20], RlpError> {
        match self.optional_address()? {
            Some(address) => Ok(address),
            None => Err(RlpError::WrongLength),
        }
    }

    /// An address, or nothing, which is how a transaction that creates a
    /// contract gives its recipient.
    pub fn optional_address(&mut self) -> Result<Option<[u8; 20]>, RlpError> {
        let bytes = self.bytes()?;
        if bytes.is_empty() {
            return Ok(None);
        }
        if bytes.len() != 20 {
            return Err(RlpError::WrongLength);
        }
        let mut out = [0u8; 20];
        out.copy_from_slice(bytes);
        Ok(Some(out))
    }
}

#[cfg(test)]
mod tests;
