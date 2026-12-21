use crate::registry_types::RegistryType;
use minicbor::data::{Int, Tag, Type};
use minicbor::decode::Error;
use minicbor::Decoder;

pub(crate) fn expect_tag(d: &mut Decoder<'_>, expected: RegistryType<'_>) -> Result<(), Error> {
    if d.tag()? != Tag::Unassigned(expected.get_tag()) {
        return Err(Error::message("unexpected registry tag"));
    }
    Ok(())
}

fn has_next(d: &mut Decoder<'_>, len: Option<u64>, index: u64) -> Result<bool, Error> {
    if len == Some(index) {
        return Ok(false);
    }
    if d.datatype()? == Type::Break {
        if len.is_some() {
            return Err(Error::message("unexpected break in definite container"));
        }
        d.skip()?;
        return Ok(false);
    }
    Ok(true)
}

pub(crate) fn cbor_map<'b, F, T>(d: &mut Decoder<'b>, obj: &mut T, mut cb: F) -> Result<(), Error>
where
    F: FnMut(Int, &mut T, &mut Decoder<'b>) -> Result<(), Error>,
{
    decode_map(d, obj, "duplicate registry field", |key, obj, d| {
        cb(Int::from(key), obj, d)
    })?;
    Ok(())
}

// Registry field numbers are u8. Track presence without a heap allocation.
pub(crate) struct MapKeys([u8; 32]);

impl MapKeys {
    fn contains(&self, key: u8) -> bool {
        self.0[usize::from(key / 8)] & (1 << (key % 8)) != 0
    }

    pub(crate) fn require(
        &self,
        key: u8,
        d: &Decoder<'_>,
        message: &'static str,
    ) -> Result<(), Error> {
        if !self.contains(key) {
            return Err(Error::message(message).at(d.position()));
        }
        Ok(())
    }
}

pub(crate) fn decode_map<'b, F, T>(
    d: &mut Decoder<'b>,
    obj: &mut T,
    duplicate_error: &'static str,
    mut cb: F,
) -> Result<MapKeys, Error>
where
    F: FnMut(u8, &mut T, &mut Decoder<'b>) -> Result<(), Error>,
{
    let entries = d.map()?;
    let mut seen = MapKeys([0; 32]);
    let mut index = 0;
    while has_next(d, entries, index)? {
        let key = d.u8()?;
        if seen.contains(key) {
            return Err(Error::message(duplicate_error).at(d.position()));
        }
        seen.0[usize::from(key / 8)] |= 1 << (key % 8);

        if d.datatype()? == Type::Break {
            return Err(Error::message("missing map value"));
        }
        let start = d.position();
        cb(key, obj, d)?;
        // Decoders leave unrecognized fields untouched. Skip their entire value once.
        if d.position() == start {
            d.skip()?;
        }
        index += 1;
    }
    Ok(seen)
}

pub(crate) fn cbor_array<'b, F, T>(d: &mut Decoder<'b>, obj: &mut T, mut cb: F) -> Result<(), Error>
where
    F: FnMut(u64, &mut T, &mut Decoder<'b>) -> Result<(), Error>,
{
    let entries = d.array()?;
    let mut index = 0;
    while has_next(d, entries, index)? {
        let start = d.position();
        cb(index, obj, d)?;
        if d.position() == start {
            return Err(Error::message("expected array element"));
        }
        index += 1;
    }
    Ok(())
}
