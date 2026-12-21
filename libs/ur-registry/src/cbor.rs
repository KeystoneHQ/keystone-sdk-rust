use minicbor::data::{Int, Type};
use minicbor::decode::Error;
use minicbor::Decoder;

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
    let entries = d.map()?;
    let mut index = 0;
    while has_next(d, entries, index)? {
        let key = d.int()?;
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
    Ok(())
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

pub(crate) fn cbor_type(data_type: Type) -> Type {
    match data_type {
        Type::U8
        | Type::U16
        | Type::U32
        | Type::U64
        | Type::I8
        | Type::I16
        | Type::I32
        | Type::I64
        | Type::Int => Type::Int,
        _ => data_type,
    }
}
