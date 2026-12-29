use crate::ChunkOffset;
use crate::binxml::name::{BinXmlName, BinXmlNameLink};
use crate::err::DeserializationResult;
use crate::evtx_parser::EVTX_CHUNK_SIZE;

use hashbrown::HashMap;
use log::trace;
use std::borrow::BorrowMut;
use std::io::{Cursor, Seek, SeekFrom};

#[derive(Debug)]
pub struct StringCache(HashMap<ChunkOffset, BinXmlName>);

impl StringCache {
    pub fn populate(data: &[u8], offsets: &[ChunkOffset]) -> DeserializationResult<Self> {
        let mut cache = HashMap::new();
        let mut cursor = Cursor::new(data);
        let cursor_ref = cursor.borrow_mut();

        for &offset in offsets.iter().filter(|&&offset| offset > 0) {
            try_seek!(cursor_ref, offset, "first xml string")?;

            loop {
                let string_position = cursor_ref.position() as ChunkOffset;
                // A final short chunk can end inside a linked name. Keep the previous
                // names and try the other buckets rather than losing all complete records.
                let entry = BinXmlNameLink::from_stream(cursor_ref)
                    .and_then(|link| BinXmlName::from_stream(cursor_ref).map(|name| (link, name)));
                let (link, name) = match entry {
                    Err(err) if data.len() < EVTX_CHUNK_SIZE => {
                        trace!("Incomplete string chain at {string_position}: {err}");
                        break;
                    }
                    entry => entry?,
                };

                cache.insert(string_position, name);

                trace!("\tNext string will be at {:?}", link.next_string);

                match link.next_string {
                    Some(offset) => {
                        try_seek!(cursor_ref, offset, "next xml string")?;
                    }
                    None => break,
                }
            }
        }

        Ok(StringCache(cache))
    }

    pub fn get_cached_string(&self, offset: ChunkOffset) -> Option<&BinXmlName> {
        self.0.get(&offset)
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }
}
