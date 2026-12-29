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
            if cache.contains_key(&offset) {
                continue;
            }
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
                        if cache.contains_key(&offset) {
                            trace!("\tStopping cyclic or already-cached string chain at {offset}");
                            break;
                        }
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc;
    use std::time::Duration;

    fn write_string_node(buf: &mut [u8], pos: usize, next: u32) {
        buf[pos..pos + 4].copy_from_slice(&next.to_le_bytes());
        buf[pos + 4..pos + 6].copy_from_slice(&0u16.to_le_bytes()); // hash
        buf[pos + 6..pos + 8].copy_from_slice(&1u16.to_le_bytes()); // 1 UTF-16 char
        buf[pos + 8..pos + 12].copy_from_slice(b"a\0\0\0");
    }

    #[test]
    fn cyclic_string_chain_terminates() {
        let mut buf = vec![0u8; 96];
        write_string_node(&mut buf, 1, 13);
        write_string_node(&mut buf, 13, 1);

        // A self-link and a second bucket sharing the previous tail must also terminate.
        write_string_node(&mut buf, 25, 25);
        write_string_node(&mut buf, 37, 1);

        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let res = StringCache::populate(&buf, &[1, 25, 37, 1]);
            let _ = tx.send(res.map(|c| c.len()));
        });
        let count = rx
            .recv_timeout(Duration::from_secs(5))
            .expect("StringCache::populate looped indefinitely on cyclic next_string")
            .expect("populate should succeed");
        assert_eq!(count, 4);
    }
}
