use crate::binxml::tokens::read_template_definition;
use crate::err::DeserializationResult;
use crate::evtx_parser::EVTX_CHUNK_SIZE;

use crate::AnsiCodec;
use crate::ChunkOffset;
use crate::model::deserialized::BinXMLTemplateDefinition;

use hashbrown::HashMap;
use log::trace;
use std::borrow::BorrowMut;
use std::io::{Cursor, Seek, SeekFrom};

pub type CachedTemplate<'chunk> = BinXMLTemplateDefinition<'chunk>;

#[derive(Debug, Default)]
pub struct TemplateCache<'chunk>(HashMap<ChunkOffset, CachedTemplate<'chunk>>);

impl<'chunk> TemplateCache<'chunk> {
    pub fn new() -> Self {
        TemplateCache(HashMap::new())
    }

    pub fn populate(
        data: &'chunk [u8],
        offsets: &[ChunkOffset],
        ansi_codec: AnsiCodec,
    ) -> DeserializationResult<Self> {
        let mut cache = HashMap::new();
        let mut cursor = Cursor::new(data);
        let cursor_ref = cursor.borrow_mut();

        for offset in offsets.iter().filter(|&&offset| offset > 0) {
            if cache.contains_key(offset) {
                continue;
            }
            try_seek!(cursor_ref, offset, "first template")?;

            loop {
                let table_offset = cursor_ref.position() as ChunkOffset;
                // A short final chunk can end inside this chain. Other buckets may still
                // contain complete definitions needed by the surviving records.
                let definition = match read_template_definition(cursor_ref, None, ansi_codec) {
                    Err(err) if data.len() < EVTX_CHUNK_SIZE => {
                        trace!("Incomplete template chain at {table_offset}: {err}");
                        break;
                    }
                    entry => entry?,
                };
                let next_template_offset = definition.header.next_template_offset;

                cache.insert(table_offset, definition);

                trace!("Next template will be at {next_template_offset}");

                if next_template_offset == 0 {
                    break;
                }
                if cache.contains_key(&next_template_offset) {
                    trace!(
                        "Stopping cyclic or already-cached template chain at {next_template_offset}"
                    );
                    break;
                }

                try_seek!(cursor_ref, next_template_offset, "next template")?;
            }
        }

        Ok(TemplateCache(cache))
    }

    pub fn get_template(&self, offset: ChunkOffset) -> Option<&CachedTemplate<'chunk>> {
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

    fn write_template_node(buf: &mut [u8], pos: usize, next: u32) {
        buf[pos..pos + 4].copy_from_slice(&next.to_le_bytes());
        // 16-byte GUID left zeroed
        buf[pos + 20..pos + 24].copy_from_slice(&1u32.to_le_bytes()); // data_size = 1
        buf[pos + 24] = 0x00; // EndOfStream token
    }

    #[test]
    fn cyclic_template_chain_terminates() {
        let mut buf = vec![0u8; 128];
        write_template_node(&mut buf, 1, 26);
        write_template_node(&mut buf, 26, 1);

        // A self-link and a second bucket sharing the previous tail must also terminate.
        write_template_node(&mut buf, 51, 51);
        write_template_node(&mut buf, 76, 1);

        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let res = TemplateCache::populate(&buf, &[1, 51, 76, 1], encoding_rs::WINDOWS_1252);
            let _ = tx.send(res.map(|c| c.len()));
        });
        let count = rx
            .recv_timeout(Duration::from_secs(5))
            .expect("TemplateCache::populate looped indefinitely on cyclic next_template_offset")
            .expect("populate should succeed");
        assert_eq!(count, 4);
    }
}
