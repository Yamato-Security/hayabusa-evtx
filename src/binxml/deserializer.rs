use crate::err::{DeserializationError, DeserializationResult as Result, WrappedIoError};

use byteorder::ReadBytesExt;

use log::trace;
use std::io::{self, Seek, SeekFrom};

use crate::binxml::tokens::{
    read_open_start_element, read_processing_instruction_data, read_processing_instruction_target,
};
use crate::binxml::value_variant::BinXmlValue;

use crate::{
    binxml::tokens::{
        read_attribute, read_entity_ref, read_fragment_header, read_substitution_descriptor,
        read_template_with_depth,
    },
    model::{deserialized::*, raw::*},
};

use crate::AnsiCodec;
use crate::evtx_chunk::EvtxChunk;

use std::io::Cursor;

pub(crate) const MAX_BINXML_DEPTH: usize = 32;

pub struct IterTokens<'a> {
    cursor: Cursor<&'a [u8]>,
    chunk: Option<&'a EvtxChunk<'a>>,
    data_size: Option<u32>,
    data_read_so_far: u32,
    eof: bool,
    is_inside_substitution: bool,
    ansi_codec: AnsiCodec,
    depth: usize,
}

pub struct BinXmlDeserializer<'a> {
    data: &'a [u8],
    offset: u64,
    chunk: Option<&'a EvtxChunk<'a>>,
    // if called from substitution token with value type: Binary XML (0x21)
    is_inside_substitution: bool,
    ansi_codec: AnsiCodec,
}

impl<'a> BinXmlDeserializer<'a> {
    pub fn init(
        data: &'a [u8],
        start_offset: u64,
        chunk: Option<&'a EvtxChunk<'a>>,
        is_inside_substitution: bool,
        ansi_codec: AnsiCodec,
    ) -> Self {
        BinXmlDeserializer {
            data,
            offset: start_offset,
            chunk,
            is_inside_substitution,
            ansi_codec,
        }
    }

    /// Returns a tuple of the tokens.
    pub fn read_binxml_fragment(
        cursor: &mut Cursor<&'a [u8]>,
        chunk: Option<&'a EvtxChunk<'a>>,
        data_size: Option<u32>,
        is_inside_substitution: bool,
        ansi_codec: AnsiCodec,
    ) -> Result<Vec<BinXMLDeserializedTokens<'a>>> {
        Self::read_binxml_fragment_with_depth(
            cursor,
            chunk,
            data_size,
            is_inside_substitution,
            ansi_codec,
            0,
        )
    }

    pub(crate) fn read_binxml_fragment_with_depth(
        cursor: &mut Cursor<&'a [u8]>,
        chunk: Option<&'a EvtxChunk<'a>>,
        data_size: Option<u32>,
        is_inside_substitution: bool,
        ansi_codec: AnsiCodec,
        depth: usize,
    ) -> Result<Vec<BinXMLDeserializedTokens<'a>>> {
        if depth > MAX_BINXML_DEPTH {
            return Err(WrappedIoError::io_error_with_message(
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "BinXML nesting depth exceeded maximum",
                ),
                "BinXML fragment",
                cursor,
            )
            .into());
        }

        let offset = cursor.position();
        let data = *cursor.get_ref();
        // Keep reads within the declared fragment length while still allowing
        // dirty headers whose data_size exceeds the chunk to stop at EndOfStream.
        let bounded_data = match data_size {
            Some(sz) => {
                let end = offset.saturating_add(u64::from(sz)).min(data.len() as u64);
                &data[..end as usize]
            }
            None => data,
        };

        let de = BinXmlDeserializer::init(
            bounded_data,
            offset,
            chunk,
            is_inside_substitution,
            ansi_codec,
        );

        let mut tokens = vec![];
        let mut iterator = de.iter_tokens_with_depth(data_size, depth)?;

        loop {
            let token = iterator.next();
            if let Some(t) = token {
                tokens.push(t?);
            } else {
                break;
            }
        }

        let seek_ahead = iterator.cursor.position() - offset;
        cursor.seek(SeekFrom::Current(seek_ahead as i64))?;

        Ok(tokens)
    }

    /// Reads `data_size` bytes of binary xml, or until EOF marker.
    pub fn iter_tokens(self, data_size: Option<u32>) -> Result<IterTokens<'a>> {
        self.iter_tokens_with_depth(data_size, 0)
    }

    fn iter_tokens_with_depth(
        self,
        data_size: Option<u32>,
        depth: usize,
    ) -> Result<IterTokens<'a>> {
        let mut cursor = Cursor::new(self.data);
        cursor.seek(SeekFrom::Start(self.offset))?;

        Ok(IterTokens {
            cursor,
            chunk: self.chunk,
            data_size,
            data_read_so_far: 0,
            eof: false,
            is_inside_substitution: self.is_inside_substitution,
            ansi_codec: self.ansi_codec,
            depth,
        })
    }
}

impl<'a> IterTokens<'a> {
    /// Reads the next token from the stream, will return error if failed to read from the stream for some reason,
    /// or if reading random bytes (usually because of a bug in the code).
    fn read_next_token(&self, cursor: &mut Cursor<&'a [u8]>) -> Result<BinXMLRawToken> {
        let token = try_read!(cursor, u8)?;

        BinXMLRawToken::from_u8(token).ok_or(DeserializationError::InvalidToken {
            value: token,
            offset: cursor.position(),
        })
    }

    fn visit_token(
        &self,
        cursor: &mut Cursor<&'a [u8]>,
        raw_token: BinXMLRawToken,
    ) -> Result<BinXMLDeserializedTokens<'a>> {
        match raw_token {
            BinXMLRawToken::EndOfStream => Ok(BinXMLDeserializedTokens::EndOfStream),
            BinXMLRawToken::OpenStartElement(token_information) => {
                // Debug print inside
                Ok(BinXMLDeserializedTokens::OpenStartElement(
                    read_open_start_element(
                        cursor,
                        self.chunk,
                        token_information.has_attributes,
                        self.is_inside_substitution,
                    )?,
                ))
            }
            BinXMLRawToken::CloseStartElement => Ok(BinXMLDeserializedTokens::CloseStartElement),
            BinXMLRawToken::CloseEmptyElement => Ok(BinXMLDeserializedTokens::CloseEmptyElement),
            BinXMLRawToken::CloseElement => Ok(BinXMLDeserializedTokens::CloseElement),
            BinXMLRawToken::Value => Ok(BinXMLDeserializedTokens::Value(
                BinXmlValue::from_binxml_stream_with_depth(
                    cursor,
                    self.chunk,
                    None,
                    self.ansi_codec,
                    self.depth,
                )?,
            )),
            BinXMLRawToken::Attribute(_token_information) => {
                Ok(BinXMLDeserializedTokens::Attribute(read_attribute(cursor)?))
            }
            BinXMLRawToken::CDataSection => Err(DeserializationError::UnimplementedToken {
                name: "CDataSection",
                offset: cursor.position(),
            }),
            BinXMLRawToken::CharReference => Err(DeserializationError::UnimplementedToken {
                name: "CharReference",
                offset: cursor.position(),
            }),
            BinXMLRawToken::EntityReference => Ok(BinXMLDeserializedTokens::EntityRef(
                read_entity_ref(cursor)?,
            )),
            BinXMLRawToken::ProcessingInstructionTarget => Ok(BinXMLDeserializedTokens::PITarget(
                read_processing_instruction_target(cursor)?,
            )),
            BinXMLRawToken::ProcessingInstructionData => Ok(BinXMLDeserializedTokens::PIData(
                read_processing_instruction_data(cursor)?,
            )),
            BinXMLRawToken::TemplateInstance => Ok(BinXMLDeserializedTokens::TemplateInstance(
                read_template_with_depth(cursor, self.chunk, self.ansi_codec, self.depth)?,
            )),
            BinXMLRawToken::NormalSubstitution => Ok(BinXMLDeserializedTokens::Substitution(
                read_substitution_descriptor(cursor, false)?,
            )),
            BinXMLRawToken::ConditionalSubstitution => Ok(BinXMLDeserializedTokens::Substitution(
                read_substitution_descriptor(cursor, true)?,
            )),
            BinXMLRawToken::StartOfStream => Ok(BinXMLDeserializedTokens::FragmentHeader(
                read_fragment_header(cursor)?,
            )),
        }
    }
}

impl<'a> IterTokens<'a> {
    fn inner_next(&mut self) -> Option<Result<BinXMLDeserializedTokens<'a>>> {
        let mut cursor = self.cursor.clone();
        let offset_from_chunk_start = cursor.position();

        trace!(
            "Offset `0x{offset:08x} ({offset})`: need to read: {data:?}, read so far: {pos}",
            offset = offset_from_chunk_start,
            data = self.data_size,
            pos = self.data_read_so_far
        );

        // Finished reading
        match (self.data_size, self.eof) {
            (_, true) => {
                trace!("Finished reading - EOF reached");
                return None;
            }
            (Some(sz), _) if self.data_read_so_far >= sz => {
                trace!("Finished reading - end of data");
                return None;
            }
            _ => {}
        }

        let token = self.read_next_token(&mut cursor).and_then(|t| {
            self.eof = matches!(t, BinXMLRawToken::EndOfStream);
            self.visit_token(&mut cursor, t)
        });
        if token.is_err() {
            // Failed reads may leave the cursor before the token or at the same
            // unreadable byte. Report the error once and finish this fragment.
            self.eof = true;
        } else {
            self.data_read_so_far += (cursor.position() - offset_from_chunk_start) as u32;
            self.cursor = cursor;
        }
        Some(token)
    }
}

impl<'a> Iterator for IterTokens<'a> {
    type Item = Result<BinXMLDeserializedTokens<'a>>;

    /// yields tokens from the chunk, will return once the chunk is finished.
    fn next(&mut self) -> Option<<Self as Iterator>::Item> {
        self.inner_next()
    }
}

#[cfg(test)]
mod tests {
    use crate::evtx_chunk::EvtxChunkData;
    use crate::{ParserSettings, ensure_env_logger_initialized};
    use std::sync::Arc;

    #[test]
    fn test_reading_a_token_past_the_end_of_the_data_is_an_error() {
        let data = [0; 16];
        let codec = ParserSettings::default().get_ansi_codec();
        let deserializer = super::BinXmlDeserializer::init(&data, 1000, None, false, codec);
        let mut tokens = deserializer.iter_tokens(Some(8)).unwrap();

        assert!(tokens.next().unwrap().is_err());
        assert!(tokens.next().is_none());
    }

    #[test]
    fn test_reads_a_single_record() {
        ensure_env_logger_initialized();
        let evtx_file = include_bytes!("../../samples/security.evtx");
        let from_start_of_chunk = &evtx_file[4096..];

        let mut chunk = EvtxChunkData::new(from_start_of_chunk.to_vec(), true).unwrap();
        let settings = ParserSettings::default();
        let mut evtx_chunk = chunk.parse(Arc::new(settings)).unwrap();
        let records = evtx_chunk.iter();

        for record in records.take(1) {
            assert!(record.is_ok(), "Record failed to parse")
        }
    }

    #[test]
    fn test_record_formatting_does_not_contain_nul_bytes() {
        ensure_env_logger_initialized();
        let evtx_file = include_bytes!("../../samples/security.evtx");
        let from_start_of_chunk = &evtx_file[4096..];

        let mut chunk = EvtxChunkData::new(from_start_of_chunk.to_vec(), true).unwrap();
        let settings = ParserSettings::default();
        let mut evtx_chunk = chunk.parse(Arc::new(settings)).unwrap();
        let records = evtx_chunk.iter();

        for record in records.take(100) {
            assert!(
                !record
                    .unwrap()
                    .into_xml()
                    .unwrap()
                    .data
                    .chars()
                    .any(|c| c == '\0')
            )
        }
    }

    #[test]
    fn test_record_formatting_does_not_contain_nul_bytes_another_sample() {
        ensure_env_logger_initialized();
        let evtx_file =
            include_bytes!("../../samples/2-system-Microsoft-Windows-LiveId%4Operational.evtx");
        let from_start_of_chunk = &evtx_file[4096..];

        let mut chunk = EvtxChunkData::new(from_start_of_chunk.to_vec(), true).unwrap();
        let settings = ParserSettings::default();
        let mut evtx_chunk = chunk.parse(Arc::new(settings)).unwrap();
        let records = evtx_chunk.iter();

        for record in records {
            let r = record.unwrap().into_xml().unwrap();
            for line in r.data.lines() {
                for char in line.chars() {
                    if char == '\0' {
                        panic!("{}", line);
                    }
                }
            }
        }
    }

    #[test]
    fn test_sized_fragment_does_not_read_past_declared_length() {
        let codec = ParserSettings::default().get_ansi_codec();
        // Value(StringType, len=4 UTF-16 chars) = 12 bytes, plus EndOfStream.
        // Declaring a 4-byte fragment must not read into the trailing bytes.
        let payload = [
            0x05, 0x01, // BinXMLRawToken::Value, BinXmlValueType::StringType
            0x04, 0x00, // 4 UTF-16 characters (8 bytes follow)
            b'A', 0x00, b'B', 0x00, b'C', 0x00, b'D', 0x00, 0x00, // EndOfStream
        ];
        let mut cursor = std::io::Cursor::new(payload.as_slice());
        assert!(
            super::BinXmlDeserializer::read_binxml_fragment(
                &mut cursor,
                None,
                Some(4),
                false,
                codec,
            )
            .is_err(),
            "fragment declared as 4 bytes read past its boundary (cursor={})",
            cursor.position()
        );

        // A fragment whose data_size exceeds the buffer still stops safely at EndOfStream
        // (matching dirty template headers in real EVTX chunks) and errors cleanly on EOF.
        let eos = [0x00u8];
        let mut eos_cursor = std::io::Cursor::new(eos.as_slice());
        let eos_tokens = super::BinXmlDeserializer::read_binxml_fragment(
            &mut eos_cursor,
            None,
            Some(64),
            false,
            codec,
        )
        .unwrap();
        assert_eq!(eos_tokens.len(), 1);
        assert_eq!(eos_cursor.position(), 1);

        let truncated = [0x05, 0x01, 0x02, 0x00, b'A', 0x00];
        let mut trunc_cursor = std::io::Cursor::new(truncated.as_slice());
        assert!(
            super::BinXmlDeserializer::read_binxml_fragment(
                &mut trunc_cursor,
                None,
                Some(64),
                false,
                codec,
            )
            .is_err(),
            "truncated fragment should error at input EOF"
        );

        // Exact-sized fragment still succeeds and leaves trailing bytes untouched.
        let exact = [0x05, 0x01, 0x01, 0x00, b'X', 0x00, 0x99];
        let mut exact_cursor = std::io::Cursor::new(exact.as_slice());
        let tokens = super::BinXmlDeserializer::read_binxml_fragment(
            &mut exact_cursor,
            None,
            Some(6),
            false,
            codec,
        )
        .unwrap();
        assert_eq!(tokens.len(), 1);
        assert_eq!(exact_cursor.position(), 6);
    }

    #[test]
    fn test_deeply_nested_binxml_values_return_error_instead_of_overflowing() {
        let codec = ParserSettings::default().get_ansi_codec();
        let make_nested = |levels: usize| {
            let mut payload = Vec::with_capacity(levels * 2 + 1);
            for _ in 0..levels {
                payload.push(0x05); // BinXMLRawToken::Value
                payload.push(0x21); // BinXmlValueType::BinXmlType
            }
            payload.resize(payload.len() + levels + 1, 0x00); // EndOfStream for each fragment
            payload
        };

        // At the maximum allowed nesting depth, parsing still succeeds.
        let ok_payload = make_nested(super::MAX_BINXML_DEPTH);
        let mut ok_cursor = std::io::Cursor::new(ok_payload.as_slice());
        assert!(
            super::BinXmlDeserializer::read_binxml_fragment(
                &mut ok_cursor,
                None,
                None,
                false,
                codec,
            )
            .is_ok()
        );

        // One level past the limit returns an error cleanly.
        let err_payload = make_nested(super::MAX_BINXML_DEPTH + 1);
        let mut err_cursor = std::io::Cursor::new(err_payload.as_slice());
        let err = super::BinXmlDeserializer::read_binxml_fragment(
            &mut err_cursor,
            None,
            None,
            false,
            codec,
        )
        .unwrap_err();
        assert!(
            err.to_string().contains("BinXML nesting depth")
                || format!("{err:?}").contains("nesting depth"),
            "unexpected error: {err:?}"
        );

        // A 4000-level payload (8 KiB) previously aborted the process with stack overflow.
        let huge_payload = make_nested(4000);
        let mut huge_cursor = std::io::Cursor::new(huge_payload.as_slice());
        assert!(
            super::BinXmlDeserializer::read_binxml_fragment(
                &mut huge_cursor,
                None,
                None,
                false,
                codec,
            )
            .is_err()
        );
    }
}
