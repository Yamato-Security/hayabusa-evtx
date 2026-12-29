use crate::binxml::assemble::parse_tokens;
use crate::err::{
    DeserializationError, DeserializationResult, EvtxError, Result, SerializationError,
};
use crate::json_output::JsonOutput;
use crate::model::deserialized::BinXMLDeserializedTokens;
use crate::xml_output::{BinXmlOutput, XmlOutput};
use crate::{EvtxChunk, ParserSettings};

use byteorder::ReadBytesExt;
use chrono::prelude::*;
use std::io::{Cursor, Read};
use std::sync::Arc;

pub type RecordId = u64;

#[derive(Debug, Clone, PartialEq)]
pub enum RecordAllocation {
    Allocated,
    EmptyPage,
    Slack,
}
impl std::fmt::Display for RecordAllocation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Allocated => write!(f, "Allocated"),
            Self::EmptyPage => write!(f, "EmptyPageRecovery"),
            Self::Slack => write!(f, "SlackRecovery"),
        }
    }
}

#[derive(Debug, Clone)]
pub struct EvtxRecord<'a> {
    pub chunk: &'a EvtxChunk<'a>,
    pub event_record_id: RecordId,
    pub timestamp: DateTime<Utc>,
    pub tokens: Vec<BinXMLDeserializedTokens<'a>>,
    pub settings: Arc<ParserSettings>,
    /// This is the allocation status of the record because
    /// its possible to recover records
    pub allocation: RecordAllocation,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvtxRecordHeader {
    pub data_size: u32,
    pub event_record_id: RecordId,
    pub timestamp: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct SerializedEvtxRecord<T> {
    pub event_record_id: RecordId,
    pub timestamp: DateTime<Utc>,
    pub data: T,
    pub allocation: RecordAllocation,
}

impl EvtxRecordHeader {
    pub fn from_reader(input: &mut Cursor<&[u8]>) -> DeserializationResult<EvtxRecordHeader> {
        let mut magic = [0_u8; 4];
        input.take(4).read_exact(&mut magic)?;

        if &magic != b"\x2a\x2a\x00\x00" {
            return Err(DeserializationError::InvalidEvtxRecordHeaderMagic { magic });
        }

        let size = try_read!(input, u32)?;
        let record_id = try_read!(input, u64)?;
        let timestamp = crate::utils::read_filetime(input)?;

        Ok(EvtxRecordHeader {
            data_size: size,
            event_record_id: record_id,
            timestamp,
        })
    }

    pub fn record_data_size(&self) -> Result<u32> {
        // 24 - record header size
        // 4 - copy of size record size
        let decal = 24 + 4;
        if self.data_size < decal {
            return Err(EvtxError::InvalidDataSize {
                length: self.data_size,
                expected: decal,
            });
        }
        Ok(self.data_size - decal)
    }
}

impl EvtxRecord<'_> {
    /// Consumes the record, processing it using the given `output_builder`.
    pub fn into_output<T: BinXmlOutput>(self, output_builder: &mut T) -> Result<()> {
        let event_record_id = self.event_record_id;
        parse_tokens(self.tokens, self.chunk, output_builder).map_err(|e| {
            EvtxError::FailedToParseRecord {
                record_id: event_record_id,
                source: Box::new(e),
            }
        })?;

        Ok(())
    }

    /// Serialize the record as a JSON value.
    pub fn into_json_value(self) -> Result<SerializedEvtxRecord<serde_json::Value>> {
        let output = JsonOutput::new(&self.settings);
        self.serialize_json_value(output).map(|(record, _)| record)
    }

    /// Return the normal JSON record and the original 100 ns FILETIME in
    /// Event/System/TimeCreated/@SystemTime, when present. The record's
    /// `timestamp` holds the header time. Text timestamps stay in the JSON
    /// and have no binary FILETIME, so the second result is None for them.
    pub fn into_json_value_with_event_time(
        self,
    ) -> Result<(
        SerializedEvtxRecord<serde_json::Value>,
        Option<DateTime<Utc>>,
    )> {
        let output = JsonOutput::with_event_time(&self.settings);
        self.serialize_json_value(output)
    }

    fn serialize_json_value(
        self,
        mut output_builder: JsonOutput,
    ) -> Result<(
        SerializedEvtxRecord<serde_json::Value>,
        Option<DateTime<Utc>>,
    )> {
        let event_record_id = self.event_record_id;
        let timestamp = self.timestamp;
        let allocation = self.allocation.clone();

        self.into_output(&mut output_builder)?;

        let event_time = output_builder.event_time;
        let record = SerializedEvtxRecord {
            event_record_id,
            timestamp,
            data: output_builder.into_value()?,
            allocation,
        };
        Ok((record, event_time))
    }

    /// Consumes the record and parse it, producing a JSON serialized record.
    pub fn into_json(self) -> Result<SerializedEvtxRecord<String>> {
        let indent = self.settings.should_indent();
        let record_with_json_value = self.into_json_value()?;

        let data = if indent {
            serde_json::to_string_pretty(&record_with_json_value.data)
                .map_err(SerializationError::from)?
        } else {
            serde_json::to_string(&record_with_json_value.data).map_err(SerializationError::from)?
        };

        Ok(SerializedEvtxRecord {
            event_record_id: record_with_json_value.event_record_id,
            timestamp: record_with_json_value.timestamp,
            data,
            allocation: record_with_json_value.allocation,
        })
    }

    /// Consumes the record and parse it, producing an XML serialized record.
    pub fn into_xml(self) -> Result<SerializedEvtxRecord<String>> {
        let mut output_builder = XmlOutput::with_writer(Vec::new(), &self.settings);

        let event_record_id = self.event_record_id;
        let timestamp = self.timestamp;
        let allocation = self.allocation.clone();
        self.into_output(&mut output_builder)?;

        let data =
            String::from_utf8(output_builder.into_writer()).map_err(SerializationError::from)?;

        Ok(SerializedEvtxRecord {
            event_record_id,
            timestamp,
            data,
            allocation,
        })
    }
}
