use crate::err::{
    ChunkError, DeserializationError, DeserializationResult, EvtxChunkResult, EvtxError,
};

use crate::evtx_record::{EvtxRecord, EvtxRecordHeader, RecordAllocation};

use log::{debug, info, trace};
use std::{
    io::Cursor,
    io::{Read, Seek, SeekFrom},
};

use crate::binxml::deserializer::BinXmlDeserializer;
use crate::evtx_parser::EVTX_CHUNK_SIZE;
use crate::string_cache::StringCache;
use crate::template_cache::TemplateCache;
use crate::{ParserSettings, checksum_ieee};

use byteorder::{ByteOrder, LittleEndian, ReadBytesExt};
use std::sync::Arc;

use memchr::memmem;
use std::collections::{HashSet, VecDeque};

pub(crate) const EVTX_CHUNK_HEADER_SIZE: usize = 512;
const EVTX_CHUNK_TABLES_OFFSET: usize = 128;
const EVTX_RECORD_SIGNATURE: &[u8] = b"\x2a\x2a\x00\x00";
const RECORD_HEADER_SIZE: usize = 24;
const RECORD_TRAILER_SIZE: usize = 4;

bitflags! {
    #[derive(Debug)]
    pub struct ChunkFlags: u32 {
        const EMPTY = 0x0;
        const DIRTY = 0x1;
        const NO_CRC32 = 0x4;
    }
}

#[derive(Debug)]
pub struct EvtxChunkHeader {
    pub first_event_record_number: u64,
    pub last_event_record_number: u64,
    pub first_event_record_id: u64,
    pub last_event_record_id: u64,
    pub header_size: u32,
    pub last_event_record_data_offset: u32,
    pub free_space_offset: u32,
    pub events_checksum: u32,
    pub header_chunk_checksum: u32,
    pub flags: ChunkFlags,
    // A list of buckets containing the offsets of all strings in the chunk.
    // Each bucket contains an initial offset for a `BinXmlNameLink`, which in turn contains
    // the offset for the next strings.
    // Empty buckets are given the value 0.
    //  ----------       ------------------
    // |          |     |                  |
    // |  offset  | --> |  BinXmlNameLink  | ---> 0
    // |          |     |                  |
    //  ----------       ------------------
    strings_offsets: Vec<u32>,
    template_offsets: Vec<u32>,
}

impl EvtxChunkHeader {
    fn empty_page(&self) -> bool {
        self.first_event_record_number == 1
            && self.first_event_record_id == u64::MAX
            && self.last_event_record_number == u64::MAX
            && self.last_event_record_id == u64::MAX
    }

    fn in_use_end(&self, len: usize) -> Option<usize> {
        let free = self.free_space_offset as usize;
        let last = self.last_event_record_data_offset as usize;
        (!self.empty_page() && free > EVTX_CHUNK_HEADER_SIZE && free <= len && last < free)
            .then_some(free)
    }

    // Reset boundaries describe no allocated records. The name and template
    // tables may still refer to intact records in the chunk body.
    fn has_reset_record_area(&self) -> bool {
        let reset_offsets = self.free_space_offset == EVTX_CHUNK_HEADER_SIZE as u32
            && self.last_event_record_data_offset == EVTX_CHUNK_HEADER_SIZE as u32;
        let cleared_header = self.first_event_record_number == 0
            && self.last_event_record_number == 0
            && self.first_event_record_id == 0
            && self.last_event_record_id == 0
            && self.header_size == 0
            && self.free_space_offset == 0
            && self.last_event_record_data_offset == 0;
        reset_offsets || cleared_header
    }

    fn recovery_start(&self, len: usize) -> Option<usize> {
        if self.empty_page() {
            return None;
        }
        if self.has_reset_record_area() && len >= EVTX_CHUNK_HEADER_SIZE {
            return Some(EVTX_CHUNK_HEADER_SIZE);
        }
        self.in_use_end(len)
    }

    pub(crate) fn slack_candidates(&self, bytes: &[u8]) -> VecDeque<usize> {
        let Some(free) = self.recovery_start(bytes.len()) else {
            return VecDeque::new();
        };
        memmem::find_iter(&bytes[free..], EVTX_RECORD_SIGNATURE)
            .map(|i| free + i)
            .filter(|&i| IterChunkRecords::candidate_record(&bytes[i..]).is_some())
            .collect()
    }
}

/// Windows can reuse the start of a chunk buffer and write the old suffix
/// unchanged. Keep the most recent allocated prefix at each offset, not a
/// growing set of record IDs. All comparisons are against complete records.
#[derive(Default)]
pub(crate) struct SlackHistory {
    bytes: Vec<u8>,
    starts: Vec<bool>,
    previous_reset: Vec<u8>,
}

impl SlackHistory {
    /// A repeated reset buffer has the same name and template tables and
    /// record bodies. Keep one previous buffer to bound recovery history.
    pub(crate) fn is_repeated_reset(&mut self, chunk: Option<&EvtxChunkData>) -> bool {
        let Some(bytes) = chunk.and_then(EvtxChunkData::reset_recovery_bytes) else {
            self.previous_reset.clear();
            return false;
        };
        if self.previous_reset.starts_with(bytes) {
            return true;
        }
        self.previous_reset.clear();
        self.previous_reset.extend_from_slice(bytes);
        false
    }

    pub(crate) fn remember(&mut self, chunk: &EvtxChunkData) {
        let Some(free) = chunk.header.in_use_end(chunk.data.len()) else {
            return;
        };
        let last = chunk.header.last_event_record_data_offset as usize;
        if self.bytes.len() < free {
            self.bytes.resize(free, 0);
            self.starts.resize(free, false);
        }
        self.bytes[..free].copy_from_slice(&chunk.data[..free]);
        self.starts[..free].fill(false);
        let mut offset = EVTX_CHUNK_HEADER_SIZE;
        while offset <= last {
            let rest = &chunk.data[offset..free];
            if !rest.starts_with(EVTX_RECORD_SIGNATURE) {
                break;
            }
            let Some(record) = IterChunkRecords::candidate_record(rest) else {
                break;
            };
            self.starts[offset] = true;
            offset += record.len();
        }
    }

    pub(crate) fn contains(&self, data: &[u8], start: usize) -> bool {
        self.starts.get(start) == Some(&true)
            && IterChunkRecords::candidate_record(&data[start..])
                .is_some_and(|bytes| self.bytes.get(start..start + bytes.len()) == Some(bytes))
    }
}

/// A struct which owns all the data associated with a chunk.
/// See EvtxChunk for more.
pub struct EvtxChunkData {
    pub header: EvtxChunkHeader,
    pub data: Vec<u8>,
}

impl EvtxChunkData {
    /// Construct a new chunk from the given data.
    /// Note that even when validate_checksum is set to false, the header magic is still checked.
    pub fn new(data: Vec<u8>, validate_checksum: bool) -> EvtxChunkResult<Self> {
        let mut cursor = Cursor::new(data.as_slice());
        let header = EvtxChunkHeader::from_reader(&mut cursor)?;

        let chunk = EvtxChunkData { header, data };
        if validate_checksum && !chunk.validate_checksum() {
            // TODO: return checksum here.
            return Err(ChunkError::InvalidChunkChecksum {
                expected: 0,
                found: 0,
            });
        }

        Ok(chunk)
    }

    // A cleared fixed header can leave the offset tables and chunk body intact.
    // Do not relax magic or checksum validation for ordinary parsing.
    pub(crate) fn new_with_recovery(
        data: Vec<u8>,
        validate_checksum: bool,
        recover: bool,
    ) -> EvtxChunkResult<Self> {
        if recover
            && !validate_checksum
            && data.len() >= EVTX_CHUNK_HEADER_SIZE
            && data[..124].iter().all(|&byte| byte == 0)
        {
            // Restore magic only in a temporary header, never in the evidence bytes.
            let mut header_bytes = data[..EVTX_CHUNK_HEADER_SIZE].to_vec();
            header_bytes[..8].copy_from_slice(b"ElfChnk\0");
            let header = EvtxChunkHeader::from_reader(&mut Cursor::new(header_bytes.as_slice()))?;
            if !header.slack_candidates(&data).is_empty() {
                return Ok(Self { header, data });
            }
        }

        Self::new(data, validate_checksum)
    }

    fn reset_recovery_bytes(&self) -> Option<&[u8]> {
        (self.data.len() >= EVTX_CHUNK_HEADER_SIZE
            && !self.header.empty_page()
            && self.header.has_reset_record_area())
        .then(|| &self.data[EVTX_CHUNK_TABLES_OFFSET..])
    }

    /// Require that the settings live at least as long as &self.
    pub fn parse(&mut self, settings: Arc<ParserSettings>) -> EvtxChunkResult<EvtxChunk<'_>> {
        let mut chunk = EvtxChunk::new(&self.data, &self.header, settings)?;
        if self.data.starts_with(&[0; 8]) && self.header.has_reset_record_area() {
            // Record framing only admits a provisional header. Preserve the
            // invalid-magic error if none of the candidates parses as an event.
            if !chunk.iter().any(|record| record.is_ok()) {
                return Err(DeserializationError::InvalidEvtxChunkMagic { magic: [0; 8] }.into());
            }
            log::warn!("Recovering records from a chunk with a cleared fixed header");
        }
        Ok(chunk)
    }

    pub fn validate_data_checksum(&self) -> bool {
        debug!("Validating data checksum");

        let checksum_disabled = self.header.flags.contains(ChunkFlags::NO_CRC32);

        let expected_checksum = if !checksum_disabled {
            self.header.events_checksum
        } else {
            0
        };

        let computed_checksum = if !checksum_disabled {
            let Some(records) = self
                .data
                .get(EVTX_CHUNK_HEADER_SIZE..self.header.free_space_offset as usize)
            else {
                return false;
            };
            checksum_ieee(records)
        } else {
            0
        };

        debug!("Expected checksum: {expected_checksum:?}, found: {computed_checksum:?}");

        computed_checksum == expected_checksum
    }

    pub fn validate_header_checksum(&self) -> bool {
        debug!("Validating header checksum");

        let checksum_disabled = self.header.flags.contains(ChunkFlags::NO_CRC32);

        let expected_checksum = if !checksum_disabled {
            self.header.header_chunk_checksum
        } else {
            0
        };

        let header_bytes_1 = &self.data[..120];
        let header_bytes_2 = &self.data[128..512];

        let bytes_for_checksum: Vec<u8> = header_bytes_1
            .iter()
            .chain(header_bytes_2)
            .cloned()
            .collect();

        let computed_checksum = if !checksum_disabled {
            checksum_ieee(bytes_for_checksum.as_slice())
        } else {
            0
        };

        debug!("Expected checksum: {expected_checksum:?}, found: {computed_checksum:?}");

        computed_checksum == expected_checksum
    }

    pub fn validate_checksum(&self) -> bool {
        self.validate_header_checksum() && self.validate_data_checksum()
    }
}

/// A struct which can hold references to chunk data (`EvtxChunkData`).
/// All references are created together,
/// and can be assume to live for the entire duration of the parsing phase.
/// See more info about lifetimes in `IterChunkRecords`.
#[derive(Debug)]
pub struct EvtxChunk<'chunk> {
    pub data: &'chunk [u8],
    pub header: &'chunk EvtxChunkHeader,
    pub string_cache: StringCache,
    pub template_table: TemplateCache<'chunk>,

    pub settings: Arc<ParserSettings>,
}

impl<'chunk> EvtxChunk<'chunk> {
    /// Will fail if the data starts with an invalid evtx chunk header.
    pub fn new(
        data: &'chunk [u8],
        header: &'chunk EvtxChunkHeader,
        settings: Arc<ParserSettings>,
    ) -> EvtxChunkResult<EvtxChunk<'chunk>> {
        let _cursor = Cursor::new(data);

        info!("Initializing string cache");
        let string_cache = StringCache::populate(data, &header.strings_offsets)
            .map_err(|e| ChunkError::FailedToBuildStringCache { source: e })?;

        info!("Initializing template cache");
        let template_table =
            TemplateCache::populate(data, &header.template_offsets, settings.get_ansi_codec())?;

        Ok(EvtxChunk {
            header,
            data,
            string_cache,
            template_table,
            settings,
        })
    }

    pub(crate) fn slack_start(&self) -> Option<usize> {
        if !self.settings.should_parse_empty_chunks() {
            return None;
        }
        self.header
            .recovery_start(self.data.len())
            .filter(|&end| end < self.data.len())
    }

    /// Iterate one chunk. Only a parser with access to other chunks can
    /// filter their copies in slack.
    pub fn iter(&mut self) -> IterChunkRecords<'_> {
        let slack = if self.settings.should_parse_empty_chunks() {
            self.header.slack_candidates(self.data)
        } else {
            VecDeque::new()
        };
        self.iter_with_slack(slack)
    }

    pub(crate) fn iter_with_slack(&mut self, slack: VecDeque<usize>) -> IterChunkRecords<'_> {
        let mut offset_array: Option<VecDeque<usize>> = None;
        let recovery_type = RecordAllocation::EmptyPage;
        if self.settings.should_parse_empty_chunks() && self.header.empty_page() {
            let found_signatures: VecDeque<usize> =
                memmem::find_iter(self.data, EVTX_RECORD_SIGNATURE).collect();
            if !found_signatures.is_empty() {
                offset_array = Some(found_signatures);
            }
        }

        IterChunkRecords {
            settings: Arc::clone(&self.settings),
            chunk: self,
            offset_from_chunk_start: EVTX_CHUNK_HEADER_SIZE as u64,
            exhausted: false,
            offset_array,
            recovery_type,
            slack,
            seen_records: HashSet::new(),
        }
    }
}

/// An iterator over a chunk, yielding records.
/// This iterator can be created using the `iter` function on `EvtxChunk`.
///
/// The 'a lifetime is (as can be seen in `iter`), smaller than the `chunk lifetime.
/// This is because we can only guarantee that the `EvtxRecord`s we are creating are valid for
/// the duration of the `EvtxChunk` borrow (because we reference the `TemplateCache` which is
/// owned by it).
///
/// In practice we have
///
/// | EvtxChunkData ---------------------------------------| Must live the longest, contain the actual data we refer to.
///
/// | EvtxChunk<'chunk>: ---------------------------- | Borrows `EvtxChunkData`.
///     &'chunk EvtxChunkData, TemplateCache<'chunk>
///
/// | IterChunkRecords<'a: 'chunk>:  ----- | Borrows `EvtxChunk` for 'a, but will only yield `EvtxRecord<'a>`.
///     &'a EvtxChunkData<'chunk>
///
/// The reason we only keep a single 'a lifetime (and not 'chunk as well) is because we don't
/// care about the larger lifetime, and so it allows us to simplify the definition of the struct.
pub struct IterChunkRecords<'a> {
    chunk: &'a EvtxChunk<'a>,
    offset_from_chunk_start: u64,
    exhausted: bool,
    settings: Arc<ParserSettings>,
    /// Candidate offsets for empty-page or slack recovery.
    offset_array: Option<VecDeque<usize>>,
    recovery_type: RecordAllocation,
    /// Validated slack offsets awaiting the end of the allocated walk.
    slack: VecDeque<usize>,
    /// Deduplicate by bytes, never by ID. Different writes can reuse the same ID.
    seen_records: HashSet<&'a [u8]>,
}

impl IterChunkRecords<'_> {
    fn record_limit(&self) -> usize {
        if self.offset_array.is_some() {
            // Recovered records can extend beyond the allocated record area.
            self.chunk.data.len()
        } else {
            self.chunk
                .data
                .len()
                .min(self.chunk.header.free_space_offset as usize)
        }
    }

    /// Check a candidate's bounds, copied size and BinXML start before decoding.
    fn candidate_record(record: &[u8]) -> Option<&[u8]> {
        let size_bytes = record.get(4..8)?;
        let size = LittleEndian::read_u32(size_bytes) as usize;
        if size <= RECORD_HEADER_SIZE + RECORD_TRAILER_SIZE + 4
            || record.get(size - RECORD_TRAILER_SIZE..size) != Some(size_bytes)
        {
            return None;
        }
        // A fragment starts with a header followed by an element or template.
        // Also allow a processing instruction before the fragment.
        matches!(
            &record[RECORD_HEADER_SIZE..size - RECORD_TRAILER_SIZE],
            [0x0f, 1, 1, 0, 0x01 | 0x41 | 0x0c, ..] | [0x0a, ..]
        )
        .then(|| &record[..size])
    }

    /// A signature and matching size fields can also appear inside a damaged payload.
    /// Require a plausible BinXML start. The last record offset is inclusive, but the
    /// IDs in the chunk header can belong to an older write in a torn chunk.
    fn next_record_before(&self, before: usize) -> Option<u64> {
        let data = self.chunk.data;
        let header = self.chunk.header;
        let end = self.record_limit();
        let search_start = self.offset_from_chunk_start as usize + 1;
        // Include the last three bytes needed for a signature straddling 'before'.
        let search_end = end.min(before.saturating_add(EVTX_RECORD_SIGNATURE.len() - 1));
        memmem::find_iter(data.get(search_start..search_end)?, EVTX_RECORD_SIGNATURE)
            .map(|position| search_start + position)
            .take_while(|&start| header.has_record_at(start as u64, data.len()))
            .find(|&start| Self::candidate_record(&data[start..end]).is_some())
            .map(|start| start as u64)
    }

    /// Whether the end of the file cut this chunk off inside its records, before `end`.
    /// Empty-page recovery has no allocated record area to be cut off.
    fn cut_off_before(&self, end: usize) -> bool {
        let len = self.chunk.data.len();
        self.offset_array.is_none()
            && len < EVTX_CHUNK_SIZE
            && end > len
            && (len as u64) < u64::from(self.chunk.header.free_space_offset)
    }

    /// The end of the file cuts off the record at `start` and any after it. Report it once.
    fn truncated(&mut self, start: usize) -> EvtxError {
        self.exhausted = true;
        EvtxError::TruncatedChunk {
            length: self.chunk.data.len() as u64,
            offset: start as u64,
        }
    }

    fn skip_damaged_record(&mut self) {
        if self.offset_array.is_some() {
            return;
        }
        match self.next_record_before(self.record_limit()) {
            Some(start) => self.offset_from_chunk_start = start,
            None => self.exhausted = true,
        }
    }
}

/// A stale name table can still yield a JSON object called System. Require
/// enough identity for a Windows event, without demanding an EventRecordID
/// equal to the record header (exports can legitimately renumber records).
fn slack_has_event_identity(event: &serde_json::Value) -> bool {
    fn text_or_scalar(value: &serde_json::Value) -> &serde_json::Value {
        value.get("#text").unwrap_or(value)
    }
    let system = &event["Event"]["System"];
    let id = text_or_scalar(&system["EventID"]);
    (id.is_u64() || id.as_str().is_some_and(|s| s.trim().parse::<u64>().is_ok()))
        && text_or_scalar(&system["Channel"])
            .as_str()
            .is_some_and(|s| !s.trim().is_empty())
}

impl<'a> IterChunkRecords<'a> {
    fn next_record(&mut self) -> Option<Result<EvtxRecord<'a>, EvtxError>> {
        let mut allocation = RecordAllocation::Allocated;

        if self.recovery_type == RecordAllocation::Slack {
            let offsets = self.offset_array.as_mut()?;
            loop {
                let start = offsets.pop_front()?;
                if start < self.offset_from_chunk_start as usize {
                    continue;
                }
                // Only a successfully decoded record can exclude overlapping candidates.
                let record = Self::candidate_record(&self.chunk.data[start..])?;
                if self.seen_records.contains(record) {
                    self.offset_from_chunk_start = (start + record.len()) as u64;
                    continue;
                }
                self.offset_from_chunk_start = start as u64;
                allocation = RecordAllocation::Slack;
                break;
            }
        } else if let Some(offset_array) = self.offset_array.as_mut() {
            // If we are using an offset_array, we want to set the offset_from_chunk_start with those values
            {
                let value = offset_array.pop_back()?;
                self.offset_from_chunk_start = value as u64;
                allocation = self.recovery_type.clone();
            }
        } else if self.exhausted {
            return None;
        } else if !self
            .chunk
            .header
            .has_record_at(self.offset_from_chunk_start, self.chunk.data.len())
        {
            // The header says that a record starts where the end of the file cut the chunk off.
            let start = self.offset_from_chunk_start as usize;
            if self.offset_array.is_none()
                && self.chunk.data.len() < EVTX_CHUNK_SIZE
                && start >= self.chunk.data.len()
                && self
                    .chunk
                    .header
                    .has_record_at(self.offset_from_chunk_start, EVTX_CHUNK_SIZE)
            {
                return Some(Err(self.truncated(start)));
            }
            return None;
        }

        let start = self.offset_from_chunk_start as usize;
        let remaining = &self.chunk.data[start..self.record_limit()];
        let mut cursor = Cursor::new(remaining);

        let record_header = match EvtxRecordHeader::from_reader(&mut cursor) {
            Ok(record_header) => record_header,
            Err(_) if self.cut_off_before(start + RECORD_HEADER_SIZE) => {
                return Some(Err(self.truncated(start)));
            }
            Err(err) => {
                self.skip_damaged_record();
                return Some(Err(EvtxError::DeserializationError(err)));
            }
        };

        info!("Record id - {}", record_header.event_record_id);
        debug!("Record header - {record_header:?}");

        let binxml_data_size = match record_header.record_data_size() {
            Ok(size) => size,
            Err(err) => {
                self.skip_damaged_record();
                return Some(Err(err));
            }
        };

        let invalid_record = |reason: &'static str| EvtxError::FailedToParseRecord {
            record_id: record_header.event_record_id,
            source: Box::new(std::io::Error::new(std::io::ErrorKind::InvalidData, reason).into()),
        };
        let size = record_header.data_size as usize;
        // A size past the cut can also be a damaged size field. Then a record follows.
        if binxml_data_size > 4
            && size > remaining.len()
            && self.cut_off_before(start.saturating_add(size))
            && self.next_record_before(self.record_limit()).is_none()
        {
            return Some(Err(self.truncated(start)));
        }
        if binxml_data_size <= 4 || size > remaining.len() {
            self.skip_damaged_record();
            return Some(Err(invalid_record(
                "missing or truncated EVTX record payload",
            )));
        }
        let end = start + size;
        // A torn write can replace the end of an older record with a new one.
        // The next record's length can even look like a matching trailer.
        // Keep an event with a bad trailer if no other record overlaps it.
        let last = self.chunk.header.last_event_record_data_offset as usize;
        let expects_next = if last < EVTX_CHUNK_HEADER_SIZE {
            size < remaining.len()
        } else {
            start < last
        };
        let bad_trailer = remaining[size - RECORD_TRAILER_SIZE..size] != remaining[4..8];
        let bad_boundary = expects_next && !remaining[size..].starts_with(EVTX_RECORD_SIGNATURE);
        if self.offset_array.is_none()
            && (bad_trailer || bad_boundary)
            && let Some(next) = self.next_record_before(end)
        {
            self.offset_from_chunk_start = next;
            return Some(Err(invalid_record(
                "inconsistent EVTX record length overlaps another record",
            )));
        }

        trace!("Need to deserialize {binxml_data_size} bytes of binxml");

        // Allocate no part of the next record to this one. Failed slack candidates
        // have already been popped and must not advance past another candidate.
        if allocation != RecordAllocation::Slack {
            self.offset_from_chunk_start = end as u64;
        }
        let deserializer = BinXmlDeserializer::init(
            &self.chunk.data[..end - RECORD_TRAILER_SIZE],
            start as u64 + cursor.position(),
            Some(self.chunk),
            false,
            self.settings.get_ansi_codec(),
        );
        let tokens = match deserializer
            .iter_tokens(Some(binxml_data_size))
            .and_then(|iter| iter.collect())
        {
            Ok(tokens) => tokens,
            Err(err) => {
                return Some(Err(EvtxError::FailedToParseRecord {
                    record_id: record_header.event_record_id,
                    source: Box::new(EvtxError::DeserializationError(err)),
                }));
            }
        };

        let record = EvtxRecord {
            allocation,
            chunk: self.chunk,
            event_record_id: record_header.event_record_id,
            timestamp: record_header.timestamp,
            tokens,
            settings: Arc::clone(&self.settings),
        };
        if record.allocation == RecordAllocation::Slack {
            // Tokenization alone cannot prove that the referenced names and templates
            // are still readable. Check only slack candidates before claiming their span.
            let rendered = match record.clone().into_json_value() {
                Ok(rendered) => rendered.data,
                Err(error) => return Some(Err(error)),
            };
            if !slack_has_event_identity(&rendered) {
                return Some(Err(invalid_record("missing event system data in slack")));
            }
        }
        if record.allocation == RecordAllocation::Slack || !self.slack.is_empty() {
            self.offset_from_chunk_start = end as u64;
            self.seen_records.insert(&self.chunk.data[start..end]);
        }
        Some(Ok(record))
    }
}

impl<'a> Iterator for IterChunkRecords<'a> {
    type Item = Result<EvtxRecord<'a>, EvtxError>;

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            match self.next_record() {
                None if !self.slack.is_empty() => {
                    self.recovery_type = RecordAllocation::Slack;
                    self.offset_from_chunk_start = self
                        .chunk
                        .header
                        .free_space_offset
                        .max(EVTX_CHUNK_HEADER_SIZE as u32)
                        .into();
                    self.offset_array = Some(std::mem::take(&mut self.slack));
                }
                Some(Err(error)) if self.recovery_type == RecordAllocation::Slack => {
                    debug!("Skipping invalid slack record: {error}");
                }
                result => return result,
            }
        }
    }
}

impl EvtxChunkHeader {
    /// The last record offset is inclusive, and free space begins at an exclusive bound.
    /// A missing last offset leaves the free-space bound in effect. Record IDs can repeat.
    fn has_record_at(&self, start: u64, chunk_len: usize) -> bool {
        let last = u64::from(self.last_event_record_data_offset);
        start < u64::from(self.free_space_offset).min(chunk_len as u64)
            && (last < EVTX_CHUNK_HEADER_SIZE as u64 || start <= last)
    }

    pub fn from_reader(input: &mut Cursor<&[u8]>) -> DeserializationResult<EvtxChunkHeader> {
        let mut magic = [0_u8; 8];
        input.take(8).read_exact(&mut magic)?;

        if &magic != b"ElfChnk\x00" {
            return Err(DeserializationError::InvalidEvtxChunkMagic { magic });
        }

        let first_event_record_number = try_read!(input, u64)?;
        let last_event_record_number = try_read!(input, u64)?;
        let first_event_record_id = try_read!(input, u64)?;
        let last_event_record_id = try_read!(input, u64)?;

        let header_size = try_read!(input, u32)?;
        let last_event_record_data_offset = try_read!(input, u32)?;
        let free_space_offset = try_read!(input, u32)?;
        let events_checksum = try_read!(input, u32)?;

        // Reserved
        input.seek(SeekFrom::Current(64))?;

        let raw_flags = try_read!(input, u32)?;
        let flags = ChunkFlags::from_bits_truncate(raw_flags);

        let header_chunk_checksum = try_read!(input, u32)?;

        let mut strings_offsets = vec![0_u32; 64];
        input.read_u32_into::<LittleEndian>(&mut strings_offsets)?;

        let mut template_offsets = vec![0_u32; 32];
        input.read_u32_into::<LittleEndian>(&mut template_offsets)?;

        Ok(EvtxChunkHeader {
            first_event_record_number,
            last_event_record_number,
            first_event_record_id,
            last_event_record_id,
            header_size,
            last_event_record_data_offset,
            free_space_offset,
            events_checksum,
            header_chunk_checksum,
            flags,
            template_offsets,
            strings_offsets,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ensure_env_logger_initialized;
    use crate::evtx_parser::EVTX_CHUNK_SIZE;
    use crate::evtx_parser::EVTX_FILE_HEADER_SIZE;

    use std::io::Cursor;

    #[test]
    fn slack_accepts_zero_and_qualifiers_but_rejects_unreadable_fields() {
        use serde_json::json;
        let usable = |id, channel| {
            slack_has_event_identity(&json!({
                "Event": {"System": {"EventID": id, "Channel": channel}}
            }))
        };
        assert!(usable(json!(0), json!("Application")));
        assert!(usable(
            json!({"#attributes": {"Qualifiers": 0}, "#text": "1000"}),
            json!("Application")
        ));
        assert!(!usable(json!("bad"), json!("Application")));
        assert!(!usable(json!(1), json!("  ")));
        assert!(!usable(json!(null), json!("System")));
    }

    #[test]
    fn test_parses_evtx_chunk_header() {
        ensure_env_logger_initialized();
        let evtx_file = include_bytes!("../samples/security.evtx");
        let chunk_header =
            &evtx_file[EVTX_FILE_HEADER_SIZE..EVTX_FILE_HEADER_SIZE + EVTX_CHUNK_HEADER_SIZE];

        let mut cursor = Cursor::new(chunk_header);

        let chunk_header = EvtxChunkHeader::from_reader(&mut cursor).unwrap();

        let expected = EvtxChunkHeader {
            first_event_record_number: 1,
            last_event_record_number: 91,
            first_event_record_id: 1,
            last_event_record_id: 91,
            header_size: 128,
            last_event_record_data_offset: 64928,
            free_space_offset: 65376,
            events_checksum: 4_252_479_141,
            header_chunk_checksum: 978_805_790,
            flags: ChunkFlags::EMPTY,
            strings_offsets: vec![0_u32; 64],
            template_offsets: vec![0_u32; 32],
        };

        assert_eq!(
            chunk_header.first_event_record_number,
            expected.first_event_record_number
        );
        assert_eq!(
            chunk_header.last_event_record_number,
            expected.last_event_record_number
        );
        assert_eq!(
            chunk_header.first_event_record_id,
            expected.first_event_record_id
        );
        assert_eq!(
            chunk_header.last_event_record_id,
            expected.last_event_record_id
        );
        assert_eq!(chunk_header.header_size, expected.header_size);
        assert_eq!(
            chunk_header.last_event_record_data_offset,
            expected.last_event_record_data_offset
        );
        assert_eq!(chunk_header.free_space_offset, expected.free_space_offset);
        assert_eq!(chunk_header.events_checksum, expected.events_checksum);
        assert_eq!(
            chunk_header.header_chunk_checksum,
            expected.header_chunk_checksum
        );
        assert!(!chunk_header.strings_offsets.is_empty());
        assert!(!chunk_header.template_offsets.is_empty());
    }

    #[test]
    fn test_validate_checksum() {
        ensure_env_logger_initialized();
        let evtx_file = include_bytes!("../samples/security.evtx");
        let chunk_data =
            evtx_file[EVTX_FILE_HEADER_SIZE..EVTX_FILE_HEADER_SIZE + EVTX_CHUNK_SIZE].to_vec();

        let chunk = EvtxChunkData::new(chunk_data, false).unwrap();
        assert!(chunk.validate_checksum());
    }
}
