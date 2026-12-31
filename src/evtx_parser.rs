use crate::err::{ChunkError, EvtxError, InputError, Result};

use crate::evtx_chunk::{EVTX_CHUNK_HEADER_SIZE, EvtxChunkData};
use crate::evtx_file_header::EvtxFileHeader;
use crate::evtx_record::SerializedEvtxRecord;
#[cfg(feature = "multithreading")]
use rayon::prelude::*;

use log::trace;

use log::{debug, info, warn};
use std::fs::File;
use std::io::{self, Cursor, Read, Seek, SeekFrom};

use crate::AnsiCodec;
use crate::EvtxRecord;
use encoding_rs::WINDOWS_1252;
use std::cmp::max;
use std::fmt;
use std::fmt::Debug;
use std::iter::{IntoIterator, Iterator};
use std::path::Path;
use std::sync::Arc;

pub const EVTX_CHUNK_SIZE: usize = 65536;
pub const EVTX_FILE_HEADER_SIZE: usize = 4096;

// Stable shim until https://github.com/rust-lang/rust/issues/59359 is merged.
// Taken from proposed std code.
pub trait ReadSeek: Read + Seek {
    fn tell(&mut self) -> io::Result<u64> {
        self.stream_position()
    }
    fn stream_len(&mut self) -> io::Result<u64> {
        let old_pos = self.tell()?;
        let len = self.seek(SeekFrom::End(0))?;

        // Avoid seeking a third time when we were already at the end of the
        // stream. The branch is usually way cheaper than a seek operation.
        if old_pos != len {
            self.seek(SeekFrom::Start(old_pos))?;
        }

        Ok(len)
    }
}

impl<T: Read + Seek> ReadSeek for T {}

/// Wraps a single `EvtxFileHeader`.
///
///
/// Example usage (single threaded):
///
/// ```rust
/// # use evtx::EvtxParser;
/// # let fp = std::path::PathBuf::from(format!("{}/samples/security.evtx", std::env::var("CARGO_MANIFEST_DIR").unwrap()));
///
///
/// let mut parser = EvtxParser::from_path(fp).unwrap();
///
/// for record in parser.records() {
///     match record {
///         Ok(r) => println!("Record {}\n{}", r.event_record_id, r.data),
///         Err(e) => eprintln!("{}", e),
///     }
/// }
///
///
/// ```
/// Example usage (multi-threaded):
///
/// ```rust
/// # use evtx::{EvtxParser, ParserSettings};
/// # let fp = std::path::PathBuf::from(format!("{}/samples/security.evtx", std::env::var("CARGO_MANIFEST_DIR").unwrap()));
///
///
/// let settings = ParserSettings::default().num_threads(0);
/// let mut parser = EvtxParser::from_path(fp).unwrap().with_configuration(settings);
///
/// for record in parser.records() {
///     match record {
///         Ok(r) => println!("Record {}\n{}", r.event_record_id, r.data),
///         Err(e) => eprintln!("{}", e),
///     }
/// }
///
/// ```
///
pub struct EvtxParser<T: ReadSeek> {
    data: T,
    header: EvtxFileHeader,
    config: Arc<ParserSettings>,
    /// The calculated_chunk_count is the: (<file size> - <header size>) / <chunk size>
    /// This is needed because the chunk count of an EVTX file can be larger than the u16
    /// value stored in the file header.
    calculated_chunk_count: u64,
}
impl<T: ReadSeek> Debug for EvtxParser<T> {
    fn fmt(&self, f: &mut fmt::Formatter) -> ::std::fmt::Result {
        f.debug_struct("EvtxParser")
            .field("header", &self.header)
            .field("config", &self.config)
            .finish()
    }
}

#[derive(Clone)]
pub struct ParserSettings {
    /// Controls the number of threads used for parsing chunks concurrently.
    num_threads: usize,
    /// If enabled, chunk with bad checksums will be skipped.
    validate_checksums: bool,
    /// If enabled, XML attributes will be separated in JSON
    /// into a separate field. Example:
    /// {
    ///   "EventID": {
    ///     "#attributes": {
    ///       "Qualifiers": 16384
    ///     },
    ///     "#text": 4111
    ///   }
    /// }
    ///
    /// Becomes:
    /// {
    ///   "EventID": 4111,
    ///   "EventID_attributes": {
    ///     "Qualifiers": 16384
    ///   }
    /// }
    separate_json_attributes: bool,
    /// If true, output will be indented.
    indent: bool,
    /// Controls the ANSI code page used to deserialize ANSI strings inside the xml document.
    ansi_codec: AnsiCodec,
    /// Flag to parse empty pages
    parse_empty_chunks: bool,
}

impl Debug for ParserSettings {
    fn fmt(&self, f: &mut fmt::Formatter) -> ::std::fmt::Result {
        f.debug_struct("ParserSettings")
            .field("num_threads", &self.num_threads)
            .field("validate_checksums", &self.validate_checksums)
            .field("separate_json_attributes", &self.separate_json_attributes)
            .field("indent", &self.indent)
            .field("ansi_codec", &self.ansi_codec.name())
            .field("parse_empty_chunks", &self.parse_empty_chunks)
            .finish()
    }
}

impl PartialEq for ParserSettings {
    fn eq(&self, other: &ParserSettings) -> bool {
        self.ansi_codec.name() == other.ansi_codec.name()
            && self.num_threads == other.num_threads
            && self.validate_checksums == other.validate_checksums
            && self.separate_json_attributes == other.separate_json_attributes
            && self.indent == other.indent
            && self.parse_empty_chunks == other.parse_empty_chunks
    }
}

impl Default for ParserSettings {
    fn default() -> Self {
        ParserSettings {
            num_threads: 0,
            validate_checksums: false,
            separate_json_attributes: false,
            indent: true,
            ansi_codec: WINDOWS_1252,
            parse_empty_chunks: false,
        }
    }
}

impl ParserSettings {
    pub fn new() -> Self {
        ParserSettings::default()
    }

    /// Sets the number of worker threads.
    /// `0` will let rayon decide.
    ///
    #[cfg(feature = "multithreading")]
    pub fn num_threads(mut self, num_threads: usize) -> Self {
        self.num_threads = if num_threads == 0 {
            rayon::current_num_threads()
        } else {
            num_threads
        };
        self
    }

    /// Does nothing and emits a warning when complied without multithreading.
    #[cfg(not(feature = "multithreading"))]
    pub fn num_threads(mut self, _num_threads: usize) -> Self {
        warn!("Setting num_threads has no effect when compiling without multithreading support.");

        self.num_threads = 1;
        self
    }

    /// Sets the [`AnsiCodec`] used to decode ANSI strings.
    pub fn ansi_codec(mut self, ansi_codec: AnsiCodec) -> Self {
        self.ansi_codec = ansi_codec;

        self
    }

    pub fn validate_checksums(mut self, validate_checksums: bool) -> Self {
        self.validate_checksums = validate_checksums;

        self
    }

    pub fn separate_json_attributes(mut self, separate: bool) -> Self {
        self.separate_json_attributes = separate;

        self
    }

    /// Recover records from empty chunks, chunk slack and chunks with reset boundaries.
    /// A fully cleared fixed chunk header can also be recovered when checksum
    /// validation is disabled and the chunk body contains plausible records.
    ///
    /// For a complete recovery flag, treat both `RecordAllocation::EmptyPage`
    /// and `RecordAllocation::Slack` as recovered. Slack can contain stale
    /// templates. A readable channel and numeric event ID do not guarantee
    /// that every payload field is intact.
    ///
    /// File-level iterators compare reused buffer positions against recent
    /// allocated bytes. When the first chunk has candidates they also check
    /// the file tail (one chunk, or up to 1 MiB when the log has wrapped).
    /// This bounded check cannot catch arbitrary copies elsewhere in the file.
    /// Iterating a single chunk only compares records in that chunk.
    pub fn parse_empty_chunks(mut self, parse_empty_chunks: bool) -> Self {
        self.parse_empty_chunks = parse_empty_chunks;

        self
    }

    pub fn indent(mut self, pretty: bool) -> Self {
        self.indent = pretty;

        self
    }

    /// Gets the current ansi codec
    pub fn get_ansi_codec(&self) -> AnsiCodec {
        self.ansi_codec
    }

    pub fn should_separate_json_attributes(&self) -> bool {
        self.separate_json_attributes
    }

    pub fn should_parse_empty_chunks(&self) -> bool {
        self.parse_empty_chunks
    }

    pub fn should_indent(&self) -> bool {
        self.indent
    }

    pub fn should_validate_checksums(&self) -> bool {
        self.validate_checksums
    }

    pub fn get_num_threads(&self) -> &usize {
        &self.num_threads
    }
}

impl EvtxParser<File> {
    /// Attempts to load an evtx file from a given path, will fail if the path does not exist,
    /// or if evtx header is invalid.
    pub fn from_path(path: impl AsRef<Path>) -> Result<Self> {
        let path = path
            .as_ref()
            .canonicalize()
            .map_err(|e| InputError::failed_to_open_file(e, &path))?;

        let f = File::open(&path).map_err(|e| InputError::failed_to_open_file(e, &path))?;

        let cursor = f;
        Self::from_read_seek(cursor)
    }
}

impl EvtxParser<Cursor<Vec<u8>>> {
    /// Attempts to load an evtx file from a given path, will fail the evtx header is invalid.
    pub fn from_buffer(buffer: Vec<u8>) -> Result<Self> {
        let cursor = Cursor::new(buffer);
        Self::from_read_seek(cursor)
    }
}

impl<T: ReadSeek> EvtxParser<T> {
    pub fn from_read_seek(mut read_seek: T) -> Result<Self> {
        let evtx_header = EvtxFileHeader::from_stream(&mut read_seek)?;

        // Because an event log can be larger than u16 MAX * EVTX_CHUNK_SIZE,
        // We need to calculate the chunk count instead of using the header value
        // this allows us to continue parsing events past the 4294901760 bytes of
        // chunk data
        let stream_size = ReadSeek::stream_len(&mut read_seek)?;
        let chunk_data_size: u64 =
            match stream_size.checked_sub(evtx_header.header_block_size.into()) {
                Some(c) => c,
                None => {
                    return Err(EvtxError::calculation_error(format!(
                        "Could not calculate valid chunk count because stream size is less \
                            than evtx header block size. (stream_size: {}, header_block_size: {})",
                        stream_size, evtx_header.header_block_size
                    )));
                }
            };
        let chunk_count = chunk_data_size / EVTX_CHUNK_SIZE as u64;

        debug!("EVTX Header: {evtx_header:#?}");
        Ok(EvtxParser {
            data: read_seek,
            header: evtx_header,
            config: Arc::new(ParserSettings::default()),
            calculated_chunk_count: chunk_count,
        })
    }

    pub fn with_configuration(mut self, configuration: ParserSettings) -> Self {
        self.config = Arc::new(configuration);
        self
    }

    /// Allocate a new chunk from the given data, at the offset expected by `chunk_number`.
    /// If the read chunk contains valid data, an `Ok(Some(EvtxChunkData))` will be returned.
    /// That includes a last chunk that the end of the file cuts off, as long as its header is
    /// whole. Its data is then shorter than a chunk, and the records that fit are read.
    /// If the read chunk contains invalid data (bad magic, bad checksum when `validate_checksum` is set to true),
    /// or if the file ends before the end of the chunk header, an `Err` is returned.
    /// If the read chunk is empty, `Ok(None)` will be returned.
    fn allocate_chunk(
        data: &mut T,
        chunk_number: u64,
        validate_checksum: bool,
        recover: bool,
    ) -> Result<Option<EvtxChunkData>> {
        let mut chunk_data = Vec::with_capacity(EVTX_CHUNK_SIZE);
        // Keep the seek in u64 even on 32-bit Windows, where the last chunk may
        // start beyond the 4 GiB boundary.
        let chunk_offset = chunk_number
            .checked_mul(EVTX_CHUNK_SIZE as u64)
            .and_then(|n| n.checked_add(EVTX_FILE_HEADER_SIZE as u64))
            .ok_or_else(|| EvtxError::calculation_error("EVTX chunk offset overflow".into()))?;

        trace!(
            "Offset `0x{chunk_offset:08x} ({chunk_offset})` - Reading chunk number `{chunk_number}`"
        );

        data.seek(SeekFrom::Start(chunk_offset))
            .map_err(|e| EvtxError::FailedToParseChunk {
                chunk_id: chunk_number,
                source: Box::new(ChunkError::FailedToSeekToChunk(e)),
            })?;

        let amount_read = data
            .take(EVTX_CHUNK_SIZE as u64)
            .read_to_end(&mut chunk_data)
            .map_err(|e| EvtxError::FailedToParseChunk {
                chunk_id: chunk_number,
                source: Box::new(ChunkError::FailedToReadChunk(e)),
            })?;

        if amount_read < EVTX_CHUNK_HEADER_SIZE {
            if chunk_data.starts_with(b"ElfChnk\0") {
                return Err(EvtxError::TruncatedChunkHeader {
                    chunk_id: chunk_number,
                    length: amount_read,
                });
            }
            return Err(EvtxError::incomplete_chunk(chunk_number));
        }

        // There might be empty chunks in the middle of a dirty file.
        if chunk_data.iter().all(|x| *x == 0) {
            return Ok(None);
        }

        if amount_read < EVTX_CHUNK_SIZE {
            warn!(
                "Chunk {chunk_number} is cut off by the end of the file after {amount_read} of \
                 its {EVTX_CHUNK_SIZE} bytes; reading the records that fit"
            );
        }

        EvtxChunkData::new_with_recovery(chunk_data, validate_checksum, recover)
            .map(Some)
            .map_err(|e| EvtxError::FailedToParseChunk {
                chunk_id: chunk_number,
                source: Box::new(e),
            })
    }

    /// Find the next chunk, staring at `chunk_number` (inclusive).
    /// If a chunk is found, returns the data of the chunk or the relevant error,
    /// and the number of that chunk.
    pub fn find_next_chunk(
        &mut self,
        mut chunk_number: u64,
    ) -> Option<(Result<EvtxChunkData>, u64)> {
        loop {
            match EvtxParser::allocate_chunk(
                &mut self.data,
                chunk_number,
                self.config.validate_checksums,
                self.config.should_parse_empty_chunks(),
            ) {
                Err(err) => {
                    // Past the last whole chunk is a chunk that the end of the file cuts off,
                    // which is read like the others, or the end of the file, or bytes that
                    // aren't a chunk.
                    let not_a_chunk = matches!(
                        &err,
                        EvtxError::FailedToParseChunk { source, .. } if matches!(
                            **source,
                            ChunkError::IncompleteChunk | ChunkError::FailedToParseChunkHeader(_)
                        )
                    );
                    let whole_chunks = self.calculated_chunk_count;
                    if chunk_number > whole_chunks || (chunk_number == whole_chunks && not_a_chunk)
                    {
                        return None;
                    } else {
                        return Some((Err(err), chunk_number));
                    }
                }
                Ok(None) => {
                    // We try to read past the `chunk_count` to allow for dirty files.
                    // But if we get an empty chunk, we need to keep looking.
                    // Increment and try again.
                    chunk_number = chunk_number.checked_add(1)?
                }
                Ok(Some(chunk)) => {
                    return Some((Ok(chunk), chunk_number));
                }
            };
        }
    }

    /// Return an iterator over all the chunks.
    /// Each chunk supports iterating over it's records in their un-serialized state
    /// (before they are converted to XML or JSON).
    pub fn chunks(&mut self) -> IterChunks<'_, T> {
        IterChunks {
            parser: self,
            current_chunk_number: 0,
        }
    }

    /// Consumes the parser, returning an iterator over all the chunks.
    /// Each chunk supports iterating over it's records in their un-serialized state
    /// (before they are converted to XML or JSON).
    pub fn into_chunks(self) -> IntoIterChunks<T> {
        IntoIterChunks {
            parser: self,
            current_chunk_number: 0,
        }
    }
    /// The first physical chunk may reuse the last buffer after log rotation.
    /// Only probe when it contains candidates, and bound extra I/O to one
    /// chunk for a linear file or a 1 MiB tail for a wrapped file. A failed
    /// probe cannot suppress an event. Normal iteration reports read errors.
    fn seed_slack_history(&mut self, history: &mut crate::evtx_chunk::SlackHistory) {
        let count = self.calculated_chunk_count;
        let lookback = if self.header.first_chunk_number > 0 {
            16
        } else {
            1
        };
        for idx in count.saturating_sub(lookback).max(1)..count {
            if idx > ((usize::MAX - EVTX_FILE_HEADER_SIZE) / EVTX_CHUNK_SIZE) as u64 {
                break;
            }
            if let Ok(Some(chunk)) = Self::allocate_chunk(
                &mut self.data,
                idx,
                self.config.should_validate_checksums(),
                false,
            ) {
                history.remember(&chunk);
            }
        }
    }

    /// Return an iterator over all the records.
    /// Records will be mapped `f`, which must produce owned data from the records.
    pub fn serialized_records<'a, U: Send>(
        &'a mut self,
        f: impl FnMut(Result<EvtxRecord<'_>>) -> Result<U> + Send + Sync + Clone + 'a,
    ) -> impl Iterator<Item = Result<U>> + 'a {
        // Retrieve parser settings here, while `self` is immutably borrowed.
        let num_threads = max(self.config.num_threads, 1);
        let chunk_settings = Arc::clone(&self.config);

        // `self` is mutably borrowed from here on.
        let mut chunks = self.chunks();
        let mut history = crate::evtx_chunk::SlackHistory::default();

        let records_per_chunk = std::iter::from_fn(move || {
            // Allocate some chunks in advance, so they can be parsed in parallel.
            let mut chunk_of_chunks = Vec::with_capacity(num_threads);

            for _ in 0..num_threads {
                if let Some((chunk, chunk_id)) = chunks.next_numbered() {
                    // Compare raw bytes in file order before dispatching to
                    // workers. The result must be independent of batch size.
                    let mut slack = std::collections::VecDeque::new();
                    if chunk_settings.should_parse_empty_chunks() {
                        let data = chunk.as_ref().ok();
                        let repeated_reset = history.is_repeated_reset(data);
                        if let Some(data) = data {
                            if !repeated_reset {
                                slack = data.header.slack_candidates(&data.data);
                                if chunk_id == 0 && !slack.is_empty() {
                                    chunks.parser.seed_slack_history(&mut history);
                                }
                                slack.retain(|&start| !history.contains(&data.data, start));
                            }
                            history.remember(data);
                        }
                    }
                    chunk_of_chunks.push((chunk_id, chunk, slack));
                };
            }

            // We only stop once no chunks can be allocated.
            if chunk_of_chunks.is_empty() {
                None
            } else {
                #[cfg(feature = "multithreading")]
                let chunk_iter = chunk_of_chunks.into_par_iter();

                #[cfg(not(feature = "multithreading"))]
                let chunk_iter = chunk_of_chunks.into_iter();

                // Serialize the records in each chunk.
                let iterators: Vec<Vec<Result<U>>> = chunk_iter
                    .map(|(chunk_id, chunk_res, slack)| match chunk_res {
                        Err(err) => vec![Err(err)],
                        Ok(mut chunk) => {
                            let chunk_records_res = chunk.parse(chunk_settings.clone());

                            match chunk_records_res {
                                Err(err) => vec![Err(EvtxError::FailedToParseChunk {
                                    chunk_id,
                                    source: Box::new(err),
                                })],
                                Ok(mut chunk_records) => chunk_records
                                    .iter_with_slack(slack)
                                    .map(f.clone())
                                    .collect(),
                            }
                        }
                    })
                    .collect();

                Some(iterators.into_iter().flatten())
            }
        });

        records_per_chunk.flatten()
    }

    /// Return an iterator over all the records.
    /// Records will be XML-formatted.
    pub fn records(&mut self) -> impl Iterator<Item = Result<SerializedEvtxRecord<String>>> + '_ {
        // '_ is required in the signature because the iterator is bound to &self.
        self.serialized_records(|record| record.and_then(|record| record.into_xml()))
    }

    /// Return an iterator over all the records.
    /// Records will be JSON-formatted.
    pub fn records_json(
        &mut self,
    ) -> impl Iterator<Item = Result<SerializedEvtxRecord<String>>> + '_ {
        self.serialized_records(|record| record.and_then(|record| record.into_json()))
    }

    /// Return an iterator over all the records.
    /// Records will have a `serde_json::Value` data attribute.
    pub fn records_json_value(
        &mut self,
    ) -> impl Iterator<Item = Result<SerializedEvtxRecord<serde_json::Value>>> + '_ {
        self.serialized_records(|record| record.and_then(|record| record.into_json_value()))
    }
}

pub struct IterChunks<'c, T: ReadSeek> {
    parser: &'c mut EvtxParser<T>,
    current_chunk_number: u64,
}

impl<T: ReadSeek> IterChunks<'_, T> {
    fn next_numbered(&mut self) -> Option<(Result<EvtxChunkData>, u64)> {
        let (chunk, number) = self.parser.find_next_chunk(self.current_chunk_number)?;
        self.current_chunk_number = number.checked_add(1)?;
        Some((chunk, number))
    }
}

impl<T: ReadSeek> Iterator for IterChunks<'_, T> {
    type Item = Result<EvtxChunkData>;
    fn next(&mut self) -> Option<Self::Item> {
        self.next_numbered().map(|(chunk, _)| chunk)
    }
}

pub struct IntoIterChunks<T: ReadSeek> {
    parser: EvtxParser<T>,
    current_chunk_number: u64,
}

impl<T: ReadSeek> Iterator for IntoIterChunks<T> {
    type Item = Result<EvtxChunkData>;
    fn next(&mut self) -> Option<<Self as Iterator>::Item> {
        info!("Chunk {}", self.current_chunk_number);
        match self.parser.find_next_chunk(self.current_chunk_number) {
            None => None,
            Some((chunk, chunk_number)) => {
                self.current_chunk_number = chunk_number.checked_add(1)?;

                Some(chunk)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(unused_variables)]

    use super::*;
    use crate::ensure_env_logger_initialized;
    use anyhow::anyhow;

    fn process_90_records(buffer: &'static [u8]) -> anyhow::Result<()> {
        let mut parser = EvtxParser::from_buffer(buffer.to_vec())?;

        for (i, record) in parser.records().take(90).enumerate() {
            match record {
                Ok(r) => {
                    assert_eq!(r.event_record_id, i as u64 + 1);
                }
                Err(e) => return Err(anyhow!("Error while reading record {}, {:?}", i, e)),
            }
        }

        Ok(())
    }

    // For clion profiler
    #[test]
    fn test_process_single_chunk() -> anyhow::Result<()> {
        ensure_env_logger_initialized();
        let evtx_file = include_bytes!("../samples/security.evtx");
        process_90_records(evtx_file)?;

        Ok(())
    }

    #[test]
    fn test_sample_2() {
        let evtx_file = include_bytes!("../samples/system.evtx");
        let mut parser = EvtxParser::from_buffer(evtx_file.to_vec()).unwrap();

        let records: Vec<_> = parser.records().take(10).collect();

        for (i, record) in records.iter().enumerate() {
            match record {
                Ok(r) => {
                    assert_eq!(
                        r.event_record_id,
                        i as u64 + 1,
                        "Parser is skipping records!"
                    );
                }
                Err(e) => panic!("Error while reading record {i}, {e:?}"),
            }
        }

        // It should be empty, and not a [].
        assert!(
            records[0]
                .as_ref()
                .unwrap()
                .data
                .contains("<Binary></Binary>")
        );
        assert!(
            records[1]
                .as_ref()
                .unwrap()
                .data
                .contains("<Binary>E107070003000C00110010001C00D6000000000000000000</Binary>")
        );
    }

    #[test]
    fn test_parses_first_10_records() {
        ensure_env_logger_initialized();
        let evtx_file = include_bytes!("../samples/security.evtx");
        let mut parser = EvtxParser::from_buffer(evtx_file.to_vec()).unwrap();

        for (i, record) in parser.records().take(10).enumerate() {
            match record {
                Ok(r) => {
                    assert_eq!(
                        r.event_record_id,
                        i as u64 + 1,
                        "Parser is skipping records!"
                    );
                }
                Err(e) => panic!("Error while reading record {i}, {e:?}"),
            }
        }
    }

    #[test]
    fn test_parses_records_from_different_chunks() {
        ensure_env_logger_initialized();
        let evtx_file = include_bytes!("../samples/security.evtx");
        let mut parser = EvtxParser::from_buffer(evtx_file.to_vec()).unwrap();

        for (i, record) in parser.records().take(1000).enumerate() {
            match record {
                Ok(r) => {
                    assert_eq!(r.event_record_id, i as u64 + 1);
                }
                Err(e) => println!("Error while reading record {i}, {e:?}"),
            }
        }
    }

    #[test]
    #[cfg(feature = "multithreading")]
    fn test_multithreading() {
        use std::collections::HashSet;

        ensure_env_logger_initialized();
        let evtx_file = include_bytes!("../samples/security.evtx");
        let mut parser = EvtxParser::from_buffer(evtx_file.to_vec()).unwrap();

        let mut record_ids = HashSet::new();
        for record in parser.records().take(1000) {
            match record {
                Ok(r) => {
                    record_ids.insert(r.event_record_id);
                }
                Err(e) => panic!("Error while reading record {e:?}"),
            }
        }

        assert_eq!(record_ids.len(), 1000);
    }

    /// `security.evtx` cut off `left` bytes into its last chunk with records (its 26th, which
    /// holds records 2202 to 2261 and its free space from offset 46472): the IDs of the records
    /// read, and the errors.
    fn records_of_cut_off_log(left: usize, settings: ParserSettings) -> (Vec<u64>, Vec<EvtxError>) {
        let evtx_file = include_bytes!("../samples/security.evtx");
        let end = EVTX_FILE_HEADER_SIZE + 25 * EVTX_CHUNK_SIZE + left;
        let mut parser = EvtxParser::from_buffer(evtx_file[..end].to_vec())
            .unwrap()
            .with_configuration(settings);
        let (mut ids, mut errors) = (Vec::new(), Vec::new());
        for record in parser.records() {
            match record {
                Ok(record) => ids.push(record.event_record_id),
                Err(error) => errors.push(error),
            }
        }
        (ids, errors)
    }

    #[test]
    fn last_chunk_cut_off_in_its_free_space_is_read() {
        ensure_env_logger_initialized();
        for left in [46472, EVTX_CHUNK_SIZE - 1000] {
            for settings in [
                ParserSettings::new(),
                // What is left holds all that the chunk's CRC32s cover.
                ParserSettings::new().validate_checksums(true),
                ParserSettings::new().parse_empty_chunks(true),
                ParserSettings::new().num_threads(1),
            ] {
                let (ids, errors) = records_of_cut_off_log(left, settings);
                assert!(errors.is_empty(), "{left}: {errors:?}");
                assert_eq!(ids, (1..=2261).collect::<Vec<_>>(), "{left}");
            }
        }
    }

    #[test]
    fn last_chunk_cut_off_in_its_records_is_read_up_to_the_cut() {
        ensure_env_logger_initialized();
        // The chunk's string table links to 3 strings, and its template table to a template,
        // that the end of the file cuts off. Records 2223 and 2231 start at 19264 and 24976.
        for (left, last, offset) in [(20_000, 2222, 19264), (25_536, 2230, 24976)] {
            for settings in [ParserSettings::new(), ParserSettings::new().num_threads(1)] {
                let (ids, errors) = records_of_cut_off_log(left, settings);
                assert_eq!(ids, (1..=last).collect::<Vec<_>>(), "{left}");
                let [EvtxError::TruncatedChunk { length, offset: at }] = &errors[..] else {
                    panic!("{left}: {errors:?}")
                };
                assert_eq!((*length, *at), (left as u64, offset));
            }
        }

        // The records' CRC32 covers bytes that are gone.
        let settings = ParserSettings::new().validate_checksums(true);
        let (ids, errors) = records_of_cut_off_log(25_536, settings);
        assert_eq!(ids, (1..=2201).collect::<Vec<_>>());
        assert!(
            matches!(
                &errors[..],
                [EvtxError::FailedToParseChunk { chunk_id: 25, source }]
                    if matches!(**source, ChunkError::InvalidChunkChecksum { .. })
            ),
            "{errors:?}"
        );
    }

    #[test]
    fn last_chunk_cut_off_between_two_records_or_in_a_record_header_reports_the_loss() {
        ensure_env_logger_initialized();
        // Record 2232 starts at 25656.
        for left in [25_656, 25_656 + 10] {
            let (ids, errors) = records_of_cut_off_log(left, ParserSettings::new());
            assert_eq!(ids, (1..=2231).collect::<Vec<_>>(), "{left}");
            let [EvtxError::TruncatedChunk { length, offset }] = &errors[..] else {
                panic!("{left}: {errors:?}")
            };
            assert_eq!((*length, *offset), (left as u64, 25_656));
            // Hayabusa writes the message to its error log.
            assert_eq!(
                errors[0].to_string(),
                format!(
                    "The file ends {left} bytes into its last chunk, so the records from chunk \
                     offset 25656 on are missing"
                )
            );
        }
    }

    #[test]
    fn last_chunk_cut_off_in_a_recognizable_header_reports_the_loss() {
        for left in [8, 511] {
            let (ids, errors) = records_of_cut_off_log(left, ParserSettings::new());
            assert!(matches!(errors.as_slice(),
                [EvtxError::TruncatedChunkHeader {chunk_id: 25, length}] if *length == left));
            assert_eq!(ids, (1..=2201).collect::<Vec<_>>());
        }
    }

    #[test]
    fn last_bytes_without_a_chunk_signature_are_ignored() {
        for left in [1, 7] {
            let (ids, errors) = records_of_cut_off_log(left, ParserSettings::new());
            assert!(errors.is_empty(), "{errors:?}");
            assert_eq!(ids, (1..=2201).collect::<Vec<_>>());
        }
    }

    #[test]
    fn a_chunk_beyond_four_gib_does_not_wrap_to_the_first_chunk() {
        let mut reader = Cursor::new(include_bytes!("../samples/security.evtx").as_slice());
        let result = EvtxParser::allocate_chunk(&mut reader, 65536, false, false);
        assert!(matches!(
            result,
            Err(EvtxError::FailedToParseChunk {
                chunk_id: 65536,
                ..
            })
        ));
        assert_eq!(
            reader.position(),
            (1u64 << 32) + EVTX_FILE_HEADER_SIZE as u64
        );
    }

    #[test]
    fn read_error_in_short_chunk_is_not_treated_as_eof() {
        struct FailingReader(Cursor<Vec<u8>>);
        impl Read for FailingReader {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                if self.0.position() >= EVTX_FILE_HEADER_SIZE as u64 {
                    return Err(io::Error::other("read failed"));
                }
                self.0.read(buf)
            }
        }
        impl Seek for FailingReader {
            fn seek(&mut self, offset: SeekFrom) -> io::Result<u64> {
                self.0.seek(offset)
            }
        }
        let data = include_bytes!("../samples/security.evtx");
        let reader = FailingReader(Cursor::new(data[..EVTX_FILE_HEADER_SIZE + 1000].to_vec()));
        let mut parser = EvtxParser::from_read_seek(reader).unwrap();
        let mut records = parser.records();
        assert!(
            matches!(records.next(), Some(Err(EvtxError::FailedToParseChunk {
            chunk_id: 0, source,
        })) if matches!(*source, ChunkError::FailedToReadChunk(_)))
        );
        assert!(records.next().is_none());
    }

    #[test]
    fn zeroes_after_the_last_whole_chunk_are_not_a_chunk() {
        ensure_env_logger_initialized();
        let evtx_file = include_bytes!("../samples/security.evtx");
        let end = EVTX_FILE_HEADER_SIZE + 26 * EVTX_CHUNK_SIZE;
        for extra in [100, 4096] {
            let mut data = evtx_file[..end].to_vec();
            data.resize(end + extra, 0);
            let mut parser = EvtxParser::from_buffer(data).unwrap();
            let records: Vec<_> = parser.records().collect();
            assert!(records.iter().all(Result::is_ok), "{extra}");
            assert_eq!(records.len(), 2261);
        }
    }

    #[test]
    fn test_file_with_only_a_single_chunk() {
        ensure_env_logger_initialized();
        let evtx_file = include_bytes!("../samples/new-user-security.evtx");
        let mut parser = EvtxParser::from_buffer(evtx_file.to_vec()).unwrap();
        assert_eq!(parser.records().count(), 4);
    }

    #[test]
    fn test_parses_chunk2() {
        ensure_env_logger_initialized();
        let evtx_file = include_bytes!("../samples/security.evtx");

        let mut chunk = EvtxChunkData::new(
            evtx_file[EVTX_FILE_HEADER_SIZE + EVTX_CHUNK_SIZE
                ..EVTX_FILE_HEADER_SIZE + 2 * EVTX_CHUNK_SIZE]
                .to_vec(),
            false,
        )
        .unwrap();

        assert!(chunk.validate_checksum());

        for record in chunk
            .parse(Arc::new(ParserSettings::default()))
            .unwrap()
            .iter()
        {
            record.unwrap();
        }
    }

    #[test]
    fn test_into_chunks() {
        ensure_env_logger_initialized();
        let evtx_file = include_bytes!("../samples/new-user-security.evtx");
        let parser = EvtxParser::from_buffer(evtx_file.to_vec()).unwrap();
        assert_eq!(parser.into_chunks().count(), 1);
    }

    #[test]
    fn test_into_json_value_records() {
        ensure_env_logger_initialized();
        let evtx_file = include_bytes!("../samples/new-user-security.evtx");
        let mut parser = EvtxParser::from_buffer(evtx_file.to_vec()).unwrap();

        let records: Vec<_> = parser.records_json_value().collect();

        for record in records {
            let record = record.unwrap();

            assert!(record.data.is_object());
            assert!(record.data.as_object().unwrap().contains_key("Event"));
        }
    }

    #[test]
    fn test_parse_event_with_zero_() {
        ensure_env_logger_initialized();
        let evtx_file = include_bytes!("../samples/new-user-security.evtx");
        let mut parser = EvtxParser::from_buffer(evtx_file.to_vec()).unwrap();

        let records: Vec<_> = parser.records_json_value().collect();

        for record in records {
            let record = record.unwrap();

            assert!(record.data.is_object());
            assert!(record.data.as_object().unwrap().contains_key("Event"));
        }
    }
}
