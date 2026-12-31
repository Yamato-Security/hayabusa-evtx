# Changelog

## [x.x.x - xxxx/xx/xx]

**Bug fixes:**

- Recover complete EVTX records from chunks with reset boundaries or a cleared fixed header, including a final chunk cut short in unused padding. Report chunk errors using the physical chunk number across worker batches. (#112) (@HeyAvijitRoy)
- Bound BinXML template expansion, output size in tokens, and the number of tokens visited per record, including optional substitutions that emit nothing. (#113) (@h4sec)
- Decode sized BinXML arrays within their declared byte range and preserve input-relative offsets in array-element errors. (#114) (@h4sec)

## [0.11.0 - 2026-12-29]

- Read the records in a last chunk that the end of the file cuts off, for example after an interrupted copy. They were dropped without an error. The records that fit are now read, and the records that the cut removes are reported once as `EvtxError::TruncatedChunk`. A cut in the chunk's free space loses no records and reports no error. A recognizable but incomplete chunk header is reported separately. Padding after the last whole chunk is ignored. [Hayabusa #2019](https://github.com/Yamato-Security/hayabusa/issues/2019)
- Stop at a string or template table offset that has already been read, so a cyclic `next_string` or `next_template_offset` chain in a corrupt chunk no longer hangs the parser at 100% CPU. (#110) (@h4sec)
- Limit nested BinXML fragments (`BinXmlType` values, including sized template substitutions) to 32 levels. A crafted record that nests them thousands of levels deep now returns an error instead of crashing the process with a stack overflow. (#111) (@h4sec)
- **Breaking:** `parse_empty_chunks(true)` (`evtx_dump --parse-empty-chunks`) now also recovers records from the slack after a chunk's free-space offset, such as older records left behind when Windows reuses a chunk buffer. They are marked with the new `RecordAllocation::Slack` variant (`SlackRecovery`), so callers that flag recovered records should treat both `EmptyPage` and `Slack` as recovered. A candidate needs a matching size and trailer, a plausible BinXML start, a template reference that still matches its definition and a readable channel and event ID. Exact copies of allocated records are skipped. (#108) (@HeyAvijitRoy)

## [0.10.2 - 2026-12-24]

- Keep 100 ns precision in record header timestamps and expose the original binary `SystemTime` alongside JSON data through `EvtxRecord::into_json_value_with_event_time()`. Serialized event fields keep their existing format.
- Continue parsing the allocated part of a chunk after a damaged record signature or length. Report the damaged record and resume at the next validated record, even when a torn write leaves stale record IDs in the chunk header. (#100)
- Handle malformed BinXML offsets, truncated values, recursive templates and invalid timestamps without panicking or reading into the next record. (#100)
- Update `quick-xml` to 0.43 and refresh the locked dependencies.

## [0.10.1 - 2026-12-02]

- Preserve Windows’ braced representation of binary GUIDs in JSON and XML, including each element of a GUID array. This restores exact matches for Security 4719 audit subcategory GUIDs. [Hayabusa #1972](https://github.com/Yamato-Security/hayabusa/issues/1972)
- Update `byteorder` to 1.5.1 and refresh the locked build and test dependencies.

## [0.10.0 - 2026-11-26] - Thanksgiving Release

- Bug fix: A chunk's record walk ended at the first record whose ID equals the header's `last_event_record_id`. Real Windows chunks can hold an earlier record with that same ID, so every record after it was dropped silently, and `parse_empty_chunks` could not bring them back. The walk now ends after the record at the header's last record offset (`last_event_record_data_offset`), as libevtx does. If the last offset is missing, the walk uses the free-space boundary. (#99)
- Bound template substitution reservations by the available input, prevent UTF-16 name length overflow in inline and cached names, and reject truncated inline names before advancing the cursor. (#95)
- **Breaking:** Replace the unmaintained `encoding` crate with `encoding_rs` ([RUSTSEC-2021-0153](https://rustsec.org/advisories/RUSTSEC-2021-0153)). `ParserSettings::ansi_codec` now takes `evtx::AnsiCodec` (`&'static encoding_rs::Encoding`). `evtx_dump --ansi-codec` accepts a WHATWG Encoding Standard label (case-insensitively, including aliases such as `cp1252`) and still defaults to `windows-1252`. Default windows-1252 output is byte-identical across the sample corpus. Labels follow the Encoding Standard, so `ascii` and `iso-8859-1` resolve to `windows-1252`; code pages outside that standard (`big5-2003`, `hz`, `mac-cyrillic`, `mac-roman`, `pua-mapped-binary`, and OEM pages such as `cp437`) are no longer accepted. (@YamatoSecurity)
- Updated Rust dependencies and replaced broad wildcard requirements with compatible version ranges. (#98) (@YamatoSecurity)

## [0.9.12 - 2026-09-12]

- Update crate dependencies to their latest stable versions, including `quick-xml` 0.42 (requires Rust 1.86 or newer), and adapt JSON serialization to its UTF-8 string API. (@YamatoSecurity)
- XML output now preserves carriage returns in text and tabs/newlines/carriage returns in attributes by escaping them as character references. (@YamatoSecurity)

## [0.9.11 - 2026-07-29]

- Bump all dependencies to their latest versions.

## [0.9.10 - 2026-07-16]

- Bug fix: Key `<ComplexData Name="X">Y</ComplexData>` elements (e.g. Kernel-Processor-Power EID 26) by their `Name` attribute, exactly like `<Data Name="X">`. They were previously serialized as generic attributed nodes, which under `--separate-json-attributes` collapsed duplicate `Name`s into an array and dropped the element values entirely. (#1520)

## [0.9.9 - 2026-07-04]

- Bump all dependencies to their latest versions (notably `thiserror` 1→2 and `criterion` 0.5→0.8).

## [0.9.8 - 2026-06-27]

- Bug fix: Render a present-but-empty named `<Data Name="X"></Data>` element as `""` instead of `null`, so consumers that distinguish an absent field from a present-but-empty one (e.g. Sigma `field: null` matching) behave correctly. (#90)

## [0.9.7 - 2026-04-29]

- Bump

## [0.9.6 - 2025-11-14]

- Bump

## [0.9.5 - 2025-10-27]

- Bug fix: When `validate_checksum ` is disabled, fix an infinite loop and memory leak when the data_size of an event is set to zero. (omerbenamram/evtx#264) (@fukusuket)

## [0.9.4 - 2025-09-23]

- Update crates

## [0.9.2 - 2025-06-03]

- Fixes `quick-xml` build errors. (#80) (@fukusket)

## [0.9.1 - 2025-05-21]

- Bump (@yamatosecurity)

## [0.9.0 - 2025-03-04]

- Updated to Rust edition 2024 (omerbenamram/evtx#250)

## [0.8.14 - 2024-02-20]

- Compiler warnings fixed. (@fukusuket)
- Updated crates

## [0.8.13 - 2024-12-23]

- Compiler warning fixed. (#73) (@fukusuket)
- Updated crates.

## [0.8.12 - 2024-11-04]

- JSON output order is now preserved. (omerbenamram/evtx#242)
- JSON now outputs fields that have the same name multiple times. Before, only the last one was outputted. (omerbenamram/evtx#245)

## [0.8.11 - 2024-10-30]

Fixed a compiler bug with `quick-xml` 0.37.0. Updated crates. (#67) (@fukusuket)

## [0.8.10 - 2024-08-16]

Merged the bug fixes and enhancements in the original [evtx 0.8.3](https://github.com/omerbenamram/evtx/releases/tag/v0.8.3) crate. (@hitenkoku)

## [0.8.9 - 2024-07-02]

Fixed a compiler error when using the latest `quick-xml`. (@hitenkoku)

## [0.8.8 - 2024-02-16]

Removed unused crates `serde` and `simplelog`.

## [0.8.7 - 2023-08-05]

Made it possible to reference the allocation field externally.
Updated crates.

## [0.8.6 - 2023-06-15]

Updated crates.

## [0.8.5 - 2023-03-11]

### Added

- Added recovery of entries from empty pages feature. - thanks to @forensicmatt (@hitenkoku) (#29)

### Removed

- Removed the generic lookup feature for fast grep searches as it slowed down performance.

## [0.8.4 - 2022-10-22]

### Changed

- Updated quick-xml to 0.27.1, and other crates. (@hitenkoku) (#20)

### Added

- Added a generic lookup feature for fast grep searches. (@hitenkoku) (#19) (omerbenamram/evtx#205)

## [0.8.3 - 2022-10-04]

### Changed

- Update quick-xml to 0.24.1+ (@hitenkoku) (#7 #9)

## [0.8.1 - 2022-09-09]

### Changed

- Changed collections::HashMap to hashbrown::HashMap for better performance. (@hitenkoku) (#3)

## [0.8.0 - 2022-08-29]

## Added

- A new feature for `evtx-dump` which allows selective dumping of event ranges.
- Added builds for apple silicon macs via cross compilation.

### Changed

- Ignore invalid header flags - thanks @Oskar65536
- Don't panic when a date has an invalid value (Use 1061.1.1 if raw value is 0,
  return an error otherwise) #209
- Use `insta` for snapshot testing
- Convert `#text` to an array if multiple elements with the same name exist

### Fixed

- https://github.com/omerbenamram/evtx/issues/201
- https://github.com/omerbenamram/evtx/issues/209
- https://github.com/omerbenamram/evtx/issues/221

## [0.7.2 - 2021-04-01]

### Changed

- Fix flags to be proper bitmasks and add no-CRC flag (#188) - thanks @Robo210

## [0.7.1 - 2021-03-26]

### Changed

- `fast-alloc` is no longer on by default, to support static MUSL builds for
  `evtx-dump` to enable it, build with `--features fast-alloc`.
- static binaries are now published for linux! take `evtx-dump` with you
  everywhere :)
- CI was migrated to github actions from azure pipelines.

## [0.6.9 - 2021-01-30]

### Fixed

- Fixed some imports which mistakingly imported serde internals.

## [0.6.8 - 2020-10-01]

### Fixed

- Allow for arbitrarily large EVTX files to parse correctly. (#128)

## [0.6.7 - 2020-08-28]

### Added

- calculated_chunk_count field to EvtxParser
- impl Debug for EvtxParser

### Changed

- Use calculated chunk count rather than header chunk count to continue parsing
  past 4294901760 bytes of chunk data.
- Moved function/error chunk indexes to u64 instead of u16 to allow for chunk
  indexes larger than u16 MAX

## [0.6.6 - 2020-01-22]

### Fixed

Another tiny fix where the parser might loop for very specific samples -
@codekoala thanks for the patch!

## [0.6.5 - 2020-01-14]

10% Speedup by using LTO on release.

### Changed

- Enabled link-time-optimizations.

## [0.6.4 - 2020-01-14]

This release should make `evtx_dump` 3 times faster on windows machines! Also -
about 25% faster on linux machines.

_NOTE_: this does not affect library code using `evtx`, only the binary target
`evtx_dump`.

If you are using `evtx` as a library, you might benefit significantly from
adapting a custom allocator!

### Changed

- Added `jemalloc`/`rpmalloc`(windows) to take advantage of smarter allocation
  management.
- Use buffered writing on `evtx_dump`.
- Better utilization of cached strings.

## [0.6.3 - 2020-01-11]

This version should be 10-15% faster!

### Fixed

- When using separate json attributes, if the element's value is empty, remove
  the empty mapping. #71

## [0.6.2 - 2019-12-17]

### Fixed

- An edge case where huge files could cause the parser to get stuck.

## [0.6.1 - 2019-12-05]

### Fixed

- A regression with `--seperate-json-attributes` caused by improvements in 0.6.0
  to JSON parsing for non-standard xml documents.

## [0.6.0 - 2019-11-26]

### Added

- Support for `EntityRef` nodes.

### Changed

- Error reporting should be better with this version.

### Fixed

- A bug where parser was accepting NUL bytes as strings.
- Fixed a bug where UTF-16 strings would yield more bytes after UTF-8 conversion
  and would be rejected.
- Support an edge case when some data might be missing from `OpenStartElement`
  node.
- A bug where XML records having multiple nodes with the same name will be
  incorrectly converted to JSON, ex.

```
<HTTPResponseHeadersInfo>
    <Header>HTTP/1.1 200 OK</Header>
    <Header>Connection: keep-alive</Header>
    <Header>Date: Thu, 18 May 2017 11:37:58 GMT</Header>
    <Header>Content-Length: 813</Header>
    <Header>Content-Type: application/pkix-crl</Header>
    <Header>Last-Modified: Tue, 02 May 2017 22:24:24 GMT</Header>
    <Header>ETag: 0x8D491A9FD112A27</Header>
    <Header>Server: Windows-Azure-Blob/1.0 Microsoft-HTTPAPI/2.0</Header>
    <Header>x-ms-request-id: 477c132d-0001-0045-443b-c49ae1000000</Header>
    <Header>x-ms-version: 2009-09-19</Header>
    <Header>x-ms-lease-status: unlocked</Header>
    <Header>x-ms-blob-type: BlockBlob</Header>
</HTTPResponseHeadersInfo>
```

Will now be converted to:

```json
{
  "HTTPResponseHeadersInfo": {
    "Header": "x-ms-blob-type: BlockBlob",
    "Header_1": "HTTP/1.1 200 OK",
    "Header_10": "x-ms-version: 2009-09-19",
    "Header_11": "x-ms-lease-status: unlocked",
    "Header_2": "Connection: keep-alive",
    "Header_3": "Date: Thu, 18 May 2017 11:37:58 GMT",
    "Header_4": "Content-Length: 813",
    "Header_5": "Content-Type: application/pkix-crl",
    "Header_6": "Last-Modified: Tue, 02 May 2017 22:24:24 GMT",
    "Header_7": "ETag: 0x8D491A9FD112A27",
    "Header_8": "Server: Windows-Azure-Blob/1.0 Microsoft-HTTPAPI/2.0",
    "Header_9": "x-ms-request-id: 477c132d-0001-0045-443b-c49ae1000000"
  }
}
```

## [0.5.1 - 2019-10-30]

### Fixed

- A bug which causes a panic (bounds check) on some corrupted records.

## [0.5.0 - 2019-10-07]

### Added

- `EvtxParser::records_json_value()` to allow working with records with a
  `serde_json::Value`. See `test_into_json_value_records` for an example.
- `EvtxRecord::into_output`, allowing serializing a record using a user-defined
  `BinXmlOutput` type.

### Changed

- `SerializedEvtxRecord` is now generic over it's `data`, allowing a simplified
  `BinXmlOutput` trait.

## [0.4.2 - 2019-09-05]

### Added

- `--separate_json_attributes` to allow producing a flat JSON structure.

### Changed

- updated deps.

## [0.4.0 - 2019-06-01]

File output is now supported by `evtx_dump`

### Added

- `--output` to allow writing to files, `--no-confirm-overwrite` to allow binary
  to overwrite existing files.

### Changed

- Logs are now printed to stderr instead of stdout
- Failure exit code is now `1` instead of `-1`
- Some of the structs used in parsing evtx have been moved to
  [`winstructs`](https://github.com/omerbenamram/winstructs)

## [0.3.3] - 2019-05-23

### Fixed

- A sneaky dbg! print found it's way into the release, added
  `#![deny(clippy:dbg_macro)]` to ensure this won't happen again.

## [0.3.2] - 2019-05-20

### Changed

- `EvtxParser::from_read_seek` is now public.
- updated deps.

## [0.3.1] - 2019-05-19

Implemented Ansi codecs!

### Added

- `--ansi-codec` to control the codec that will be used to decode ansi encoded
  strings inside the document.

### Fixed

- Parser will now print nicer messages when passed non-evtx files.

## [0.3.0] - 2019-05-14

This is a minor release due to the removal of `failure`.

### Added

- `--backtraces` to control backtraces in errors
- `-v, -vv, -vv` to control trace output in `evtx_dump`.

### Changed

- All errors in the crate are all of a uniform `evtx::err::Error` type. Errors
  are implemented with `snafu`, and are std compatible. In addition, errors now
  all contain backtraces.

### Fixed

- Parser will now correctly parse files which refer to binxml fragments as sized
  values. (#33)

## [0.2.6] - 2019-05-09

### Fixed

- Parser is less strict with samples that contain multiple EOF markers (inside
  nested XML fragments)

## [0.2.5] - 2019-05-03

This version is the first .2 version to have python support!

### Added

- `IntoIterChunks` for owned iteration over the chunks.

## [0.2.4] - 2019-05-01

### Added

- `--no-indent` flag for xml and json
- `--dont-show-record-number` to avoid printing records number.
- `-o jsonl` for JSON lines output (same as
  `-o json --no-indent --dont-show-record-number`).

### Fixed

- Parser is less strict in dirty samples which contain some amount of corrupted
  binxml data, and will try to recover the record.

- Don't unwrap on empty binxmlname elements.

## [0.2.2] - 2019-04-29

### Added

- Performance improvements. Parser should be ~15% faster (thanks @ohadravid)
- `--validate-checksums` flag to optionally be strict about checksum checks for
  chunk headers.

### Fixed

- Fixed missing data when parsing `StringArray` nodes. (thanks @ohadravid)
- Samples containing empty chunks (thanks @ohadravid)

## [0.2.1] - 2019-04-21

### Changed

- More API is now public, for use by library authors who want access to lower
  level primitives and types.

## [0.2.0] - 2019-04-20

This release contains some minor breaking changes to the API.

### Added

- Added JSON output support! JSON support is powered by serde and is zero-copy!
  This means there isn't much performance difference between the XML output and
  the JSON output.

- The deserializer is now lazy (thanks @ohadravid !). This will allow to perform
  some filtering on records based on their metadata before serializing them to
  save time.

### Changed

- Changed parallel iteration to rely only on `ParserSettings`, so
  `.parallel_records` has been removed.
- `EvtxParser` now needs to be mutable when deserializing records.
- When outputting target as XML, inner xml strings will be escaped, when using
  JSON, they will not be escaped.

### Fixed

- Parser will now coerce values of booleans which are not zero or one to true.

## [0.1.9] - 2019-04-19

### Added

- Now supporting `SystemTime`, floating types, and all numerical array types.

### Fixed

- strip nuls from ascii strings as well.

### Changed

- Now using `quick-xml`, which microbenchmarks show that is about 15-20% faster
  than `xml-rs`.

## [0.1.8] - 2019-04-18

### Fixed

- Removed trailing nul terminators from all strings.

### Changed

- Changed hex formatting padding.
- Changed binary output formatting to hexdump.

## [0.1.7] - 2019-04-18

### Fixed

- Range error when reading last chunk (#2)

### Changed

- Parser will now try to read more records even when surpassing the declared
  chunk number.

## [0.1.6] - 2019-04-13

### Fixed

- Fixed missing xml close tag (#1)

### Changed

- Removed `.unwrap()` from xml parsing code.

## [0.1.5] - 2019-04-02

### Added

- renamed associated binary to `evtx_dump`

### Fixed

- changed `assert_eq` to `debug_assert_eq`, to ensure the library won't crash in
  FFI.

## [0.1.4] - 2019-04-01

### Fixed

- A regression introduced from [#6](https://github.com/omerbenamram/evtx/pull/6)
  for files with a single chunk.

## [0.1.3] - 2019-04-01

### Changed

- Removed some uses on `.unwrap()` inside the records iterator, to communicate
  errors better.

### Fixed

- A bug with files that have only a single chunk failing at the end.

## [0.1.2] - 2019-03-31

### Added

- Multithreading support via rayon

### Changed

- Removed unsafe memory mapping code, use generics instead.

### Fixed

## [0.1.1] - 2019-03-30

### Added

### Changed

- Fixed a bug with chunk iteration

### Fixed

- Fixed a bug with chunk iteration

## [0.1.0] - 2019-03-30

Initial Release
