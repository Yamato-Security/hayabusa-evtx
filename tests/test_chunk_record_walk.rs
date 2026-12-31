mod fixtures;
use evtx::{EvtxParser, ParserSettings, RecordAllocation};
use fixtures::*;

const CHUNK_START: usize = 0x1000;
const CHUNK_SIZE: usize = 0x10000;

fn read_u32(data: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(data[offset..offset + 4].try_into().unwrap())
}

fn read_u64(data: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes(data[offset..offset + 8].try_into().unwrap())
}

/// Offsets of the allocated records in a chunk, walked by record size.
fn record_offsets(chunk: &[u8]) -> Vec<usize> {
    let free_space = read_u32(chunk, 48) as usize;
    let mut offsets = vec![];
    let mut offset = 512;
    while offset < free_space {
        offsets.push(offset);
        offset += read_u32(chunk, offset + 4) as usize;
    }
    offsets
}

/// Recompute the event records checksum after the records were changed.
fn fix_records_checksum(chunk: &mut [u8]) {
    let free_space = read_u32(chunk, 48) as usize;
    let checksum = crc32fast::hash(&chunk[512..free_space]);
    chunk[52..56].copy_from_slice(&checksum.to_le_bytes());
}

/// Recompute the header checksum after the header was changed.
fn fix_header_checksum(chunk: &mut [u8]) {
    let mut hasher = crc32fast::Hasher::new();
    hasher.update(&chunk[..120]);
    hasher.update(&chunk[128..512]);
    let checksum = hasher.finalize();
    chunk[124..128].copy_from_slice(&checksum.to_le_bytes());
}

fn count_records(data: Vec<u8>) -> (usize, usize) {
    let mut parser = EvtxParser::from_buffer(data).unwrap();
    let (mut ok, mut errors) = (0, 0);
    for record in parser.records() {
        match record {
            Ok(_) => ok += 1,
            Err(_) => errors += 1,
        }
    }
    (ok, errors)
}

fn sample() -> Vec<u8> {
    std::fs::read(regular_sample()).unwrap()
}

#[test]
fn test_earlier_record_with_the_last_record_id_does_not_end_the_chunk() {
    ensure_env_logger_initialized();
    let expected = count_records(sample());
    assert_eq!(expected, (2261, 0));

    // Real Windows chunks can hold an earlier record with the same ID as the header's last
    // record ID. Give the third record of the first chunk that ID.
    let mut data = sample();
    let chunk = &mut data[CHUNK_START..CHUNK_START + CHUNK_SIZE];
    let offsets = record_offsets(chunk);
    assert_eq!(offsets.len(), 91);
    let last_record_id = read_u64(chunk, 32);
    chunk[offsets[2] + 8..offsets[2] + 16].copy_from_slice(&last_record_id.to_le_bytes());
    fix_records_checksum(chunk);

    assert_eq!(count_records(data), expected);
}

#[test]
fn test_walk_stops_after_the_last_record_when_free_space_starts_later() {
    ensure_env_logger_initialized();
    // Some producers write a free space offset past the last record. The walk must still end
    // at the header's last record offset instead of reading the slack after it as a record.
    // The third chunk has room for that and stale bytes in its slack.
    let mut data = sample();
    let start = CHUNK_START + 2 * CHUNK_SIZE;
    let chunk = &mut data[start..start + CHUNK_SIZE];
    let free_space = read_u32(chunk, 48) as usize;
    let extended = free_space + 256;
    assert!(extended <= CHUNK_SIZE);
    chunk[48..52].copy_from_slice(&(extended as u32).to_le_bytes());
    fix_records_checksum(chunk);
    fix_header_checksum(chunk);

    assert_eq!(count_records(data), (2261, 0));
}

#[test]
fn record_start_past_a_misaligned_last_offset_is_not_allocated() {
    let mut data = sample();
    let chunk = &mut data[CHUNK_START..CHUNK_START + CHUNK_SIZE];
    let offsets = record_offsets(chunk);
    let boundary = (offsets[offsets.len() - 2] + 8) as u32;
    chunk[44..48].copy_from_slice(&boundary.to_le_bytes());
    fix_header_checksum(chunk);
    assert_eq!(count_records(data), (2260, 0));
}

#[test]
fn missing_last_offset_uses_free_space_even_when_an_id_repeats() {
    let mut data = sample();
    let chunk = &mut data[CHUNK_START..CHUNK_START + CHUNK_SIZE];
    let offsets = record_offsets(chunk);
    let last_id = read_u64(chunk, 32);
    chunk[offsets[2] + 8..offsets[2] + 16].copy_from_slice(&last_id.to_le_bytes());
    chunk[44..48].copy_from_slice(&0u32.to_le_bytes());
    fix_records_checksum(chunk);
    fix_header_checksum(chunk);
    assert_eq!(count_records(data), (2261, 0));
}

#[test]
fn invalid_free_space_offset_fails_checksum_validation() {
    let data = sample();
    let mut chunk =
        evtx::EvtxChunkData::new(data[CHUNK_START..CHUNK_START + CHUNK_SIZE].to_vec(), true)
            .unwrap();
    for invalid in [0, u32::MAX] {
        chunk.header.free_space_offset = invalid;
        assert!(!chunk.validate_data_checksum());
    }
}

/// Apply `damage` to the first chunk of the sample, with the offsets of its 91 records.
fn sample_with_damaged_chunk(damage: impl FnOnce(&mut [u8], &[usize])) -> Vec<u8> {
    let mut data = sample();
    let chunk = &mut data[CHUNK_START..CHUNK_START + CHUNK_SIZE];
    let offsets = record_offsets(chunk);
    assert_eq!(offsets.len(), 91);
    damage(chunk, &offsets);
    fix_records_checksum(chunk);
    fix_header_checksum(chunk);
    data
}

#[test]
fn records_after_a_damaged_signature_are_returned() {
    for index in [0, 2, 89] {
        let data = sample_with_damaged_chunk(|chunk, offsets| {
            chunk[offsets[index]..offsets[index] + 2].copy_from_slice(b"XX");
        });
        assert_eq!(count_records(data), (2260, 1), "record {index}");
    }
}

#[test]
fn records_after_a_record_size_that_is_too_small_are_returned() {
    for size in [0_u32, 27] {
        let data = sample_with_damaged_chunk(|chunk, offsets| {
            chunk[offsets[2] + 4..offsets[2] + 8].copy_from_slice(&size.to_le_bytes());
        });
        assert_eq!(count_records(data), (2260, 1), "size {size}");
    }
}

/// A count alone cannot distinguish a real record from a false hit inside damaged data.
fn check_skipped_record(data: Vec<u8>, damaged: u64) {
    for recover_empty in [false, true] {
        let mut parser = EvtxParser::from_buffer(data[..CHUNK_START + CHUNK_SIZE].to_vec())
            .unwrap()
            .with_configuration(
                ParserSettings::default()
                    .parse_empty_chunks(recover_empty)
                    .validate_checksums(true),
            );
        let mut records = parser.records_json_value();
        for id in 1..=91_u64 {
            let record = records.next().expect("lost the rest of the chunk");
            if id == damaged {
                assert!(record.is_err(), "the damaged record must report an error");
                continue;
            }
            let row = record.unwrap();
            assert_eq!(row.allocation, RecordAllocation::Allocated);
            assert_eq!(row.event_record_id, id);
            assert_eq!(row.data["Event"]["System"]["EventRecordID"], id);
        }
        assert!(records.next().is_none());
    }
}

#[test]
fn oversized_record_cannot_hide_later_records() {
    for size in [u32::MAX, CHUNK_SIZE as u32, 28] {
        let data = sample_with_damaged_chunk(|chunk, offsets| {
            chunk[offsets[2] + 4..offsets[2] + 8].copy_from_slice(&size.to_le_bytes());
        });
        check_skipped_record(data, 3);
    }
    // These lengths fit in the chunk. One ends inside the next record, the
    // other skips precisely over it. Neither agrees with the trailing size.
    for extra in [0, 8] {
        let data = sample_with_damaged_chunk(|chunk, offsets| {
            let size = (offsets[4] - offsets[2] + extra) as u32;
            chunk[offsets[2] + 4..offsets[2] + 8].copy_from_slice(&size.to_le_bytes());
        });
        check_skipped_record(data, 3);
    }
}

#[test]
fn next_records_size_cannot_masquerade_as_a_trailer() {
    // Record 83 is 440 bytes and record 84 is 448. Extending 83 by eight
    // bytes puts 84's length exactly where 83's copied length would be.
    let data = sample_with_damaged_chunk(|chunk, offsets| {
        let size = (offsets[83] - offsets[82] + 8) as u32;
        assert_eq!(size, read_u32(chunk, offsets[83] + 4));
        chunk[offsets[82] + 4..offsets[82] + 8].copy_from_slice(&size.to_le_bytes());
    });
    check_skipped_record(data, 83);
}

#[test]
fn a_size_match_with_no_binxml_is_not_an_event() {
    for length in [28_usize, 40] {
        let data = sample_with_damaged_chunk(|chunk, offsets| {
            chunk[offsets[2]] = 0;
            let start = offsets[2] + 64;
            let bytes = &mut chunk[start..start + length];
            bytes.fill(0);
            bytes[..4].copy_from_slice(b"**\0\0");
            bytes[4..8].copy_from_slice(&(length as u32).to_le_bytes());
            bytes[length - 4..].copy_from_slice(&(length as u32).to_le_bytes());
        });
        check_skipped_record(data, 3);
    }
}

#[test]
fn a_bad_size_copy_alone_does_not_discard_a_readable_record() {
    let data = sample_with_damaged_chunk(|chunk, offsets| {
        chunk[offsets[3] - 4..offsets[3]].fill(0);
    });
    assert_eq!(count_records(data), (2261, 0));
}

#[test]
fn a_record_cannot_use_slack_to_finish_its_payload() {
    let data = sample_with_damaged_chunk(|chunk, offsets| {
        let free = offsets[90] as u32 + 32;
        chunk[48..52].copy_from_slice(&free.to_le_bytes());
    });
    assert_eq!(count_records(data), (2260, 1));
}

#[test]
fn torn_chunk_preserves_the_first_later_record_and_its_data() {
    // The previous record's declared size overlaps this record by eight bytes.
    // The chunk's ID range describes the old data, but the header and event agree.
    let mut parser = EvtxParser::from_path(sample_with_a_bad_checksum()).unwrap();
    let mut found = parser
        .records_json_value()
        .flatten()
        .filter(|record| record.event_record_id == 6_951_741);
    let record = found.next().expect("missing RDP disconnect");
    assert_eq!(record.data["Event"]["System"]["EventRecordID"], 6_951_741);
    assert_eq!(record.data["Event"]["System"]["EventID"], 103);
    assert_eq!(record.data["Event"]["EventData"]["ReasonCode"], 14);
    assert!(found.next().is_none());
}

#[test]
fn adjacent_damaged_records_are_skipped_with_one_error() {
    let data = sample_with_damaged_chunk(|chunk, offsets| {
        for index in [2, 3, 50] {
            chunk[offsets[index]..offsets[index] + 2].copy_from_slice(b"XX");
        }
    });
    // The search after the third record cannot see the damaged fourth one.
    assert_eq!(count_records(data), (2258, 2));
}

#[test]
fn a_signature_in_the_data_of_a_damaged_record_is_not_a_record() {
    // Sizes after the signature: too small (with 8 the size field is its own copy), past the end
    // of the chunk, the largest value, and one that fits but has no copy at its end.
    for size in [0_u32, 8, 27, CHUNK_SIZE as u32, u32::MAX, 40] {
        let data = sample_with_damaged_chunk(|chunk, offsets| {
            chunk[offsets[2]..offsets[2] + 2].copy_from_slice(b"XX");
            let inside = offsets[2] + 64;
            assert!(inside + 40 < offsets[3]);
            chunk[inside..inside + 4].copy_from_slice(b"**\0\0");
            chunk[inside + 4..inside + 8].copy_from_slice(&size.to_le_bytes());
            chunk[inside + 36..inside + 40].copy_from_slice(&[0xff; 4]);
        });
        assert_eq!(count_records(data), (2260, 1), "size {size}");
    }
}

#[test]
fn a_binary_value_past_the_end_of_the_chunk_is_an_error() {
    let data = sample_with_damaged_chunk(|chunk, offsets| {
        chunk[offsets[2]..offsets[2] + 2].copy_from_slice(b"XX");
        // The first value of a later record: 65535 bytes of binary data.
        chunk[offsets[50] + 42..offsets[50] + 46].copy_from_slice(&[0xff, 0xff, 0x0e, 0x00]);
    });
    assert_eq!(count_records(data), (2259, 2));
}

#[test]
fn a_damaged_last_record_ends_the_chunk() {
    // The slack after the free space offset holds a complete record, which is not allocated.
    let data = sample_with_damaged_chunk(|chunk, offsets| {
        let last = offsets[90];
        let previous = chunk[offsets[89]..last].to_vec();
        chunk[last..last + 2].copy_from_slice(b"XX");
        chunk[last + 2..last + 2 + previous.len()].copy_from_slice(&previous);
        chunk[48..52].copy_from_slice(&((last + 2) as u32).to_le_bytes());
    });
    assert_eq!(count_records(data), (2260, 1));
}

#[test]
fn a_template_that_contains_itself_is_an_error() {
    let data = sample_with_damaged_chunk(|chunk, offsets| {
        // The first record defines its template in place: a fragment header and a template
        // instance with the offset of the definition, which starts with a 24 byte header.
        let instance = offsets[0] + 24 + 4;
        let definition = read_u32(chunk, instance + 6);
        assert_eq!(chunk[instance], 0x0c);
        assert_eq!(definition as usize, instance + 10);

        // Replace the root element of the template with an instance of the same template
        // that has no substitutions, and an end of stream token.
        let root = definition as usize + 24 + 4;
        chunk.copy_within(instance..instance + 10, root);
        chunk[root + 10..root + 15].fill(0);
    });
    let (ok, errors) = count_records(data);

    assert!(errors > 0);
    assert_eq!(ok + errors, 2261);
}

// Retain the bytes of records 51-91 but mark them as free space.
fn shorten_first_chunk(chunk: &mut [u8], offsets: &[usize]) {
    chunk[16..24].copy_from_slice(&50u64.to_le_bytes());
    chunk[32..40].copy_from_slice(&50u64.to_le_bytes());
    chunk[44..48].copy_from_slice(&(offsets[49] as u32).to_le_bytes());
    chunk[48..52].copy_from_slice(&(offsets[50] as u32).to_le_bytes());
}

#[test]
fn recovers_records_past_free_space_offset() {
    let data = sample_with_damaged_chunk(shorten_first_chunk);
    let mut original =
        EvtxParser::from_buffer(sample()[..CHUNK_START + CHUNK_SIZE].to_vec()).unwrap();
    let expected: Vec<_> = original
        .records_json_value()
        .collect::<Result<_, _>>()
        .unwrap();
    for recover in [false, true] {
        let mut parser = EvtxParser::from_buffer(data[..CHUNK_START + CHUNK_SIZE].to_vec())
            .unwrap()
            .with_configuration(
                ParserSettings::default()
                    .parse_empty_chunks(recover)
                    .validate_checksums(true),
            );
        let records: Vec<_> = parser
            .records_json_value()
            .collect::<Result<_, _>>()
            .unwrap();
        assert_eq!(records.len(), if recover { 91 } else { 50 });
        for (index, row) in records.iter().enumerate() {
            let id = (index + 1) as u64;
            assert_eq!(row.event_record_id, id);
            assert_eq!(row.data, expected[index].data);
            assert_eq!(row.timestamp, expected[index].timestamp);
            assert_eq!(
                row.allocation,
                if index < 50 {
                    RecordAllocation::Allocated
                } else {
                    RecordAllocation::Slack
                }
            );
        }
    }
}

fn recovered_ids(data: Vec<u8>) -> Vec<u64> {
    let mut parser = EvtxParser::from_buffer(data[..CHUNK_START + CHUNK_SIZE].to_vec())
        .unwrap()
        .with_configuration(
            ParserSettings::default()
                .parse_empty_chunks(true)
                .validate_checksums(true),
        );
    parser
        .records_json_value()
        .map(|record| record.unwrap().event_record_id)
        .collect()
}

#[test]
fn slack_skips_bad_trailers_and_false_signatures() {
    let data = sample_with_damaged_chunk(|chunk, offsets| {
        shorten_first_chunk(chunk, offsets);
        // A valid-looking signature with a bad trailing size.
        chunk[offsets[89] - 4..offsets[89]].fill(0);
        // An oversized candidate near the end of the chunk.
        let start = read_u32(chunk, 48) as usize;
        assert!(start < CHUNK_SIZE - 8);
        chunk[CHUNK_SIZE - 8..CHUNK_SIZE - 4].copy_from_slice(b"**\0\0");
        chunk[CHUNK_SIZE - 4..].copy_from_slice(&u32::MAX.to_le_bytes());
    });
    let expected: Vec<_> = (1..=91).filter(|&id| id != 89).collect();
    assert_eq!(recovered_ids(data), expected);
}

#[test]
fn slack_skips_exact_allocated_copies_but_keeps_repeated_ids() {
    let data = sample_with_damaged_chunk(|chunk, offsets| {
        shorten_first_chunk(chunk, offsets);
        // Replace record 90 with an exact copy of allocated record 3.
        let record = chunk[offsets[2]..offsets[3]].to_vec();
        assert!(record.len() <= offsets[90] - offsets[89]);
        chunk[offsets[89]..offsets[90]].fill(0);
        chunk[offsets[89]..offsets[89] + record.len()].copy_from_slice(&record);
        // The header ID repeats, but record 91 has distinct event data.
        chunk[offsets[90] + 8..offsets[90] + 16].copy_from_slice(&3u64.to_le_bytes());
    });
    let mut expected: Vec<_> = (1..=89).collect();
    expected.push(3);
    assert_eq!(recovered_ids(data), expected);
}

#[test]
fn invalid_slack_record_does_not_hide_the_next_intact_record() {
    let data = sample_with_damaged_chunk(|chunk, offsets| {
        shorten_first_chunk(chunk, offsets);
        // This damaged candidate spans 88 through 90, including intact record 89.
        // Its framing matches, but it has an invalid template substitution count.
        let start = offsets[87];
        let end = offsets[90];
        let size = ((end - start) as u32).to_le_bytes();
        chunk[start + 4..start + 8].copy_from_slice(&size);
        chunk[end - 4..end].copy_from_slice(&size);
        chunk[start + 38..start + 42].copy_from_slice(&u32::MAX.to_le_bytes());
    });
    let expected: Vec<_> = (1..=91).filter(|&id| id != 88 && id != 90).collect();
    assert_eq!(recovered_ids(data), expected);
}

#[test]
fn slack_returns_only_one_copy_of_identical_recovered_bytes() {
    let data = sample_with_damaged_chunk(|chunk, offsets| {
        shorten_first_chunk(chunk, offsets);
        // Replace 90 with an exact copy of slack record 54.
        assert_eq!(offsets[54] - offsets[53], offsets[90] - offsets[89]);
        chunk.copy_within(offsets[53]..offsets[54], offsets[89]);
    });
    let expected: Vec<_> = (1..=91).filter(|&id| id != 90).collect();
    assert_eq!(recovered_ids(data), expected);
}

#[test]
fn stale_template_references_in_slack_are_not_events_or_errors() {
    // The last used chunk retains bytes from the previous chunk. Some of those
    // records still have a usable System template but their payload templates
    // no longer exist at the offsets in the new chunk.
    for threads in [1, 4] {
        let mut parser = EvtxParser::from_buffer(sample())
            .unwrap()
            .with_configuration(
                ParserSettings::default()
                    .num_threads(threads)
                    .parse_empty_chunks(true),
            );
        let ids = parser
            .records_json_value()
            .map(|row| row.unwrap().event_record_id)
            .collect::<Vec<_>>();
        assert_eq!(ids, (1..=2261).collect::<Vec<_>>());
    }
}

#[test]
fn slack_requires_readable_event_id_and_channel_names() {
    for field in ["Channel", "EventID"] {
        let data = sample_with_damaged_chunk(|chunk, offsets| {
            shorten_first_chunk(chunk, offsets);
            // A reused chunk can retain its template but overwrite some of
            // the referenced names. System then parses as an ordinary object.
            let encoded: Vec<_> = field.encode_utf16().flat_map(u16::to_le_bytes).collect();
            let pos = chunk
                .windows(encoded.len())
                .position(|bytes| bytes == encoded)
                .unwrap();
            chunk[pos] = b'X';
        });
        // Allocated rows are still available for manual inspection, but the
        // extra rows can no longer be identified as usable Windows events.
        assert_eq!(recovered_ids(data), (1..=50).collect::<Vec<_>>(), "{field}");
    }
}

#[test]
fn reused_chunk_buffers_do_not_duplicate_allocated_records_across_chunks() {
    let full = sample();
    let short = sample_with_damaged_chunk(shorten_first_chunk);
    let end = CHUNK_START + CHUNK_SIZE;
    for (first, second) in [(&full, &short), (&short, &full)] {
        let mut data = first[..end].to_vec();
        data.extend_from_slice(&second[CHUNK_START..end]);
        for threads in [1, 4] {
            let mut parser = EvtxParser::from_buffer(data.clone())
                .unwrap()
                .with_configuration(
                    ParserSettings::default()
                        .num_threads(threads)
                        .parse_empty_chunks(true),
                );
            let records = parser
                .records_json_value()
                .collect::<Result<Vec<_>, _>>()
                .unwrap();
            assert_eq!(records.len(), 91 + 50);
            assert!(
                records
                    .iter()
                    .all(|r| r.allocation == RecordAllocation::Allocated)
            );
        }
    }
}

#[test]
fn earlier_copies_cannot_hide_distinct_slack_or_leak_across_passes() {
    let end = CHUNK_START + CHUNK_SIZE;
    let mut data = sample()[..end].to_vec();
    // Some bytes can survive several chunk writes.
    let short = sample_with_damaged_chunk(shorten_first_chunk);
    data.extend_from_slice(&short[CHUNK_START..end]);
    let changed = sample_with_damaged_chunk(|chunk, offsets| {
        shorten_first_chunk(chunk, offsets);
        // Same position, size and ID, but a different record timestamp.
        chunk[offsets[59] + 16] ^= 1;
    });
    data.extend_from_slice(&changed[CHUNK_START..end]);
    let mut parser = EvtxParser::from_buffer(data).unwrap().with_configuration(
        ParserSettings::default()
            .num_threads(1)
            .parse_empty_chunks(true),
    );
    for _ in 0..2 {
        let recovered: Vec<_> = parser
            .records()
            .map(Result::unwrap)
            .filter(|row| row.allocation == RecordAllocation::Slack)
            .map(|row| row.event_record_id)
            .collect();
        assert_eq!(recovered, [60]);
    }
}

#[test]
fn recover_records_after_chunk_offsets_are_reset() {
    let data = sample_with_damaged_chunk(|chunk, _| {
        chunk[44..48].copy_from_slice(&512u32.to_le_bytes());
        chunk[48..52].copy_from_slice(&512u32.to_le_bytes());
    });
    check_reset_header_recovery(data, true);
}

#[test]
fn recover_records_after_fixed_chunk_header_is_cleared() {
    let mut data = sample();
    let chunk = &mut data[CHUNK_START..CHUNK_START + CHUNK_SIZE];
    chunk[..128].fill(0);
    fix_header_checksum(chunk);
    check_reset_header_recovery(data.clone(), false);
    // Only the last byte of unused padding is missing.
    check_reset_header_recovery(data[..CHUNK_START + CHUNK_SIZE - 1].to_vec(), false);

    // A caller requesting checksum validation must not get carved records
    // from a chunk whose original checksum cannot be validated.
    let mut parser = EvtxParser::from_buffer(data[..CHUNK_START + CHUNK_SIZE].to_vec())
        .unwrap()
        .with_configuration(
            ParserSettings::default()
                .parse_empty_chunks(true)
                .validate_checksums(true),
        );
    let records: Vec<_> = parser.records_json_value().collect();
    assert_eq!(records.len(), 1);
    assert!(records[0].is_err());
}

fn check_reset_header_recovery(data: Vec<u8>, validate_checksums: bool) {
    let mut original =
        EvtxParser::from_buffer(sample()[..CHUNK_START + CHUNK_SIZE].to_vec()).unwrap();
    let expected: Vec<_> = original
        .records_json_value()
        .collect::<Result<_, _>>()
        .unwrap();
    assert_eq!(expected.len(), 91);

    for recover in [false, true] {
        let end = data.len().min(CHUNK_START + CHUNK_SIZE);
        let mut parser = EvtxParser::from_buffer(data[..end].to_vec())
            .unwrap()
            .with_configuration(
                ParserSettings::default()
                    .parse_empty_chunks(recover)
                    .validate_checksums(validate_checksums),
            );
        if !recover {
            assert_eq!(
                parser.records_json_value().filter_map(Result::ok).count(),
                0
            );
            continue;
        }
        let recovered: Vec<_> = parser
            .records_json_value()
            .collect::<Result<_, _>>()
            .unwrap();
        assert_eq!(recovered.len(), expected.len());
        for (row, original) in recovered.iter().zip(&expected) {
            assert_eq!(row.allocation, RecordAllocation::Slack);
            assert_eq!(row.event_record_id, original.event_record_id);
            assert_eq!(row.timestamp, original.timestamp);
            assert_eq!(row.data, original.data);
        }
    }
}

#[test]
fn recovery_does_not_accept_arbitrary_invalid_chunk_magic() {
    let mut data = sample();
    data[CHUNK_START..CHUNK_START + 8].copy_from_slice(b"BADMAGIC");
    let mut parser = EvtxParser::from_buffer(data[..CHUNK_START + CHUNK_SIZE].to_vec())
        .unwrap()
        .with_configuration(ParserSettings::default().parse_empty_chunks(true));
    let records: Vec<_> = parser.records_json_value().collect();
    assert_eq!(records.len(), 1);
    assert!(records[0].is_err());
}

#[test]
fn adjacent_reset_chunks_with_identical_tables_and_records_are_recovered_once() {
    let mut data = sample_with_damaged_chunk(|chunk, _| {
        chunk[44..48].copy_from_slice(&512u32.to_le_bytes());
        chunk[48..52].copy_from_slice(&512u32.to_le_bytes());
    });
    let end = CHUNK_START + CHUNK_SIZE;
    data.truncate(end);
    data.extend_from_within(CHUNK_START..end);
    data[end..end + 128].fill(0);
    fix_header_checksum(&mut data[end..]);

    for (threads, trim) in [(1, 0), (4, 0), (1, 1), (4, 1)] {
        let mut parser = EvtxParser::from_buffer(data[..data.len() - trim].to_vec())
            .unwrap()
            .with_configuration(
                ParserSettings::default()
                    .num_threads(threads)
                    .parse_empty_chunks(true),
            );
        let records: Vec<_> = parser
            .records_json_value()
            .collect::<Result<_, _>>()
            .unwrap();
        assert!(
            records
                .iter()
                .all(|record| record.allocation == RecordAllocation::Slack)
        );
        assert_eq!(
            records
                .iter()
                .map(|record| record.event_record_id)
                .collect::<Vec<_>>(),
            (1..=91).collect::<Vec<_>>()
        );
    }
}

#[test]
fn cleared_header_without_a_readable_event_still_reports_invalid_magic() {
    let end = CHUNK_START + CHUNK_SIZE;
    let mut data = sample()[..end].to_vec();
    data[CHUNK_START..].fill(0);
    let frame = &mut data[CHUNK_START + 512..CHUNK_START + 552];
    frame[..4].copy_from_slice(b"**\0\0");
    frame[4..8].copy_from_slice(&40u32.to_le_bytes());
    frame[8..16].copy_from_slice(&1u64.to_le_bytes());
    frame[24..29].copy_from_slice(&[0xf, 1, 1, 0, 0xc]);
    frame[36..40].copy_from_slice(&40u32.to_le_bytes());
    fix_header_checksum(&mut data[CHUNK_START..]);

    // Leave one all-zero chunk between the intact chunk and the damaged one.
    // Batch indices and physical chunk numbers then differ even with four workers.
    let mut image = sample()[..end].to_vec();
    image.resize(end + CHUNK_SIZE, 0);
    image.extend_from_slice(&data[CHUNK_START..]);
    use evtx::err::{ChunkError, DeserializationError, EvtxError};
    for threads in [1, 4] {
        let mut parser = EvtxParser::from_buffer(image.clone())
            .unwrap()
            .with_configuration(
                ParserSettings::default()
                    .num_threads(threads)
                    .parse_empty_chunks(true),
            );
        let mut records = parser.records_json_value();
        for expected_id in 1..=91 {
            assert_eq!(
                records.next().unwrap().unwrap().event_record_id,
                expected_id
            );
        }
        assert!(matches!(
            records.next(),
            Some(Err(EvtxError::FailedToParseChunk { chunk_id: 2, source }))
                if matches!(
                    *source,
                    ChunkError::FailedToParseChunkHeader(
                        DeserializationError::InvalidEvtxChunkMagic { magic: [0, 0, 0, 0, 0, 0, 0, 0] }
                    )
                )
        ));
        assert!(records.next().is_none());
    }
}
