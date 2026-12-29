use crate::err::{DeserializationError, DeserializationResult as Result, WrappedIoError};

pub use byteorder::ReadBytesExt;
use winstructs::guid::Guid;

use crate::model::deserialized::*;
use std::io::Cursor;

use crate::binxml::deserializer::BinXmlDeserializer;
use crate::binxml::name::BinXmlNameRef;
use crate::binxml::value_variant::{BinXmlValue, BinXmlValueType};
use crate::utils::read_len_prefixed_utf16_string;

use log::{error, trace, warn};

use std::io::Seek;
use std::io::SeekFrom;

use crate::AnsiCodec;
use crate::evtx_chunk::EvtxChunk;

pub(crate) fn read_template_with_depth<'a>(
    cursor: &mut Cursor<&'a [u8]>,
    chunk: Option<&'a EvtxChunk<'a>>,
    ansi_codec: AnsiCodec,
    depth: usize,
) -> Result<BinXmlTemplateRef<'a>> {
    let instance_offset = cursor.position();
    trace!("TemplateInstance at {instance_offset}");

    let _ = try_read!(cursor, u8)?;
    let template_id = try_read!(cursor, u32)?;
    let template_definition_data_offset = try_read!(cursor, u32)?;

    // After a chunk is reused, an old instance in slack can point to an entirely
    // different template. Check the first DWORD of the template GUID, including
    // for nested EventData instances. Leave allocated and empty-page reads alone.
    if let Some(chunk) = chunk
        && let Some(free) = chunk.slack_start()
        && instance_offset >= free as u64
        && chunk
            .data
            .get(template_definition_data_offset as usize..)
            .and_then(|definition| definition.get(4..8))
            != Some(&template_id.to_le_bytes())
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "stale template reference in EVTX slack",
        )
        .into());
    }

    // Need to skip over the template data.
    if (cursor.position() as u32) == template_definition_data_offset {
        let template_header = read_template_definition_header(cursor)?;
        try_seek!(
            cursor,
            cursor.position() + u64::from(template_header.data_size),
            "Skip cached template"
        )?;
    }

    let number_of_substitutions = try_read!(cursor, u32)?;

    // Each descriptor needs four input bytes. An untrusted count must not reserve
    // more than the remaining input can hold; truncated descriptors still fail below.
    let remaining_bytes = (cursor.get_ref().len() as u64).saturating_sub(cursor.position());
    let descriptor_capacity = u64::from(number_of_substitutions).min(remaining_bytes / 4) as usize;
    let mut value_descriptors = Vec::with_capacity(descriptor_capacity);

    for _ in 0..number_of_substitutions {
        let size = try_read!(cursor, u16)?;
        let value_type_token = try_read!(cursor, u8)?;

        let value_type = BinXmlValueType::from_u8(value_type_token).ok_or(
            DeserializationError::InvalidValueVariant {
                value: value_type_token,
                offset: cursor.position(),
            },
        )?;

        // Empty
        let _ = try_read!(cursor, u8)?;

        value_descriptors.push(TemplateValueDescriptor { size, value_type })
    }

    trace!("{value_descriptors:?}");

    let mut substitution_array = Vec::with_capacity(value_descriptors.len());

    for descriptor in value_descriptors {
        let position_before_reading_value = cursor.position();
        trace!(
            "Offset `0x{offset:08x} ({offset})`: Substitution: {substitution:?}",
            offset = position_before_reading_value,
            substitution = descriptor.value_type,
        );
        let value = BinXmlValue::deserialize_value_type_with_depth(
            &descriptor.value_type,
            cursor,
            chunk,
            Some(descriptor.size),
            ansi_codec,
            depth,
        )?;

        trace!("\t {value:?}");
        // NullType can mean deleted substitution (and data need to be skipped)
        if value == BinXmlValue::NullType {
            trace!("\t Skipping `NullType` descriptor");
            try_seek!(
                cursor,
                cursor.position() + u64::from(descriptor.size),
                "NullType Descriptor"
            )?;
        }

        let current_position = cursor.position();
        let expected_position = position_before_reading_value + u64::from(descriptor.size);

        if expected_position != current_position {
            let diff = expected_position as i128 - current_position as i128;
            // This sometimes occurs with dirty samples, but it's usually still possible to recover the rest of the record.
            // Sometimes however the log will contain a lot of zero fields.
            warn!(
                "Read incorrect amount of data, cursor position is at {}, but should have ended up at {}, last descriptor was {:?}.",
                current_position, expected_position, descriptor
            );

            match u64::try_from(diff) {
                Ok(u64_diff) => {
                    try_seek!(cursor, current_position + u64_diff, "Broken record")?;
                }
                Err(_) => error!("Broken record"),
            }
        }
        substitution_array.push(BinXMLDeserializedTokens::Value(value));
    }

    Ok(BinXmlTemplateRef {
        template_def_offset: template_definition_data_offset,
        substitution_array,
    })
}

pub fn read_template_definition_header(
    cursor: &mut Cursor<&[u8]>,
) -> Result<BinXmlTemplateDefinitionHeader> {
    // If any of these fail we cannot reliably report the template information in error.
    let next_template_offset = try_read!(cursor, u32, "next_template_offset")?;
    let template_guid = try_read!(cursor, guid, "template_guid")?;
    // Data size includes the fragment header, element and end of file token;
    // except for the first 33 bytes of the template definition (above)
    let data_size = try_read!(cursor, u32, "template_data_size")?;

    Ok(BinXmlTemplateDefinitionHeader {
        next_template_offset,
        guid: template_guid,
        data_size,
    })
}

pub fn read_template_definition<'a>(
    cursor: &mut Cursor<&'a [u8]>,
    chunk: Option<&'a EvtxChunk<'a>>,
    ansi_codec: AnsiCodec,
) -> Result<BinXMLTemplateDefinition<'a>> {
    let header = read_template_definition_header(cursor)?;

    trace!(
        "Offset `0x{:08x}` - TemplateDefinition {}",
        cursor.position(),
        header
    );

    let template = match BinXmlDeserializer::read_binxml_fragment(
        cursor,
        chunk,
        Some(header.data_size),
        false,
        ansi_codec,
    ) {
        Ok(tokens) => BinXMLTemplateDefinition { header, tokens },
        Err(e) => {
            return Err(DeserializationError::FailedToDeserializeTemplate {
                template_id: header.guid,
                source: Box::new(e),
            });
        }
    };

    Ok(template)
}

pub fn read_entity_ref(cursor: &mut Cursor<&[u8]>) -> Result<BinXmlEntityReference> {
    trace!("Offset `0x{:08x}` - EntityReference", cursor.position());
    let name = BinXmlNameRef::from_stream(cursor)?;
    trace!("\t name: {name:?}");

    Ok(BinXmlEntityReference { name })
}

pub fn read_attribute(cursor: &mut Cursor<&[u8]>) -> Result<BinXMLAttribute> {
    trace!("Offset `0x{:08x}` - Attribute", cursor.position());
    let name = BinXmlNameRef::from_stream(cursor)?;

    Ok(BinXMLAttribute { name })
}

pub fn read_fragment_header(cursor: &mut Cursor<&[u8]>) -> Result<BinXMLFragmentHeader> {
    trace!("Offset `0x{:08x}` - FragmentHeader", cursor.position());
    let major_version = try_read!(cursor, u8, "fragment_header_major_version")?;
    let minor_version = try_read!(cursor, u8, "fragment_header_minor_version")?;
    let flags = try_read!(cursor, u8, "fragment_header_flags")?;
    Ok(BinXMLFragmentHeader {
        major_version,
        minor_version,
        flags,
    })
}

pub fn read_processing_instruction_target(
    cursor: &mut Cursor<&[u8]>,
) -> Result<BinXMLProcessingInstructionTarget> {
    trace!(
        "Offset `0x{:08x}` - ProcessingInstructionTarget",
        cursor.position(),
    );

    let name = BinXmlNameRef::from_stream(cursor)?;
    trace!("\tPITarget Name - {name:?}");
    Ok(BinXMLProcessingInstructionTarget { name })
}

pub fn read_processing_instruction_data(cursor: &mut Cursor<&[u8]>) -> Result<String> {
    trace!(
        "Offset `0x{:08x}` - ProcessingInstructionTarget",
        cursor.position(),
    );

    let data = try_read!(cursor, len_prefixed_utf_16_str, "pi_data")?.unwrap_or_default();
    trace!("PIData - {data}");
    Ok(data)
}

pub fn read_substitution_descriptor(
    cursor: &mut Cursor<&[u8]>,
    optional: bool,
) -> Result<TemplateSubstitutionDescriptor> {
    trace!(
        "Offset `0x{:08x}` - SubstitutionDescriptor<optional={}>",
        cursor.position(),
        optional
    );
    let substitution_index = try_read!(cursor, u16)?;
    let value_type_token = try_read!(cursor, u8)?;

    let value_type = BinXmlValueType::from_u8(value_type_token).ok_or(
        DeserializationError::InvalidValueVariant {
            value: value_type_token,
            offset: cursor.position(),
        },
    )?;

    let ignore = optional && (value_type == BinXmlValueType::NullType);

    Ok(TemplateSubstitutionDescriptor {
        substitution_index,
        value_type,
        ignore,
    })
}

pub fn read_open_start_element(
    cursor: &mut Cursor<&[u8]>,
    chunk: Option<&EvtxChunk>,
    has_attributes: bool,
    is_substitution: bool,
) -> Result<BinXMLOpenStartElement> {
    trace!(
        "Offset `0x{:08x}` - OpenStartElement<has_attributes={}, is_substitution={}>",
        cursor.position(),
        has_attributes,
        is_substitution
    );

    // According to https://github.com/libyal/libevtx/blob/master/documentation/Windows%20XML%20Event%20Log%20(EVTX).asciidoc
    // The dependency identifier is not present when the element start is used in a substitution token.
    if !is_substitution {
        let _dependency_identifier =
            try_read!(cursor, u16, "open_start_element_dependency_identifier")?;

        trace!(
            "\t Dependency Identifier - `0x{_dependency_identifier:04x} ({_dependency_identifier})`"
        );
    }

    let data_size = try_read!(cursor, u32, "open_start_element_data_size")?;

    // This is a heuristic, sometimes `dependency_identifier` is not present even though it should have been.
    // This will result in interpreting garbage bytes as the data size.
    // We try to recover from this situation by rolling back the cursor and trying again, without reading the `dependency_identifier`.
    // Without a `dependency_identifier` only 4 bytes were read, so rolling back 6 would move before this token.
    if !is_substitution
        && let Some(c) = chunk
        && data_size >= c.data.len() as u32
    {
        warn!(
            "Detected a case where `dependency_identifier` should not have been read. \
                 Trying to read again without it."
        );
        cursor.seek(SeekFrom::Current(-6)).map_err(|e| {
            WrappedIoError::io_error_with_message(
                e,
                "failed to skip when recovering from `dependency_identifier` hueristic",
                cursor,
            )
        })?;
        return read_open_start_element(cursor, chunk, has_attributes, true);
    }

    trace!("\t Data Size - {data_size}");
    let name = BinXmlNameRef::from_stream(cursor)?;
    trace!("\t Name - {name:?}");

    let _attribute_list_data_size = if has_attributes {
        try_read!(cursor, u32, "open_start_element_attribute_list_data_size")?
    } else {
        0
    };

    Ok(BinXMLOpenStartElement { data_size, name })
}

#[cfg(test)]
mod tests {
    use super::*;
    use encoding_rs::WINDOWS_1252;

    fn template_data(substitution_count: u32) -> Vec<u8> {
        // Flags, template ID, and an out-of-line template offset.
        let mut data = vec![0; 9];
        data.extend_from_slice(&substitution_count.to_le_bytes());
        data
    }

    #[test]
    fn a_sized_template_substitution_shares_the_fragment_depth_limit() {
        use crate::binxml::deserializer::MAX_BINXML_DEPTH;

        // One sized BinXML substitution containing only an end-of-stream token.
        let mut data = template_data(1);
        data.extend_from_slice(&[1, 0, 0x21, 0, 0]);
        for depth in [MAX_BINXML_DEPTH - 1, MAX_BINXML_DEPTH] {
            let mut cursor = Cursor::new(data.as_slice());
            let result = read_template_with_depth(&mut cursor, None, WINDOWS_1252, depth);
            if depth == MAX_BINXML_DEPTH {
                assert!(matches!(
                    result,
                    Err(DeserializationError::UnexpectedIoError(_))
                ));
            } else {
                result.unwrap();
                assert_eq!(cursor.position(), data.len() as u64);
            }
        }
    }

    #[test]
    fn test_oversized_substitution_count_returns_error() {
        let data = template_data(u32::MAX);
        let mut cursor = Cursor::new(data.as_slice());
        let error = read_template_with_depth(&mut cursor, None, WINDOWS_1252, 0).unwrap_err();
        assert!(matches!(
            error,
            DeserializationError::FailedToReadToken { .. }
        ));
    }

    #[test]
    fn test_truncated_substitution_descriptors() {
        // Two descriptors need eight bytes, including each descriptor's reserved byte.
        for descriptor_bytes in 0..8 {
            let mut data = template_data(2);
            data.resize(data.len() + descriptor_bytes, 0);
            let mut cursor = Cursor::new(data.as_slice());
            let error = read_template_with_depth(&mut cursor, None, WINDOWS_1252, 0).unwrap_err();
            assert!(matches!(
                error,
                DeserializationError::FailedToReadToken { .. }
            ));
        }
    }

    #[test]
    fn test_substitution_counts_with_sufficient_input() {
        // Large counts are valid when the descriptors fit; there is no arbitrary count limit.
        for count in [0, 1, 4097] {
            let mut data = template_data(count);
            data.resize(data.len() + count as usize * 4, 0);
            let mut cursor = Cursor::new(data.as_slice());
            let template = read_template_with_depth(&mut cursor, None, WINDOWS_1252, 0).unwrap();
            assert_eq!(template.substitution_array.len(), count as usize);
            assert!(
                template.substitution_array.iter().all(|value| {
                    *value == BinXMLDeserializedTokens::Value(BinXmlValue::NullType)
                })
            );
            assert_eq!(cursor.position(), data.len() as u64);
        }
    }

    #[test]
    fn test_substitution_values_follow_descriptors() {
        let mut data = template_data(2);
        // Two UInt8 descriptors followed by their values.
        data.extend_from_slice(&[1, 0, 4, 0, 1, 0, 4, 0, 42, 99]);
        let mut cursor = Cursor::new(data.as_slice());
        let template = read_template_with_depth(&mut cursor, None, WINDOWS_1252, 0).unwrap();
        assert_eq!(
            template.substitution_array,
            vec![
                BinXMLDeserializedTokens::Value(BinXmlValue::UInt8Type(42)),
                BinXMLDeserializedTokens::Value(BinXmlValue::UInt8Type(99)),
            ]
        );
        assert_eq!(cursor.position(), data.len() as u64);
    }
}
