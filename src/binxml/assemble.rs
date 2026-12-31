use crate::err::{EvtxError, Result};

use crate::binxml::value_variant::BinXmlValue;
use crate::model::deserialized::{
    BinXMLDeserializedTokens, BinXmlTemplateRef, TemplateSubstitutionDescriptor,
};
use crate::model::xml::{XmlElementBuilder, XmlModel, XmlPIBuilder};
use crate::xml_output::BinXmlOutput;
use log::{debug, trace, warn};
use std::borrow::{BorrowMut, Cow};

use std::mem;

use crate::EvtxChunk;
use crate::binxml::name::{BinXmlName, BinXmlNameRef};
use crate::binxml::tokens::read_template_definition;
use std::io::{Cursor, Seek, SeekFrom};

pub fn parse_tokens<'a, T: BinXmlOutput>(
    tokens: Vec<BinXMLDeserializedTokens<'a>>,
    chunk: &'a EvtxChunk<'a>,
    visitor: &mut T,
) -> Result<()> {
    let expanded_tokens = expand_templates(tokens, chunk)?;
    let record_model = create_record_model(expanded_tokens, chunk)?;

    visitor.visit_start_of_stream()?;

    let mut stack = vec![];

    for owned_token in record_model {
        match owned_token {
            XmlModel::OpenElement(open_element) => {
                stack.push(open_element);
                visitor.visit_open_start_element(stack.last().ok_or({
                    EvtxError::FailedToCreateRecordModel(
                        "Invalid parser state - expected stack to be non-empty",
                    )
                })?)?;
            }
            XmlModel::CloseElement => {
                let close_element = stack.pop().ok_or({
                    EvtxError::FailedToCreateRecordModel(
                        "Invalid parser state - expected stack to be non-empty",
                    )
                })?;
                visitor.visit_close_element(&close_element)?
            }
            XmlModel::Value(s) => visitor.visit_characters(s)?,
            XmlModel::EndOfStream => {}
            XmlModel::StartOfStream => {}
            XmlModel::PI(pi) => visitor.visit_processing_instruction(&pi)?,
            XmlModel::EntityRef(entity) => visitor.visit_entity_reference(&entity)?,
        };
    }

    visitor.visit_end_of_stream()?;

    Ok(())
}

pub fn create_record_model<'a>(
    tokens: Vec<Cow<'a, BinXMLDeserializedTokens<'a>>>,
    chunk: &'a EvtxChunk<'a>,
) -> Result<Vec<XmlModel<'a>>> {
    let mut current_element: Option<XmlElementBuilder> = None;
    let mut current_pi: Option<XmlPIBuilder> = None;
    let mut model: Vec<XmlModel> = Vec::with_capacity(tokens.len());

    for token in tokens {
        // Handle all places where we don't care if it's an Owned or a Borrowed value.
        match token {
            Cow::Owned(BinXMLDeserializedTokens::FragmentHeader(_))
            | Cow::Borrowed(BinXMLDeserializedTokens::FragmentHeader(_)) => {}
            Cow::Owned(BinXMLDeserializedTokens::TemplateInstance(_))
            | Cow::Borrowed(BinXMLDeserializedTokens::TemplateInstance(_)) => {
                return Err(EvtxError::FailedToCreateRecordModel(
                    "Call `expand_templates` before calling this function",
                ));
            }
            Cow::Owned(BinXMLDeserializedTokens::AttributeList)
            | Cow::Borrowed(BinXMLDeserializedTokens::AttributeList) => {}

            Cow::Owned(BinXMLDeserializedTokens::CloseElement)
            | Cow::Borrowed(BinXMLDeserializedTokens::CloseElement) => {
                model.push(XmlModel::CloseElement);
            }

            Cow::Owned(BinXMLDeserializedTokens::CloseStartElement)
            | Cow::Borrowed(BinXMLDeserializedTokens::CloseStartElement) => {
                trace!("BinXMLDeserializedTokens::CloseStartElement");
                match current_element.take() {
                    None => {
                        return Err(EvtxError::FailedToCreateRecordModel(
                            "close start - Bad parser state",
                        ));
                    }
                    Some(builder) => model.push(XmlModel::OpenElement(builder.finish()?)),
                };
            }
            Cow::Owned(BinXMLDeserializedTokens::CDATASection)
            | Cow::Borrowed(BinXMLDeserializedTokens::CDATASection) => {
                return Err(EvtxError::FailedToCreateRecordModel(
                    "Unimplemented - CDATA",
                ));
            }
            Cow::Owned(BinXMLDeserializedTokens::CharRef)
            | Cow::Borrowed(BinXMLDeserializedTokens::CharRef) => {
                return Err(EvtxError::FailedToCreateRecordModel(
                    "Unimplemented - CharacterReference",
                ));
            }
            Cow::Owned(BinXMLDeserializedTokens::EntityRef(ref entity))
            | Cow::Borrowed(&BinXMLDeserializedTokens::EntityRef(ref entity)) => {
                model.push(XmlModel::EntityRef(expand_string_ref(&entity.name, chunk)?))
            }
            Cow::Owned(BinXMLDeserializedTokens::PITarget(ref name))
            | Cow::Borrowed(&BinXMLDeserializedTokens::PITarget(ref name)) => {
                let mut builder = XmlPIBuilder::new();
                if current_pi.is_some() {
                    warn!("PITarget without following PIData, previous target will be ignored.")
                }
                builder.name(expand_string_ref(&name.name, chunk)?);
                current_pi = Some(builder);
            }
            Cow::Owned(BinXMLDeserializedTokens::PIData(data)) => match current_pi.take() {
                None => {
                    return Err(EvtxError::FailedToCreateRecordModel(
                        "PI Data without PI target - Bad parser state",
                    ));
                }
                Some(mut builder) => {
                    builder.data(Cow::Owned(data));
                    model.push(builder.finish());
                }
            },
            Cow::Borrowed(BinXMLDeserializedTokens::PIData(data)) => match current_pi.take() {
                None => {
                    return Err(EvtxError::FailedToCreateRecordModel(
                        "PI Data without PI target - Bad parser state",
                    ));
                }
                Some(mut builder) => {
                    builder.data(Cow::Borrowed(data));
                    model.push(builder.finish());
                }
            },
            Cow::Owned(BinXMLDeserializedTokens::Substitution(_))
            | Cow::Borrowed(BinXMLDeserializedTokens::Substitution(_)) => {
                return Err(EvtxError::FailedToCreateRecordModel(
                    "Call `expand_templates` before calling this function",
                ));
            }
            Cow::Owned(BinXMLDeserializedTokens::EndOfStream)
            | Cow::Borrowed(BinXMLDeserializedTokens::EndOfStream) => {
                model.push(XmlModel::EndOfStream)
            }
            Cow::Owned(BinXMLDeserializedTokens::StartOfStream)
            | Cow::Borrowed(BinXMLDeserializedTokens::StartOfStream) => {
                model.push(XmlModel::StartOfStream)
            }

            Cow::Owned(BinXMLDeserializedTokens::CloseEmptyElement)
            | Cow::Borrowed(BinXMLDeserializedTokens::CloseEmptyElement) => {
                trace!("BinXMLDeserializedTokens::CloseEmptyElement");
                match current_element.take() {
                    None => {
                        return Err(EvtxError::FailedToCreateRecordModel(
                            "close empty - Bad parser state",
                        ));
                    }
                    Some(builder) => {
                        model.push(XmlModel::OpenElement(builder.finish()?));
                        model.push(XmlModel::CloseElement);
                    }
                };
            }

            Cow::Owned(BinXMLDeserializedTokens::Attribute(ref attr))
            | Cow::Borrowed(&BinXMLDeserializedTokens::Attribute(ref attr)) => {
                trace!("BinXMLDeserializedTokens::Attribute(attr) - {attr:?}");
                if current_element.is_none() {
                    return Err(EvtxError::FailedToCreateRecordModel(
                        "attribute - Bad parser state",
                    ));
                }
                if let Some(builder) = current_element.as_mut() {
                    builder.attribute_name(expand_string_ref(&attr.name, chunk)?)
                }
            }
            Cow::Owned(BinXMLDeserializedTokens::OpenStartElement(ref elem))
            | Cow::Borrowed(&BinXMLDeserializedTokens::OpenStartElement(ref elem)) => {
                trace!(
                    "BinXMLDeserializedTokens::OpenStartElement(elem) - {:?}",
                    elem.name
                );
                let mut builder = XmlElementBuilder::new();
                builder.name(expand_string_ref(&elem.name, chunk)?);
                current_element = Some(builder);
            }
            Cow::Owned(BinXMLDeserializedTokens::Value(value)) => {
                trace!("BinXMLDeserializedTokens::Value(value) - {value:?}");
                match current_element {
                    None => match value {
                        BinXmlValue::EvtXml => {
                            return Err(EvtxError::FailedToCreateRecordModel(
                                "Call `expand_templates` before calling this function",
                            ));
                        }
                        _ => {
                            model.push(XmlModel::Value(Cow::Owned(value)));
                        }
                    },
                    Some(ref mut builder) => {
                        builder.attribute_value(Cow::Owned(value))?;
                    }
                }
            }
            Cow::Borrowed(BinXMLDeserializedTokens::Value(value)) => {
                trace!("BinXMLDeserializedTokens::Value(value) - {value:?}");
                match current_element {
                    None => match value {
                        BinXmlValue::EvtXml => {
                            return Err(EvtxError::FailedToCreateRecordModel(
                                "Call `expand_templates` before calling this function",
                            ));
                        }
                        _ => {
                            model.push(XmlModel::Value(Cow::Borrowed(value)));
                        }
                    },
                    Some(ref mut builder) => {
                        builder.attribute_value(Cow::Borrowed(value))?;
                    }
                }
            }
        }
    }

    Ok(model)
}

const BINXML_NAME_LINK_SIZE: u32 = 6;
/// Records nest only a few templates. A damaged template can contain itself, which never ends.
const MAX_TEMPLATE_DEPTH: usize = 32;
/// Shallow template DAGs stay within `MAX_TEMPLATE_DEPTH` while multiplying expansions and output
/// exponentially (Billion Laughs). Bound total expansions and emitted tokens per record.
const MAX_TEMPLATE_EXPANSIONS: usize = 4_096;
const MAX_EXPANDED_TOKENS: usize = 65_536;
// Descriptors and fragment wrappers also cost work even when they emit nothing.
const MAX_VISITED_TOKENS: usize = 2 * MAX_EXPANDED_TOKENS;

#[derive(Default)]
struct ExpansionBudget {
    template_expansions: usize,
    emitted_tokens: usize,
    visited_tokens: usize,
}

impl ExpansionBudget {
    fn visit_tokens(&mut self, count: usize) -> Result<()> {
        if count > MAX_VISITED_TOKENS - self.visited_tokens {
            return Err(EvtxError::FailedToCreateRecordModel(
                "Template traversal limit exceeded",
            ));
        }
        self.visited_tokens += count;
        Ok(())
    }
}

fn expand_string_ref<'a>(
    string_ref: &BinXmlNameRef,
    chunk: &'a EvtxChunk<'a>,
) -> Result<Cow<'a, BinXmlName>> {
    match chunk.string_cache.get_cached_string(string_ref.offset) {
        Some(s) => Ok(Cow::Borrowed(s)),
        None => {
            let mut cursor = Cursor::new(chunk.data);
            let cursor_ref = cursor.borrow_mut();
            let name_offset = string_ref.offset.checked_add(BINXML_NAME_LINK_SIZE).ok_or(
                EvtxError::FailedToCreateRecordModel("Invalid BinXML name offset"),
            )?;
            try_seek!(cursor_ref, name_offset, "Cache missed string")?;

            let string = BinXmlName::from_stream(cursor_ref)?;
            Ok(Cow::Owned(string))
        }
    }
}

fn expand_token_substitution<'a>(
    template: &mut BinXmlTemplateRef<'a>,
    substitution_descriptor: &TemplateSubstitutionDescriptor,
    chunk: &'a EvtxChunk<'a>,
    stack: &mut Vec<Cow<'a, BinXMLDeserializedTokens<'a>>>,
    depth: usize,
    budget: &mut ExpansionBudget,
) -> Result<()> {
    if substitution_descriptor.ignore {
        return Ok(());
    }

    let value = template
        .substitution_array
        .get_mut(substitution_descriptor.substitution_index as usize);

    if let Some(value) = value {
        let value = mem::replace(
            value,
            BinXMLDeserializedTokens::Value(BinXmlValue::NullType),
        );
        _expand_templates(Cow::Owned(value), chunk, stack, depth, budget)?;
    } else {
        _expand_templates(
            Cow::Owned(BinXMLDeserializedTokens::Value(BinXmlValue::NullType)),
            chunk,
            stack,
            depth,
            budget,
        )?;
    }

    Ok(())
}

fn expand_template<'a>(
    mut template: BinXmlTemplateRef<'a>,
    chunk: &'a EvtxChunk<'a>,
    stack: &mut Vec<Cow<'a, BinXMLDeserializedTokens<'a>>>,
    depth: usize,
    budget: &mut ExpansionBudget,
) -> Result<()> {
    if depth > MAX_TEMPLATE_DEPTH {
        return Err(EvtxError::FailedToCreateRecordModel(
            "Too many nested templates",
        ));
    }
    budget.template_expansions = budget.template_expansions.saturating_add(1);
    if budget.template_expansions > MAX_TEMPLATE_EXPANSIONS {
        return Err(EvtxError::FailedToCreateRecordModel(
            "Template expansion limit exceeded",
        ));
    }

    if let Some(template_def) = chunk
        .template_table
        .get_template(template.template_def_offset)
    {
        // We expect to find all the templates in the template cache.
        budget.visit_tokens(template_def.tokens.len())?;
        for token in template_def.tokens.iter() {
            if let BinXMLDeserializedTokens::Substitution(substitution_descriptor) = token {
                expand_token_substitution(
                    &mut template,
                    substitution_descriptor,
                    chunk,
                    stack,
                    depth,
                    budget,
                )?;
            } else {
                _expand_templates(Cow::Borrowed(token), chunk, stack, depth, budget)?;
            }
        }
    } else {
        // If the file was not closed correctly, there can be a template which was not found in the header.
        // In that case, we will try to read it directly from the chunk.
        debug!(
            "Template in offset {} was not found in cache",
            template.template_def_offset
        );

        let mut cursor = Cursor::new(chunk.data);

        let _ = cursor.seek(SeekFrom::Start(u64::from(template.template_def_offset)));
        let template_def =
            read_template_definition(&mut cursor, Some(chunk), chunk.settings.get_ansi_codec())?;

        budget.visit_tokens(template_def.tokens.len())?;
        for token in template_def.tokens {
            if let BinXMLDeserializedTokens::Substitution(ref substitution_descriptor) = token {
                expand_token_substitution(
                    &mut template,
                    substitution_descriptor,
                    chunk,
                    stack,
                    depth,
                    budget,
                )?;
            } else {
                _expand_templates(Cow::Owned(token), chunk, stack, depth, budget)?;
            }
        }
    };

    Ok(())
}

fn _expand_templates<'a>(
    token: Cow<'a, BinXMLDeserializedTokens<'a>>,
    chunk: &'a EvtxChunk<'a>,
    stack: &mut Vec<Cow<'a, BinXMLDeserializedTokens<'a>>>,
    depth: usize,
    budget: &mut ExpansionBudget,
) -> Result<()> {
    match token {
        // Owned values can be consumed when flatting, and passed on as owned.
        Cow::Owned(BinXMLDeserializedTokens::Value(BinXmlValue::BinXmlType(tokens))) => {
            budget.visit_tokens(tokens.len())?;
            for token in tokens.into_iter() {
                _expand_templates(Cow::Owned(token), chunk, stack, depth, budget)?;
            }
        }

        Cow::Borrowed(BinXMLDeserializedTokens::Value(BinXmlValue::BinXmlType(tokens))) => {
            budget.visit_tokens(tokens.len())?;
            for token in tokens.iter() {
                _expand_templates(Cow::Borrowed(token), chunk, stack, depth, budget)?;
            }
        }
        // Actual template handling.
        Cow::Owned(BinXMLDeserializedTokens::TemplateInstance(template)) => {
            expand_template(template, chunk, stack, depth + 1, budget)?;
        }
        Cow::Borrowed(BinXMLDeserializedTokens::TemplateInstance(template)) => {
            // This can happen if a template has a token which is:
            // 1. Another template.
            // 2. Is not a substitution (because they are `Owned` values).
            // We never actually see this in practice, so we don't mind paying for `clone` here.
            expand_template(template.clone(), chunk, stack, depth + 1, budget)?;
        }

        _ => {
            budget.emitted_tokens = budget.emitted_tokens.saturating_add(1);
            if budget.emitted_tokens > MAX_EXPANDED_TOKENS {
                return Err(EvtxError::FailedToCreateRecordModel(
                    "Template expansion limit exceeded",
                ));
            }
            stack.push(token);
        }
    }

    Ok(())
}

pub fn expand_templates<'a>(
    token_tree: Vec<BinXMLDeserializedTokens<'a>>,
    chunk: &'a EvtxChunk<'a>,
) -> Result<Vec<Cow<'a, BinXMLDeserializedTokens<'a>>>> {
    let mut budget = ExpansionBudget::default();
    budget.visit_tokens(token_tree.len())?;
    let mut stack = Vec::with_capacity(token_tree.len().min(MAX_EXPANDED_TOKENS));

    for token in token_tree {
        _expand_templates(Cow::Owned(token), chunk, &mut stack, 0, &mut budget)?
    }

    Ok(stack)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{EvtxChunkData, ParserSettings};
    use std::sync::Arc;

    #[test]
    fn template_visits_consume_the_remaining_record_budget() {
        let sample = include_bytes!("../../samples/security.evtx");
        let mut data = EvtxChunkData::new(sample[4096..4096 + 65536].to_vec(), true).unwrap();
        let mut chunk = data.parse(Arc::new(ParserSettings::default())).unwrap();
        let offset = chunk.data[384..512]
            .as_chunks::<4>()
            .0
            .iter()
            .copied()
            .map(u32::from_le_bytes)
            .find(|offset| *offset != 0)
            .unwrap();
        for cached in [true, false] {
            if !cached {
                chunk.template_table = crate::template_cache::TemplateCache::new();
            }
            let mut budget = ExpansionBudget::default();
            budget.visit_tokens(MAX_VISITED_TOKENS).unwrap();
            let mut output = Vec::new();
            let template = BinXmlTemplateRef {
                template_def_offset: offset,
                substitution_array: vec![],
            };
            let err = expand_template(template, &chunk, &mut output, 1, &mut budget).unwrap_err();
            assert!(matches!(
                err,
                EvtxError::FailedToCreateRecordModel("Template traversal limit exceeded")
            ));
            assert!(output.is_empty());
        }
    }

    #[test]
    fn an_invalid_name_offset_cannot_wrap_into_the_chunk_header() {
        let sample = include_bytes!("../../samples/security.evtx");
        let mut data = EvtxChunkData::new(sample[4096..4096 + 65536].to_vec(), true).unwrap();
        let chunk = data.parse(Arc::new(ParserSettings::default())).unwrap();
        let name = BinXmlNameRef { offset: u32::MAX };
        assert!(expand_string_ref(&name, &chunk).is_err());
    }

    // Build a minimal valid 64 KiB EVTX chunk whose template table forms a shallow DAG:
    // T_0 references T_1 `fanout` times, ..., T_{levels-1} references T_{levels},
    // and T_{levels} holds either a single NullType value or just EndOfStream.
    // Max nesting depth is only `levels` (well below MAX_TEMPLATE_DEPTH = 32).
    fn build_dag_chunk(levels: usize, fanout: usize, emit_leaf_token: bool) -> Vec<u8> {
        const CHUNK_SIZE: usize = 65536;
        let mut buf = vec![0u8; CHUNK_SIZE];
        buf[0..8].copy_from_slice(b"ElfChnk\0");
        // Write header fields so EvtxChunkData::parse accepts the chunk cleanly.
        buf[44..48].copy_from_slice(&512u32.to_le_bytes()); // last_event_record_data_offset
        buf[48..52].copy_from_slice(&512u32.to_le_bytes()); // free_space_offset

        let mut offsets = vec![0u32; levels + 1];
        let mut pos = 512usize;
        for i in (0..=levels).rev() {
            offsets[i] = pos as u32;
            let body_len = if i == levels {
                if emit_leaf_token { 2 + 1 } else { 1 } // Value(NullType) + EOS, or EOS
            } else {
                fanout * 14 + 1 // `fanout` TemplateInstance refs (10B header + 4B sub count) + EOS
            };
            let next = if i == levels { 0 } else { offsets[i + 1] };
            buf[pos..pos + 4].copy_from_slice(&next.to_le_bytes()); // next_template_offset
            // template_id (16 bytes) left zeroed at pos+4..pos+20
            buf[pos + 20..pos + 24].copy_from_slice(&(body_len as u32).to_le_bytes());
            let mut p = pos + 24;
            if i == levels {
                if emit_leaf_token {
                    buf[p] = 0x05; // BinXMLRawToken::Value
                    buf[p + 1] = 0x00; // BinXmlValueType::NullType
                    p += 2;
                }
                buf[p] = 0x00; // EndOfStream
            } else {
                let target = offsets[i + 1];
                for _ in 0..fanout {
                    buf[p] = 0x0c; // BinXMLRawToken::TemplateInstance
                    buf[p + 1] = 0x01; // resident=1
                    buf[p + 2..p + 6].copy_from_slice(&0u32.to_le_bytes()); // template_id prefix
                    buf[p + 6..p + 10].copy_from_slice(&target.to_le_bytes());
                    buf[p + 10..p + 14].copy_from_slice(&0u32.to_le_bytes()); // number_of_substitutions=0
                    p += 14;
                }
                buf[p] = 0x00; // EndOfStream
            }
            pos += 24 + body_len;
        }
        // Template table bucket 0 points to T_0 (at offset 384..512 in EVTX chunk header).
        buf[384..388].copy_from_slice(&offsets[0].to_le_bytes());
        buf
    }

    #[test]
    fn shallow_template_dag_is_rejected_before_exponential_expansion() {
        // 7 levels x fanout 4 = 4^7 = 16,384 leaves (21,845 expansions), depth only 7.
        for emit_leaf in [true, false] {
            let raw = build_dag_chunk(7, 4, emit_leaf);
            let mut chunk_data = EvtxChunkData::new(raw, false).unwrap();
            let chunk = chunk_data
                .parse(Arc::new(ParserSettings::default()))
                .unwrap();
            let root_offset = u32::from_le_bytes(chunk.data[384..388].try_into().unwrap());
            let root = vec![BinXMLDeserializedTokens::TemplateInstance(
                BinXmlTemplateRef {
                    template_def_offset: root_offset,
                    substitution_array: vec![],
                },
            )];
            let err = expand_templates(root, &chunk)
                .expect_err("expected shallow template DAG to hit expansion budget");
            assert!(
                err.to_string().contains("expansion limit"),
                "unexpected error (emit_leaf={emit_leaf}): {err}"
            );
        }
    }

    #[test]
    fn emitted_token_budget_stops_wide_template_amplification() {
        // Only 5 template expansions, but 4 * 17,000 = 68,000 leaf tokens (> MAX_EXPANDED_TOKENS).
        const CHUNK_SIZE: usize = 65536;
        let mut buf = vec![0u8; CHUNK_SIZE];
        buf[0..8].copy_from_slice(b"ElfChnk\0");
        buf[44..48].copy_from_slice(&512u32.to_le_bytes());
        buf[48..52].copy_from_slice(&512u32.to_le_bytes());

        let leaf_offset = 512usize;
        let leaf_count = 17_000usize;
        let leaf_body_len = leaf_count * 2 + 1;
        buf[leaf_offset + 20..leaf_offset + 24]
            .copy_from_slice(&(leaf_body_len as u32).to_le_bytes());
        let mut p = leaf_offset + 24;
        for _ in 0..leaf_count {
            buf[p] = 0x05; // Value
            buf[p + 1] = 0x00; // NullType
            p += 2;
        }
        buf[p] = 0x00; // EndOfStream

        let root_offset = leaf_offset + 24 + leaf_body_len;
        let fanout = 4usize;
        let root_body_len = fanout * 14 + 1;
        buf[root_offset..root_offset + 4].copy_from_slice(&(leaf_offset as u32).to_le_bytes());
        buf[root_offset + 20..root_offset + 24]
            .copy_from_slice(&(root_body_len as u32).to_le_bytes());
        let mut p = root_offset + 24;
        for _ in 0..fanout {
            buf[p] = 0x0c; // TemplateInstance
            buf[p + 1] = 0x01;
            buf[p + 2..p + 6].copy_from_slice(&0u32.to_le_bytes());
            buf[p + 6..p + 10].copy_from_slice(&(leaf_offset as u32).to_le_bytes());
            buf[p + 10..p + 14].copy_from_slice(&0u32.to_le_bytes());
            p += 14;
        }
        buf[p] = 0x00;

        buf[384..388].copy_from_slice(&(root_offset as u32).to_le_bytes());

        let mut chunk_data = EvtxChunkData::new(buf, false).unwrap();
        let chunk = chunk_data
            .parse(Arc::new(ParserSettings::default()))
            .unwrap();
        let root = vec![BinXMLDeserializedTokens::TemplateInstance(
            BinXmlTemplateRef {
                template_def_offset: root_offset as u32,
                substitution_array: vec![],
            },
        )];
        let err = expand_templates(root, &chunk)
            .expect_err("expected wide template amplification to hit emitted token budget");
        assert!(
            err.to_string().contains("expansion limit"),
            "unexpected error: {err}"
        );
    }
}
