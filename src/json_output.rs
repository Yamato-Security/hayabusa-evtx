use crate::err::{SerializationError, SerializationResult};

use crate::ParserSettings;
use crate::binxml::value_variant::BinXmlValue;
use crate::model::xml::{BinXmlPI, XmlElement};
use crate::xml_output::BinXmlOutput;

use crate::binxml::name::BinXmlName;
use chrono::{DateTime, Utc};
use core::borrow::BorrowMut;
use log::trace;
use quick_xml::escape::unescape;
use serde_json::{Map, Value, json};
use std::borrow::Cow;

pub struct JsonOutput {
    map: Value,
    stack: Vec<String>,
    separate_json_attributes: bool,
    capture_event_time: bool,
    pub(crate) event_time: Option<DateTime<Utc>>,
}

impl JsonOutput {
    pub fn new(settings: &ParserSettings) -> Self {
        JsonOutput {
            map: Value::Object(Map::new()),
            stack: vec![],
            separate_json_attributes: settings.should_separate_json_attributes(),
            capture_event_time: false,
            event_time: None,
        }
    }

    pub(crate) fn with_event_time(settings: &ParserSettings) -> Self {
        Self {
            capture_event_time: true,
            ..Self::new(settings)
        }
    }

    /// Looks up the current path, will fill with empty objects if needed.
    fn get_or_create_current_path(&mut self) -> &mut Value {
        let mut v_temp = self.map.borrow_mut();

        for key in self.stack.iter() {
            // Current path does not exist yet, we need to create it.
            if v_temp.get(key).is_none() {
                // Can happen if we have
                // <Event>
                //    <System>
                //       <...>
                // since system has no attributes it has null and not an empty map.
                if v_temp.is_null() {
                    let mut map = Map::new();
                    map.insert(key.clone(), Value::Object(Map::new()));

                    *v_temp = Value::Object(map);
                } else if !v_temp.is_object() {
                    // This branch could only happen while `separate-json-attributes` was on,
                    // and a very non-standard xml structure is going on (character nodes between XML nodes)
                    //
                    // Example:
                    // ```
                    //  <URLCacheFlushInfo></URLCacheFlushInfo>&amp;quot&amp;<URLCacheResponseInfo></URLCacheResponseInfo>
                    // ```
                    // We shift the characters in to be consistent with regular json parser.
                    // The resulting JSON looks like:
                    // ```
                    // ...
                    //  "URLCacheResponseInfo": "\"",
                    //  "URLCacheResponseInfo_attributes": {
                    //      ...
                    //   }
                    // ...
                    // ```
                    let mut map = Map::new();
                    map.insert(key.clone(), v_temp.clone());

                    *v_temp = Value::Object(map);
                } else {
                    let current_object = v_temp
                        .as_object_mut()
                        .expect("!v_temp.is_object was matched above.");

                    current_object.insert(key.clone(), Value::Object(Map::new()));
                }
            }

            v_temp = v_temp.get_mut(key).expect("Loop above inserted this node.")
        }

        v_temp
    }

    fn get_current_parent(&mut self) -> &mut Value {
        // Make sure we are operating on created nodes.
        self.get_or_create_current_path();

        let mut v_temp = self.map.borrow_mut();

        for key in self.stack.iter().take(self.stack.len() - 1) {
            v_temp = v_temp
                .get_mut(key)
                .expect("Calling `get_or_create_current_path` ensures that the node was created")
        }

        v_temp
    }

    /// Like a regular node, but uses it's "Name" attribute.
    ///
    /// Handles both `<Data Name="X">Y</Data>` and `<ComplexData Name="X">Y</ComplexData>`
    /// (e.g. Kernel-Processor-Power EID 26), which both key their value by the `Name`
    /// attribute. Routing `ComplexData` here instead of the generic attributed-node path
    /// avoids the duplicate-key mangling that dropped values and collapsed the `Name`
    /// attributes into an array under `--separate-json-attributes` (issue #1520).
    fn insert_data_node(&mut self, element: &XmlElement) -> SerializationResult<()> {
        trace!("inserting data node {:?}", element);
        match element
            .attributes
            .iter()
            .find(|a| a.name.as_ref().as_str() == "Name")
        {
            Some(name) => {
                let data_key: Cow<'_, str> = name.value.as_ref().as_cow_str();

                self.insert_node_without_attributes(element, &data_key)
            }
            // No `Name` attribute: keep the element's own name so a value-less
            // `<Data>`/`<ComplexData>` is still represented rather than dropped.
            None => {
                self.stack.push(element.name.as_str().to_owned());
                Ok(())
            }
        }
    }

    fn insert_node_without_attributes(
        &mut self,
        _e: &XmlElement,
        name: &str,
    ) -> SerializationResult<()> {
        trace!("insert_node_without_attributes");
        let separate_json_attributes = self.separate_json_attributes;
        self.stack.push(name.to_owned());

        let container = self.get_current_parent().as_object_mut().ok_or_else(|| {
            SerializationError::JsonStructureError {
                message:
                    "This is a bug - expected parent container to exist, and to be an object type.\
                     Check that the referencing parent is not `Value::null`"
                        .to_string(),
            }
        })?;

        // We do a linear probe in case XML contains duplicate keys like so:
        //    <HTTPResponseHeadersInfo>
        //        <Header>HTTP/1.1 200 OK</Header>
        //        <Header>x-ms-version: 2009-09-19</Header>
        //        <Header>x-ms-lease-status: unlocked</Header>
        //        <Header>x-ms-blob-type: BlockBlob</Header>
        //    </HTTPResponseHeadersInfo>
        //
        // Insertions should look like:
        //
        //    {"Header": Object({})}
        //    {"Header": String("HTTP/1.1 200 OK")}
        //    {"Header": String("x-ms-version: 2009-09-19"), "Header_1": String("HTTP/1.1 200 OK")}
        //   ....
        //
        if let Some(old_value) = container.insert(name.to_string(), Value::Null) {
            // Value should move to next slot, key should remain free to allow for next value.

            // If old value is a placeholder, we don't yet move it, to avoid creating empty placeholers.
            // A placeholder can be either a `Null` or an empty Map.
            if old_value.is_null() {
                return Ok(());
            }

            if let Some(map) = old_value.as_object()
                && map.is_empty()
            {
                return Ok(());
            }

            let mut free_slot = 1;

            // If it is a concrete value, we look for another slot.
            while container.get(&format!("{name}_{free_slot}")).is_some()
                || (separate_json_attributes
                    && container
                        .get(&format!("{name}_{free_slot}_attributes"))
                        .is_some())
            {
                // Value is an empty object - we can override it's value.
                free_slot += 1
            }

            container.insert(format!("{name}_{free_slot}"), old_value);
            if separate_json_attributes
                && let Some(old_attr) = container.remove(&format!("{name}_attributes"))
                && Self::is_non_empty_value(&old_attr)
            {
                container.insert(format!("{name}_{free_slot}_attributes"), old_attr);
            }
        };

        Ok(())
    }

    fn is_non_empty_value(value: &Value) -> bool {
        match value {
            Value::Null => false,
            Value::Object(map) => !map.is_empty(),
            _ => true,
        }
    }

    fn insert_node_with_attributes(
        &mut self,
        element: &XmlElement,
        name: &str,
    ) -> SerializationResult<()> {
        trace!("insert_node_with_attributes");
        // Read the typed value before serialization drops its last digit. Ignore
        // any similarly named fields under EventData or UserData.
        if self.capture_event_time && name == "TimeCreated" && self.stack == ["Event", "System"] {
            self.event_time = element
                .attributes
                .iter()
                .rev()
                .find(|attr| attr.name.as_str() == "SystemTime")
                .and_then(|attr| match attr.value.as_ref() {
                    BinXmlValue::FileTimeType(time) => Some(*time),
                    _ => None,
                });
        }
        self.stack.push(name.to_owned());

        let mut attributes = Map::new();

        for attribute in element.attributes.iter() {
            let value = attribute.value.clone().into_owned();
            let value: Value = value.into();

            if !value.is_null() {
                let name: &str = attribute.name.as_str();
                attributes.insert(name.to_owned(), value);
            }
        }

        // If we have attributes, create a map as usual.
        if !attributes.is_empty() {
            if self.separate_json_attributes {
                // If we are separating the attributes we want
                // to insert the object for the attributes
                // into the parent.
                let value = self.get_current_parent().as_object_mut().ok_or_else(|| {
                    SerializationError::JsonStructureError {
                    message:
                        "This is a bug - expected current value to exist, and to be an object type.
                        Check that the value is not `Value::null`"
                            .to_string(),
                }
                })?;
                // We do a linear probe in case XML contains duplicate keys
                let old_attribute = value.insert(format!("{name}_attributes"), Value::Null);
                let old_value = value.insert(name.to_string(), Value::Null);
                let has_old_attr = old_attribute.as_ref().is_some_and(Self::is_non_empty_value);
                let has_old_value = old_value.as_ref().is_some_and(Self::is_non_empty_value);
                if has_old_attr || has_old_value {
                    let mut free_slot = 1;
                    // If it is a concrete value, we look for another slot.
                    while value.get(&format!("{name}_{free_slot}")).is_some()
                        || value
                            .get(&format!("{name}_{free_slot}_attributes"))
                            .is_some()
                    {
                        free_slot += 1
                    }
                    if let Some(old_value) = old_value.filter(Self::is_non_empty_value) {
                        value.insert(format!("{name}_{free_slot}"), old_value);
                    }
                    if let Some(old_attribute) = old_attribute.filter(Self::is_non_empty_value) {
                        value.insert(format!("{name}_{free_slot}_attributes"), old_attribute);
                    }
                }

                value.insert(format!("{name}_attributes"), Value::Object(attributes));

                // If the element's main value is empty, we want to remove it because we
                // do not want the value to represent an empty object.
                if value[name].is_null() || value[name] == Value::Object(Map::new()) {
                    value.remove(name);
                }
            } else {
                let container = self.get_current_parent().as_object_mut().ok_or_else(|| {
                    SerializationError::JsonStructureError {
                        message:
                            "This is a bug - expected parent container to exist, and to be an object type.\
                                Check that the referencing parent is not `Value::null`"
                                .to_string(),
                    }
                })?;
                // We do a linear probe in case XML contains duplicate keys
                if let Some(old_value) = container.insert(name.to_string(), Value::Null)
                    && Self::is_non_empty_value(&old_value)
                {
                    let mut free_slot = 1;
                    // If it is a concrete value, we look for another slot.
                    while container.get(&format!("{name}_{free_slot}")).is_some() {
                        free_slot += 1
                    }
                    container.insert(format!("{name}_{free_slot}"), old_value);
                };

                let mut value = Map::new();
                value.insert("#attributes".to_owned(), Value::Object(attributes));
                container.insert(name.to_string(), Value::Object(value));
            }
        } else {
            // If the object does not have attributes, replace it with a null placeholder,
            // so it will be printed as a key-value pair
            let value =
                self.get_current_parent()
                    .as_object_mut()
                    .ok_or(SerializationError::JsonStructureError {
                    message:
                        "This is a bug - expected current value to exist, and to be an object type.
                         Check that the value is not `Value::null`"
                            .to_string(),
                })?;

            value.insert(name.to_string(), Value::Null);
        }

        Ok(())
    }

    pub fn into_value(self) -> SerializationResult<Value> {
        if !self.stack.is_empty() {
            return Err(SerializationError::JsonStructureError {
                message: "Invalid stream, EOF reached before closing all attributes".to_string(),
            });
        }

        Ok(self.map)
    }
}

impl BinXmlOutput for JsonOutput {
    fn visit_end_of_stream(&mut self) -> SerializationResult<()> {
        trace!("visit_end_of_stream");
        Ok(())
    }

    fn visit_open_start_element(&mut self, element: &XmlElement) -> SerializationResult<()> {
        trace!("visit_open_start_element: {:?}", element.name);
        let element_name = element.name.as_str();

        // `Data` and `ComplexData` are both keyed by their `Name` attribute (#1520).
        if element_name == "Data" || element_name == "ComplexData" {
            return self.insert_data_node(element);
        }

        // <Task>12288</Task> -> {"Task": 12288}
        if element.attributes.is_empty() {
            return self.insert_node_without_attributes(element, element_name);
        }

        self.insert_node_with_attributes(element, element_name)
    }

    fn visit_close_element(&mut self, element: &XmlElement) -> SerializationResult<()> {
        // A named `<Data Name="X"></Data>` that closes with no content must
        // render as an empty string (`"X": ""`), not `null`. `null` is the
        // placeholder for an *absent* field, and consumers distinguish a
        // present-but-empty value from an absent one (e.g. Sigma `field: null`
        // matching, which should NOT match a present-but-empty field). Emitting
        // `null` for a present-empty element makes it look absent and changes
        // detection results. Done before the stack pop, while this Data element
        // is still the current frame so `get_current_parent()` is its container.
        // `ComplexData` is keyed by `Name` just like `Data` (#1520), so an empty
        // `<ComplexData Name="X"/>` must render as `"X": ""` the same way.
        let elem_name = element.name.as_str();
        if (elem_name == "Data" || elem_name == "ComplexData")
            && let Some(name_attr) = element
                .attributes
                .iter()
                .find(|a| a.name.as_ref().as_str() == "Name")
        {
            let key = name_attr.value.as_ref().as_cow_str().into_owned();
            // A non-object parent here is a structural bug, not a benign skip:
            // surface it the same way `insert_node_without_attributes` does
            // rather than silently emitting wrong JSON.
            let parent = self.get_current_parent().as_object_mut().ok_or_else(|| {
                SerializationError::JsonStructureError {
                    message:
                        "This is a bug - expected parent container to exist, and to be an object type.\
                         Check that the referencing parent is not `Value::null`"
                            .to_string(),
                }
            })?;
            if parent.get(key.as_str()) == Some(&Value::Null) {
                parent.insert(key, Value::String(String::new()));
            }
        }

        let p = self.stack.pop();
        trace!("visit_close_element: {p:?}");
        Ok(())
    }

    fn visit_characters(&mut self, value: Cow<BinXmlValue>) -> SerializationResult<()> {
        trace!("visit_chars {:?}", self.stack);
        // We need to clone this bool since the next statement will borrow self as mutable.
        let separate_json_attributes = self.separate_json_attributes;
        let current_value = self.get_or_create_current_path();

        // A small optimization in case we already have an owned string.
        fn value_to_json(value: Cow<BinXmlValue>) -> Value {
            if let Cow::Owned(BinXmlValue::StringType(value)) = value {
                json!(value)
            } else {
                value.into_owned().into()
            }
        }

        // If our parent is an element without any attributes,
        // we simply swap the null with the string value.
        // This is also true for the case when the attributes were inserted as our siblings.
        match current_value {
            // Regular, distinct node.
            Value::Null => {
                *current_value = value_to_json(value);
            }
            Value::Object(object) => {
                if separate_json_attributes {
                    if object.is_empty() {
                        *current_value = value_to_json(value);
                    } else {
                        // TODO: Currently we discard some of the data in this case. What should we do?
                    }
                } else {
                    // Otherwise,
                    // Should look like:
                    // ----------------
                    //  "EventID": {
                    //    "#attributes": {
                    //      "Qualifiers": ""
                    //    },
                    //    "#text": "4902"
                    //  },
                    //
                    // If multiple nodes with the same name exists, we convert the `#text` attribute into an array.
                    const TEXT_KEY: &str = "#text";
                    match object.get_mut(TEXT_KEY) {
                        // Regular, distinct node.
                        None | Some(Value::Null) => {
                            object.insert(TEXT_KEY.to_owned(), value_to_json(value));
                        }
                        // The first time we encounter another node with the same name,
                        // we convert the exiting value into an array with both values.
                        Some(Value::String(perv_value)) => {
                            let perv_value = perv_value.clone();
                            object.remove(TEXT_KEY);
                            object.insert(
                                TEXT_KEY.to_owned(),
                                json!([perv_value, value_to_json(value)]),
                            );
                        }
                        // If we already have an array, we can just push into it.
                        Some(Value::Array(arr)) => arr.push(value_to_json(value)),
                        current_value => {
                            return Err(SerializationError::JsonStructureError {
                                message: format!(
                                    "expected current value to be a String or an Array, found {current_value:?}, new value is {value:?}"
                                ),
                            });
                        }
                    }
                }
            }
            // The first time we encounter another node with the same name,
            // we convert the exiting value into an array with both values.
            Value::String(current_string) => {
                current_string.push_str(&value.as_cow_str());
            }
            // If we already have an array, we can just push into it.
            Value::Array(arr) => arr.push(value_to_json(value)),
            current_value => {
                return Err(SerializationError::JsonStructureError {
                    message: format!(
                        "expected current value to be a String or an Array, found {current_value:?}, new value is {value:?}"
                    ),
                });
            }
        }

        Ok(())
    }

    fn visit_cdata_section(&mut self) -> SerializationResult<()> {
        Err(SerializationError::Unimplemented {
            message: format!("`{}`: visit_cdata_section", file!()),
        })
    }

    fn visit_entity_reference(&mut self, entity: &BinXmlName) -> Result<(), SerializationError> {
        // Entity names are already UTF-8; terminate and unescape them directly.
        let entity_ref = "&".to_string() + entity.as_str() + ";";
        if let Ok(value) = unescape(&entity_ref) {
            self.visit_characters(Cow::Owned(BinXmlValue::StringType(value.into_owned())))?;
        }
        Ok(())
    }

    fn visit_character_reference(
        &mut self,
        _char_ref: Cow<'_, str>,
    ) -> Result<(), SerializationError> {
        Err(SerializationError::Unimplemented {
            message: format!("`{}`: visit_character_reference", file!()),
        })
    }

    fn visit_processing_instruction(&mut self, _pi: &BinXmlPI) -> Result<(), SerializationError> {
        Err(SerializationError::Unimplemented {
            message: format!("`{}`: visit_processing_instruction_data", file!()),
        })
    }

    fn visit_start_of_stream(&mut self) -> SerializationResult<()> {
        trace!("visit_start_of_stream");
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use crate::binxml::name::BinXmlName;
    use crate::binxml::value_variant::BinXmlValue;
    use crate::model::xml::{XmlAttribute, XmlElement};
    use crate::{BinXmlOutput, JsonOutput, ParserSettings};
    use pretty_assertions::assert_eq;
    use quick_xml::Reader;
    use quick_xml::events::{BytesStart, Event};
    use std::borrow::Cow;

    fn dummy_event() -> XmlElement<'static> {
        XmlElement {
            name: Cow::Owned(BinXmlName::from_str("Dummy")),
            attributes: vec![],
        }
    }

    #[test]
    fn capture_only_the_binary_time_of_the_system_element() {
        let mut out = JsonOutput::with_event_time(&ParserSettings::new());
        let mut time = event_to_element(
            BytesStart::new("TimeCreated").with_attributes([("SystemTime", "text")]),
        );
        let system = XmlElement {
            name: Cow::Owned(BinXmlName::from_str("System")),
            attributes: vec![],
        };
        let event = XmlElement {
            name: Cow::Owned(BinXmlName::from_str("Event")),
            attributes: vec![],
        };
        out.visit_open_start_element(&event).unwrap();
        out.visit_open_start_element(&system).unwrap();
        out.visit_open_start_element(&time).unwrap();
        assert!(out.event_time.is_none());
        out.visit_close_element(&time).unwrap();
        out.visit_close_element(&system).unwrap();
        let data = XmlElement {
            name: Cow::Owned(BinXmlName::from_str("EventData")),
            attributes: vec![],
        };
        out.visit_open_start_element(&data).unwrap();
        time.attributes[0].value =
            Cow::Owned(BinXmlValue::FileTimeType(chrono::DateTime::UNIX_EPOCH));
        out.visit_open_start_element(&time).unwrap();
        assert!(out.event_time.is_none());
    }

    fn event_to_element(event: BytesStart) -> XmlElement {
        let mut attrs = vec![];

        for attr in event.attributes() {
            let attr = attr.expect("Failed to read attribute.");
            attrs.push(XmlAttribute {
                name: Cow::Owned(BinXmlName::from_string(attr.key.as_ref().to_owned())),
                // We have to compromise here and assume all values are strings.
                value: Cow::Owned(BinXmlValue::StringType(attr.value.into_owned())),
            });
        }

        XmlElement {
            name: Cow::Owned(BinXmlName::from_string(event.name().as_ref().to_owned())),
            attributes: attrs,
        }
    }

    /// Converts an XML string to JSON, panics in xml is invalid.
    fn xml_to_json(xml: &str, settings: &ParserSettings) -> String {
        let mut reader = Reader::from_str(xml);
        reader.config_mut().trim_text(true);

        let mut output = JsonOutput::new(settings);
        output.visit_start_of_stream().expect("Start of stream");

        loop {
            match reader.read_event() {
                Ok(event) => match event {
                    Event::Start(start) => {
                        output
                            .visit_open_start_element(&event_to_element(start))
                            .expect("Open start element");
                    }
                    Event::End(_) => output
                        .visit_close_element(&dummy_event())
                        .expect("Close element"),
                    Event::Empty(empty) => {
                        output
                            .visit_open_start_element(&event_to_element(empty))
                            .expect("Empty Open start element");

                        output
                            .visit_close_element(&dummy_event())
                            .expect("Empty Close");
                    }
                    Event::Text(text) => output
                        .visit_characters(Cow::Owned(BinXmlValue::StringType(
                            text.into_inner().into_owned(),
                        )))
                        .expect("Text element"),
                    Event::Comment(_) => {}
                    Event::CData(_) => unimplemented!(),
                    Event::Decl(_) => {}
                    Event::PI(_) => unimplemented!(),
                    Event::DocType(_) => {}
                    Event::Eof => {
                        output.visit_end_of_stream().expect("End of stream");
                        break;
                    }
                    Event::GeneralRef(_) => unimplemented!(),
                },
                Err(e) => panic!("Error at position {}: {:?}", reader.buffer_position(), e),
            }
        }

        serde_json::to_string_pretty(&output.into_value().expect("Output")).expect("To serialize")
    }

    #[test]
    fn test_xml_to_json() {
        let s1 = r#"
<HTTPResponseHeadersInfo>
    <Header attribute1="NoProxy"></Header>
    <Header>HTTP/1.1 200 OK</Header>
</HTTPResponseHeadersInfo>
"#
        .trim();
        let s2 = r#"
{
  "HTTPResponseHeadersInfo": {
    "Header_attributes": {
      "attribute1": "NoProxy"
    },
    "Header": "HTTP/1.1 200 OK"
  }
}
"#
        .trim();

        let settings = ParserSettings::new()
            .num_threads(1)
            .separate_json_attributes(true);

        let json = xml_to_json(s1, &settings);
        println!("json: {json}");

        assert_eq!(xml_to_json(s1, &settings), s2)
    }

    /// #1520: `<ComplexData Name="X">Y</ComplexData>` must be keyed by its `Name`
    /// attribute like `<Data>`, not emitted as a generic attributed node (which, under
    /// `--separate-json-attributes`, collapsed duplicate `Name`s into an array and
    /// dropped the values).
    #[test]
    fn test_complexdata_keyed_by_name() {
        let s1 = r#"
<EventData>
    <Data Name="Group">0</Data>
    <ComplexData Name="IdleState">01</ComplexData>
    <ComplexData Name="PerfState">02</ComplexData>
</EventData>
"#
        .trim();
        let expected = r#"
{
  "EventData": {
    "Group": "0",
    "IdleState": "01",
    "PerfState": "02"
  }
}
"#
        .trim();

        let settings = ParserSettings::new()
            .num_threads(1)
            .separate_json_attributes(true);

        assert_eq!(xml_to_json(s1, &settings), expected);
    }

    #[test]
    fn test_duplicate_attributed_nodes_preserve_scalar_values_separate() {
        let xml = r#"
<Root>
    <Item id="1">first</Item>
    <Item id="2">second</Item>
    <Item id="3">third</Item>
</Root>
"#
        .trim();
        let settings = ParserSettings::new()
            .num_threads(1)
            .separate_json_attributes(true);
        let parsed: serde_json::Value = serde_json::from_str(&xml_to_json(xml, &settings)).unwrap();
        let root = &parsed["Root"];
        assert_eq!(root["Item_1"], "first");
        assert_eq!(root["Item_1_attributes"]["id"], "1");
        assert_eq!(root["Item_2"], "second");
        assert_eq!(root["Item_2_attributes"]["id"], "2");
        assert_eq!(root["Item"], "third");
        assert_eq!(root["Item_attributes"]["id"], "3");
    }

    #[test]
    fn test_unattributed_then_attributed_preserves_both_values() {
        let xml = r#"
<Root>
    <Item>first</Item>
    <Item id="2">second</Item>
</Root>
"#
        .trim();

        let sep: serde_json::Value = serde_json::from_str(&xml_to_json(
            xml,
            &ParserSettings::new()
                .num_threads(1)
                .separate_json_attributes(true),
        ))
        .unwrap();
        assert_eq!(sep["Root"]["Item_1"], "first");
        assert!(sep["Root"].get("Item_1_attributes").is_none());
        assert_eq!(sep["Root"]["Item"], "second");
        assert_eq!(sep["Root"]["Item_attributes"]["id"], "2");

        let combined: serde_json::Value = serde_json::from_str(&xml_to_json(
            xml,
            &ParserSettings::new()
                .num_threads(1)
                .separate_json_attributes(false),
        ))
        .unwrap();
        assert_eq!(combined["Root"]["Item_1"], "first");
        assert_eq!(combined["Root"]["Item"]["#attributes"]["id"], "2");
        assert_eq!(combined["Root"]["Item"]["#text"], "second");
    }

    #[test]
    fn test_empty_attributed_then_attributed_preserves_attributes_separate() {
        let xml = r#"
<Root>
    <Item id="1"></Item>
    <Item id="2">second</Item>
</Root>
"#
        .trim();
        let settings = ParserSettings::new()
            .num_threads(1)
            .separate_json_attributes(true);
        let parsed: serde_json::Value = serde_json::from_str(&xml_to_json(xml, &settings)).unwrap();
        let root = &parsed["Root"];
        assert!(root.get("Item_1").is_none());
        assert_eq!(root["Item_1_attributes"]["id"], "1");
        assert_eq!(root["Item"], "second");
        assert_eq!(root["Item_attributes"]["id"], "2");
    }

    #[test]
    fn test_attributed_then_unattributed_moves_attributes_with_value_separate() {
        let xml = r#"
<Root>
    <Item id="1">first</Item>
    <Item>second</Item>
</Root>
"#
        .trim();
        let settings = ParserSettings::new()
            .num_threads(1)
            .separate_json_attributes(true);
        let parsed: serde_json::Value = serde_json::from_str(&xml_to_json(xml, &settings)).unwrap();
        let root = &parsed["Root"];
        assert_eq!(root["Item_1"], "first");
        assert_eq!(root["Item_1_attributes"]["id"], "1");
        assert_eq!(root["Item"], "second");
        assert!(root.get("Item_attributes").is_none());

        // Also cover mixed 3-sibling sequence so free_slot skips occupied attribute keys.
        let xml3 = r#"
<Root>
    <Item id="1">first</Item>
    <Item id="2">second</Item>
    <Item>third</Item>
</Root>
"#
        .trim();
        let p3: serde_json::Value = serde_json::from_str(&xml_to_json(xml3, &settings)).unwrap();
        let r3 = &p3["Root"];
        assert_eq!(r3["Item_1"], "first");
        assert_eq!(r3["Item_1_attributes"]["id"], "1");
        assert_eq!(r3["Item_2"], "second");
        assert_eq!(r3["Item_2_attributes"]["id"], "2");
        assert_eq!(r3["Item"], "third");
        assert!(r3.get("Item_attributes").is_none());
    }
}
