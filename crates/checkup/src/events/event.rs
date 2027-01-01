//! One event, from the XML that Windows gives.

use jiff::Timestamp;
use quick_xml::{
    Reader, XmlVersion,
    events::{BytesRef, BytesStart, Event as Xml},
};
use serde::{Deserialize, Serialize};

/// How serious an event is, in the words of Event Viewer.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Level {
    Critical,
    Error,
    Warning,
    AuditFailure,
    AuditSuccess,
    Information,
    Verbose,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Event {
    pub log: String,
    pub source: String,
    pub id: u32,
    pub level: Level,
    pub at: Timestamp,
    /// The values that fill the event's text, such as a user or a service.
    /// Older events don't name them, so their position is the name: 1, 2, 3.
    pub data: Vec<(String, String)>,
}

impl Event {
    /// `None` if this isn't a complete event.
    pub fn parse(xml: &str) -> Option<Self> {
        let mut reader = Reader::from_str(xml);
        reader.config_mut().allow_dangling_amp = true;
        reader.config_mut().check_end_names = false;
        let mut found = Parts::default();
        // The elements around the current text, such as Event, System, EventID.
        let mut around: Vec<String> = vec![];
        let mut text = String::new();
        loop {
            match reader.read_event().ok()? {
                Xml::Start(element) => {
                    found.start(&element, &around);
                    around.push(element.local_name().as_ref().to_owned());
                    text.clear();
                }
                Xml::Empty(element) => {
                    found.start(&element, &around);
                    found.end(element.local_name().as_ref(), &around, "");
                }
                Xml::End(_) => {
                    let name = around.pop()?;
                    found.end(&name, &around, &text);
                    text.clear();
                }
                Xml::Text(part) => text += &part.xml_content(XmlVersion::Explicit1_0),
                Xml::CData(part) => text += &part.xml_content(XmlVersion::Explicit1_0),
                Xml::GeneralRef(reference) => text.push_str(&resolve(&reference)),
                Xml::Eof => return found.event(),
                _ => {}
            }
        }
    }

    pub fn value(&self, name: &str) -> Option<&str> {
        self.data.iter().find(|(n, _)| n == name).map(|(_, v)| v.as_str())
    }
}

/// `&amp;`, `&#10;` and the like. One that means nothing is kept as it is.
fn resolve(reference: &BytesRef) -> String {
    if let Ok(Some(character)) = reference.resolve_char_ref() {
        return character.to_string();
    }
    let name = reference.xml_content(XmlVersion::Explicit1_0);
    match quick_xml::escape::resolve_predefined_entity(&name) {
        Some(character) => character.to_owned(),
        None => format!("&{name};"),
    }
}

/// What has been read of an event so far.
#[derive(Default)]
struct Parts {
    log: String,
    source: String,
    id: Option<u32>,
    level: u8,
    keywords: u64,
    at: Option<Timestamp>,
    data: Vec<(String, String)>,
    /// The name of the value being read, if it has one.
    naming: Option<String>,
}

impl Parts {
    fn start(&mut self, element: &BytesStart, around: &[String]) {
        let attribute = |name: &str| {
            let found = element.attributes().flatten().find(|a| a.key.as_ref() == name)?;
            Some(found.normalized_value(XmlVersion::Explicit1_0).ok()?.into_owned())
        };
        match (around.get(1).map(String::as_str), element.local_name().as_ref()) {
            (Some("System"), "Provider") => self.source = attribute("Name").unwrap_or_default(),
            (Some("System"), "TimeCreated") => {
                self.at = attribute("SystemTime").and_then(|t| t.parse().ok());
            }
            (Some("EventData"), "Data") => self.naming = attribute("Name"),
            _ => {}
        }
    }

    fn end(&mut self, name: &str, around: &[String], text: &str) {
        match (around.get(1).map(String::as_str), name) {
            (Some("System"), "EventID") => self.id = text.trim().parse().ok(),
            (Some("System"), "Level") => self.level = text.trim().parse().unwrap_or_default(),
            (Some("System"), "Channel") => text.clone_into(&mut self.log),
            (Some("System"), "Keywords") => {
                let digits = text.trim().trim_start_matches("0x");
                self.keywords = u64::from_str_radix(digits, 16).unwrap_or_default();
            }
            (Some("EventData"), "Data") => {
                let position = self.data.len() + 1;
                let name = self.naming.take().unwrap_or_else(|| position.to_string());
                self.data.push((name, text.to_owned()));
            }
            // Inside UserData is one element, and its values are inside that.
            (Some("UserData"), name) if around.len() > 2 && !text.trim().is_empty() => {
                self.data.push((name.to_owned(), text.to_owned()));
            }
            _ => {}
        }
    }

    fn event(self) -> Option<Event> {
        const AUDIT_FAILURE: u64 = 0x0010_0000_0000_0000;
        const AUDIT_SUCCESS: u64 = 0x0020_0000_0000_0000;
        let level = match self.level {
            _ if self.keywords & AUDIT_FAILURE != 0 => Level::AuditFailure,
            _ if self.keywords & AUDIT_SUCCESS != 0 => Level::AuditSuccess,
            1 => Level::Critical,
            2 => Level::Error,
            3 => Level::Warning,
            5.. => Level::Verbose,
            _ => Level::Information,
        };
        let Self { log, source, data, .. } = self;
        Some(Event { log, source, id: self.id?, level, at: self.at?, data })
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    const SERVICE: &str = "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>\
        <System><Provider Name='Service Control Manager' Guid='{555908d1-a6d7-4695-8e1e-26931d2012f4}' \
        EventSourceName='Service Control Manager'/><EventID Qualifiers='16384'>7036</EventID>\
        <Version>0</Version><Level>4</Level><Task>0</Task><Opcode>0</Opcode>\
        <Keywords>0x8080000000000000</Keywords><TimeCreated SystemTime='2026-12-28T20:52:11.1234567Z'/>\
        <EventRecordID>1234</EventRecordID><Correlation/><Execution ProcessID='700' ThreadID='8'/>\
        <Channel>System</Channel><Computer>SRV01</Computer><Security/></System>\
        <EventData><Data Name='param1'>Tom &amp; Jerry&apos;s &lt;service&gt;</Data>\
        <Data Name='param2'>stopped</Data><Binary>570069006E</Binary></EventData></Event>";

    #[test]
    fn reads_who_what_and_when() {
        let event = Event::parse(SERVICE).unwrap();
        assert_eq!(
            (event.log.as_str(), event.source.as_str()),
            ("System", "Service Control Manager")
        );
        assert_eq!((event.id, event.level), (7036, Level::Information));
        assert_eq!(event.at, "2026-12-28T20:52:11.1234567Z".parse().unwrap());
        assert_eq!(event.value("param1"), Some("Tom & Jerry's <service>"));
        assert_eq!(event.value("param2"), Some("stopped"));
        assert_eq!(event.data.len(), 2, "binary data is left out");
    }

    fn with(from: &str, to: &str) -> Event {
        let changed = SERVICE.replace(from, to);
        assert_ne!(changed, SERVICE);
        Event::parse(&changed).unwrap()
    }

    #[test]
    fn levels_are_those_of_event_viewer() {
        for (number, level) in [
            ("1", Level::Critical),
            ("2", Level::Error),
            ("3", Level::Warning),
            ("0", Level::Information),
            ("5", Level::Verbose),
        ] {
            assert_eq!(with("<Level>4<", &format!("<Level>{number}<")).level, level);
        }
        // The Security log has no levels. It says whether something was allowed.
        assert_eq!(with("0x8080000000000000", "0x8010000000000000").level, Level::AuditFailure);
        assert_eq!(with("0x8080000000000000", "0x8020000000000000").level, Level::AuditSuccess);
    }

    #[test]
    fn older_events_have_numbered_values() {
        let event = with(
            "<Data Name='param1'>Tom &amp; Jerry&apos;s &lt;service&gt;</Data><Data Name='param2'>",
            "<Data>first</Data><Data/><Data>",
        );
        let data: Vec<_> = event.data.iter().map(|(n, v)| (n.as_str(), v.as_str())).collect();
        assert_eq!(data, [("1", "first"), ("2", ""), ("3", "stopped")]);
    }

    #[test]
    fn some_events_keep_their_values_in_their_own_elements() {
        let start = SERVICE.find("<EventData>").unwrap();
        let cleared = format!(
            "{}<UserData><LogFileCleared xmlns='http://manifests.microsoft.com/win/2004/08/windows/eventlog'>\
             <SubjectUserName>asha</SubjectUserName><SubjectDomainName>CORP</SubjectDomainName>\
             </LogFileCleared></UserData></Event>",
            &SERVICE[..start]
        );
        let event = Event::parse(&cleared).unwrap();
        assert_eq!(event.value("SubjectUserName"), Some("asha"));
        assert_eq!(event.value("SubjectDomainName"), Some("CORP"));
        assert_eq!(event.data.len(), 2);
    }

    /// Programs put anything into their events, and Windows passes it on.
    #[test]
    fn odd_text_does_not_lose_the_event() {
        let event = with("stopped", "a\u{1}b &#x2; c &unknown; d");
        assert_eq!(event.id, 7036);
        assert!(event.value("param2").unwrap().starts_with("a\u{1}b"));
        assert!(Event::parse("<Event><System></System></Event>").is_none());
        assert!(Event::parse("").is_none());
    }
}
