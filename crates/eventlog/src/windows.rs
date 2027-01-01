//! The calls to Windows. Each `unsafe` block says why it is sound.

use std::{collections::HashMap, io, ptr};

use windows_sys::Win32::{
    Foundation::{ERROR_EVT_CHANNEL_NOT_FOUND, ERROR_INSUFFICIENT_BUFFER, ERROR_NO_MORE_ITEMS},
    System::EventLog::{
        EVT_HANDLE, EVT_VARIANT, EvtChannelConfigEnabled, EvtChannelLoggingConfigMaxSize,
        EvtChannelLoggingConfigRetention, EvtClose, EvtFormatMessage, EvtFormatMessageEvent,
        EvtGetChannelConfigProperty, EvtGetLogInfo, EvtLogNumberOfLogRecords, EvtNext,
        EvtNextChannelPath, EvtOpenChannelConfig, EvtOpenChannelEnum, EvtOpenChannelPath,
        EvtOpenLog, EvtOpenPublisherMetadata, EvtQuery, EvtQueryChannelPath,
        EvtQueryForwardDirection, EvtRender, EvtRenderEventXml,
    },
};

use super::{Log, Record};

/// Events fetched at once. Windows refuses a batch that is too big in bytes.
const BATCH: usize = 64;
/// Windows, without a time limit.
const FOREVER: u32 = u32::MAX;
/// RPC_S_INVALID_BOUND: a batch of events was too big.
const TOO_BIG: u32 = 1734;

/// An open handle, closed when dropped.
struct Handle(EVT_HANDLE);

impl Handle {
    /// Takes what an `Evt` function returned, where 0 means failure.
    fn from(raw: EVT_HANDLE) -> io::Result<Self> {
        if raw == 0 { Err(io::Error::last_os_error()) } else { Ok(Self(raw)) }
    }
}

impl Drop for Handle {
    fn drop(&mut self) {
        // SAFETY: the handle came from Windows, is open, and is closed only here.
        unsafe { EvtClose(self.0) };
    }
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain([0]).collect()
}

fn is(error: &io::Error, code: u32) -> bool {
    error.raw_os_error() == Some(code.cast_signed())
}

/// Calls a function that fills a buffer, making the buffer bigger when asked to.
/// `fill` gets the buffer's length and start, and where to write the length used.
fn filled<T: Copy + Default>(
    buffer: &mut Vec<T>,
    mut fill: impl FnMut(u32, *mut T, *mut u32) -> i32,
) -> io::Result<usize> {
    loop {
        let (room, mut used) = (u32::try_from(buffer.len()).unwrap_or(u32::MAX), 0);
        if fill(room, buffer.as_mut_ptr(), &raw mut used) != 0 {
            return Ok((used as usize).min(buffer.len()));
        }
        let error = io::Error::last_os_error();
        if !is(&error, ERROR_INSUFFICIENT_BUFFER) || used as usize <= buffer.len() {
            return Err(error);
        }
        buffer.resize(used as usize, T::default());
    }
}

/// The text in a buffer that Windows filled, without the 0 at its end.
fn text(units: &[u16]) -> String {
    String::from_utf16_lossy(units.strip_suffix(&[0]).unwrap_or(units))
}

pub fn logs() -> io::Result<Vec<Log>> {
    // SAFETY: no pointers are passed. Session 0 is this computer.
    let all = Handle::from(unsafe { EvtOpenChannelEnum(0, 0) })?;
    let (mut found, mut buffer) = (vec![], vec![0_u16; 512]);
    loop {
        let name = filled(&mut buffer, |room, start, used| {
            // SAFETY: `start` points to `room` units, and `used` to a u32.
            unsafe { EvtNextChannelPath(all.0, room, start, used) }
        });
        match name {
            Ok(length) => found.push(describe(text(&buffer[..length]))),
            Err(e) if is(&e, ERROR_NO_MORE_ITEMS) => return Ok(found),
            Err(e) => return Err(e),
        }
    }
}

fn describe(name: String) -> Log {
    let path = wide(&name);
    // SAFETY: `path` ends in 0 and outlives the call.
    let config = Handle::from(unsafe { EvtOpenChannelConfig(0, path.as_ptr(), 0) });
    let setting = |id| {
        let config = config.as_ref().ok()?;
        number(|room, start, used| {
            // SAFETY: `start` points to `room` bytes, aligned for EVT_VARIANT.
            unsafe { EvtGetChannelConfigProperty(config.0, id, 0, room, start, used) }
        })
    };
    let records = {
        // SAFETY: as above.
        let log = Handle::from(unsafe { EvtOpenLog(0, path.as_ptr(), EvtOpenChannelPath) });
        log.ok().and_then(|log| {
            number(|room, start, used| {
                // SAFETY: `start` points to `room` bytes, aligned for EVT_VARIANT.
                unsafe { EvtGetLogInfo(log.0, EvtLogNumberOfLogRecords, room, start, used) }
            })
        })
    };
    Log {
        enabled: setting(EvtChannelConfigEnabled).is_some_and(|on| on != 0),
        max_bytes: setting(EvtChannelLoggingConfigMaxSize),
        stops_when_full: setting(EvtChannelLoggingConfigRetention).is_some_and(|on| on != 0),
        records,
        name,
    }
}

/// Reads one number or yes/no value.
fn number(ask: impl FnOnce(u32, *mut EVT_VARIANT, *mut u32) -> i32) -> Option<u64> {
    const EMPTY: u32 = 0;
    const YES_OR_NO: u32 = 13;
    // SAFETY: all zeros is a valid EVT_VARIANT: an empty one.
    let mut value: EVT_VARIANT = unsafe { std::mem::zeroed() };
    let (size, mut used) = (u32::try_from(size_of::<EVT_VARIANT>()).ok()?, 0);
    if ask(size, &raw mut value, &raw mut used) == 0 {
        return None;
    }
    match value.Type {
        EMPTY => None,
        // SAFETY: the type says which field of the union Windows filled.
        YES_OR_NO => Some(u64::from(unsafe { value.Anonymous.BooleanVal } != 0)),
        // SAFETY: the value was zeroed first, so a smaller number reads correctly as this one.
        _ => Some(unsafe { value.Anonymous.UInt64Val }),
    }
}

pub fn read(log: &str, since: &str, each: &mut dyn FnMut(Record)) -> io::Result<u64> {
    let mut reader = Reader { log, since, last_record: None, count: 0, publishers: HashMap::new() };
    let mut batch = BATCH;
    loop {
        let before = reader.count;
        match reader.pass(batch, each) {
            Ok(()) => return Ok(reader.count),
            Err(e) if is(&e, ERROR_EVT_CHANNEL_NOT_FOUND) => return Err(e),
            // Some events are too big to fetch in a batch, and a log can lose
            // its oldest events while it is read. Carry on after the last one.
            Err(e) if batch > 1 || reader.count > before => {
                batch = if is(&e, TOO_BIG) { (batch / 4).max(1) } else { 1 };
            }
            Err(e) => {
                let (kind, count) = (e.kind(), reader.count);
                return Err(io::Error::new(kind, format!("{e} (after {count} events)")));
            }
        }
    }
}

pub fn oldest(log: &str) -> io::Result<Option<String>> {
    let results = query(log, "*")?;
    let Some(event) = next(&results, &mut [0])?.pop() else { return Ok(None) };
    let xml = render(&event, &mut vec![0; 4096])?;
    Ok(between(&xml, "<TimeCreated SystemTime='", "'").map(str::to_owned))
}

/// Starts to read a log, oldest event first.
fn query(log: &str, which: &str) -> io::Result<Handle> {
    let (path, query) = (wide(log), wide(which));
    let flags = EvtQueryChannelPath | EvtQueryForwardDirection;
    // SAFETY: both texts end in 0 and outlive the call.
    Handle::from(unsafe { EvtQuery(0, path.as_ptr(), query.as_ptr(), flags) })
}

/// The next events, as many as `handles` has room for. None at the end.
fn next(results: &Handle, handles: &mut [EVT_HANDLE]) -> io::Result<Vec<Handle>> {
    let (room, mut returned) = (u32::try_from(handles.len()).unwrap_or(u32::MAX), 0);
    // SAFETY: `handles` has room for `room` handles.
    let more =
        unsafe { EvtNext(results.0, room, handles.as_mut_ptr(), FOREVER, 0, &raw mut returned) };
    if more == 0 {
        let error = io::Error::last_os_error();
        return if is(&error, ERROR_NO_MORE_ITEMS) { Ok(vec![]) } else { Err(error) };
    }
    Ok(handles[..returned as usize].iter().map(|handle| Handle(*handle)).collect())
}

/// The whole event, as XML.
fn render(event: &Handle, buffer: &mut Vec<u16>) -> io::Result<String> {
    // This function counts bytes where the others count units of text.
    let length = filled(buffer, |room, start, used| {
        let (room, mut properties) = (room.saturating_mul(2), 0);
        // SAFETY: `start` points to `room` bytes, and the rest to a u32 each.
        let done = unsafe {
            EvtRender(0, event.0, EvtRenderEventXml, room, start.cast(), used, &raw mut properties)
        };
        // SAFETY: `used` points to a u32 that `filled` owns.
        unsafe { *used = (*used).div_ceil(2) };
        done
    })?;
    Ok(text(&buffer[..length]))
}

struct Reader<'a> {
    log: &'a str,
    since: &'a str,
    last_record: Option<u64>,
    count: u64,
    /// Where each source keeps its texts. `None` if it has none.
    publishers: HashMap<String, Option<Handle>>,
}

impl Reader<'_> {
    /// Reads from after the last event seen, to the end.
    fn pass(&mut self, batch: usize, each: &mut dyn FnMut(Record)) -> io::Result<()> {
        let after = self.last_record.map(|n| format!(" and EventRecordID>{n}")).unwrap_or_default();
        let which = format!("*[System[TimeCreated[@SystemTime>='{}']{after}]]", self.since);
        let results = query(self.log, &which)?;
        let (mut handles, mut buffer) = (vec![0; batch], vec![0_u16; 4096]);
        loop {
            let events = next(&results, &mut handles)?;
            if events.is_empty() {
                return Ok(());
            }
            for event in &events {
                self.one(event, &mut buffer, each)?;
            }
        }
    }

    fn one(
        &mut self,
        event: &Handle,
        buffer: &mut Vec<u16>,
        each: &mut dyn FnMut(Record),
    ) -> io::Result<()> {
        let xml = render(event, buffer)?;
        if let Some(record) = between(&xml, "<EventRecordID>", "<").and_then(|n| n.parse().ok()) {
            self.last_record = Some(record);
        }
        self.count += 1;
        let publishers = &mut self.publishers;
        let mut message = || {
            let name = between(&xml, "<Provider Name='", "'")?;
            let publisher = publishers.entry(name.to_owned()).or_insert_with(|| {
                let name = wide(name);
                // SAFETY: the name ends in 0 and outlives the call; no path is given.
                let raw = unsafe { EvtOpenPublisherMetadata(0, name.as_ptr(), ptr::null(), 0, 0) };
                Handle::from(raw).ok()
            });
            explain(publisher.as_ref()?, event)
        };
        each(Record::new(&xml, &mut message));
        Ok(())
    }
}

/// The text that Event Viewer shows for an event.
fn explain(publisher: &Handle, event: &Handle) -> Option<String> {
    let mut buffer = vec![0_u16; 1024];
    let length = filled(&mut buffer, |room, start, used| {
        // SAFETY: `start` points to `room` units; no values are passed.
        unsafe {
            EvtFormatMessage(
                publisher.0,
                event.0,
                0,
                0,
                ptr::null(),
                EvtFormatMessageEvent,
                room,
                start,
                used,
            )
        }
    });
    Some(text(&buffer[..length.ok()?]))
}

fn between<'a>(text: &'a str, start: &str, end: &str) -> Option<&'a str> {
    let rest = &text[text.find(start)? + start.len()..];
    Some(&rest[..rest.find(end)?])
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn a_buffer_grows_until_the_answer_fits() {
        let mut buffer = vec![0_u16; 2];
        let mut asked = vec![];
        let length = filled(&mut buffer, |room, _, used| {
            asked.push(room);
            // SAFETY: `used` points to a u32 that `filled` owns.
            unsafe { *used = 5 };
            if room >= 5 {
                return 1;
            }
            // SAFETY: sets a number that belongs to this thread.
            unsafe { windows_sys::Win32::Foundation::SetLastError(ERROR_INSUFFICIENT_BUFFER) };
            0
        });
        assert_eq!((length.unwrap(), asked), (5, vec![2, 5]));
    }

    #[test]
    fn finds_text_between_two_marks() {
        let xml = "<Provider Name='Some Service' Guid='{1}'/><EventRecordID>42</EventRecordID>";
        assert_eq!(between(xml, "<Provider Name='", "'"), Some("Some Service"));
        assert_eq!(between(xml, "<EventRecordID>", "<"), Some("42"));
        assert_eq!(between(xml, "<Missing>", "<"), None);
    }
}
