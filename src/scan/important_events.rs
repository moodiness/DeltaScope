//! Reads selected entries of the Windows event logs through the Windows Event Log API (wevtapi).
//!
//! # Overview
//!
//! The caller lists what it wants as [`EventQuery`] values: one channel (log), the event IDs, an
//! optional maximum level and extra XPath predicate, and how many events to keep at most.
//! [`read_events`] turns each query into an XPath filter ([`build_xpath`]), runs it against the
//! local event log service newest first (`EvtQuery`, then `EvtNext` in batches), renders each
//! event as XML (`EvtRender`) and extracts the fields the tool needs into an [`EventRecord`]
//! ([`parse_event_xml`]). [`read_events_in_file`] runs the same queries on a saved log file
//! (.evtx), such as the copy of a log found in a shadow copy.
//!
//! # Privileges and side effects
//!
//! The module is strictly read-only: it only opens query handles, it never clears, writes or
//! reconfigures a log, and it needs nothing beyond the rights of the current user. A channel that
//! does not exist, or that the user may not read (the Security log without administrator
//! rights), does not stop the scan: it is reported in [`EventScan::problems`]. A disabled log
//! simply returns no events. Every wevtapi handle is owned by a guard that closes it on every
//! path.
//!
//! # Limits worth knowing
//!
//! * The event log service rejects XPath expressions with more than about twenty `EventID`
//!   comparisons (ERROR_EVT_INVALID_QUERY). [`read_events`] then splits the ID list and merges the
//!   results, so any number of IDs works.
//! * Debug and Analytic channels cannot be read newest first; querying one fails with the Windows
//!   error text for ERROR_NOT_SUPPORTED. Only Admin and Operational channels are meant here.
//! * A filter that cannot use the event ID (such as one on EventData) makes the service scan the
//!   whole log. Each `EvtNext` call is bounded by a short timeout and resumed when it expires;
//!   a query that keeps timing out is given up after 30 seconds with the events read so far.
//! * [`read_events`] blocks while it reads: call it away from a user interface thread.
//! * Windows error texts come in the display language of the system.
//!
//! # XML
//!
//! The XML produced by `EvtRender(EvtRenderEventXml)` is read by a small self-contained reader (no
//! external crate). It understands elements, attributes quoted with `'` or `"`, self-closing
//! tags, the predefined entities, decimal and hexadecimal character references, CDATA sections,
//! comments, processing instructions and namespace prefixes, and it rejects malformed documents
//! instead of guessing.

use std::borrow::Cow;
use std::ffi::c_void;
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{
    GetLastError, ERROR_ACCESS_DENIED, ERROR_EVT_CHANNEL_NOT_FOUND, ERROR_EVT_INVALID_QUERY,
    ERROR_INSUFFICIENT_BUFFER, ERROR_NO_MORE_ITEMS, ERROR_TIMEOUT,
};
use windows_sys::Win32::System::EventLog::{
    EvtClose, EvtNext, EvtQuery, EvtQueryChannelPath, EvtQueryFilePath, EvtQueryReverseDirection, EvtRender,
    EvtRenderEventXml, EVT_HANDLE,
};

// =================================================================================================
// Public API
// =================================================================================================

/// One event read from a log, reduced to the fields the tool uses.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct EventRecord {
    /// Log the event belongs to, from System/Channel (such as "System").
    pub channel: String,
    /// Event provider, from System/Provider/@Name (such as "Service Control Manager").
    pub provider: String,
    /// Event ID, from the text of System/EventID (the Qualifiers of classic events are ignored).
    pub id: u32,
    /// Record number of the event in its log, from System/EventRecordID.
    pub record_id: u64,
    /// FILETIME (UTC, 100 ns since 1601) from System/TimeCreated/@SystemTime.
    pub time: u64,
    /// EventData/Data elements as (Name attribute, text), unnamed ones as ("Data1", ...), in order;
    /// for events with UserData instead, the children of its first element as (element name, text).
    pub data: Vec<(String, String)>,
}

/// What to read from one channel.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EventQuery {
    /// Channel (log) name, such as "System" or "Microsoft-Windows-Windows Defender/Operational".
    pub channel: &'static str,
    /// Event IDs to keep; an empty slice keeps every ID.
    pub ids: &'static [u32],
    /// Extra XPath predicate, such as `EventData[Data[@Name='LogonType']='10']`, or "".
    pub filter: &'static str,
    /// 0: any level; otherwise keep levels 1..=level_max (1 critical, 2 error, 3 warning).
    pub level_max: u8,
    /// At most this many events for this query, the newest ones.
    pub max: usize,
}

/// Result of [`read_events`].
#[derive(Clone, Debug, Default, PartialEq)]
pub struct EventScan {
    /// The events found, query by query in the order of the queries, newest first within each.
    pub events: Vec<EventRecord>,
    /// (channel, reason) for each query that could not run: "not found on this PC",
    /// "administrator rights are needed", or the Windows error text.
    pub problems: Vec<(String, String)>,
}

/// The events of the last `days` days, newest first within each query.
///
/// `days == 0` means no time limit. Each query keeps at most its `max` newest events, ordered by
/// creation time (then record number), newest first. A query that cannot run adds one entry to
/// [`EventScan::problems`] and the other queries go on; a query that fails halfway keeps the
/// events read until then and reports the error as well. Identical problems are listed once.
/// A query with `max == 0` reads nothing but still reports a missing or forbidden channel.
pub fn read_events(queries: &[EventQuery], days: u32) -> EventScan {
    read_from(Source::Channel, queries, days)
}

/// The events of the last `days` days in a saved log file (.evtx), as [`read_events`] reads them
/// from the logs of this PC. Every query runs on the file: give only the queries of the log it was
/// saved from (the events keep the name of their log, from the file).
pub fn read_events_in_file(file: &str, queries: &[EventQuery], days: u32) -> EventScan {
    read_from(Source::File(file), queries, days)
}

/// Where events are read from: the logs of this PC (by the channel of each query), or a file.
#[derive(Clone, Copy)]
enum Source<'a> {
    Channel,
    File(&'a str),
}

fn read_from(source: Source, queries: &[EventQuery], days: u32) -> EventScan {
    let mut scan = EventScan::default();
    // One render buffer for the whole scan: it grows to the largest event and is reused.
    let mut render_buffer = Vec::new();
    for query in queries {
        let mut found = Vec::new();
        let mut reasons = Vec::new();
        let ids = unique_ids(query.ids);
        read_ids(
            source,
            query,
            &ids,
            days,
            &mut render_buffer,
            &mut found,
            &mut reasons,
        );
        // The log returns events in the order they were written; sort them by creation time,
        // which also merges the parts of a split ID list, then keep the newest ones.
        found.sort_by(|a, b| b.time.cmp(&a.time).then(b.record_id.cmp(&a.record_id)));
        found.truncate(query.max);
        scan.events.append(&mut found);
        for reason in reasons {
            let problem = (query.channel.to_string(), reason);
            if !scan.problems.contains(&problem) {
                scan.problems.push(problem);
            }
        }
    }
    scan
}

/// Parses the XML of one event as rendered by `EvtRender(EvtRenderEventXml)`.
///
/// Returns `None` when the document is not well formed, its root is not `Event`, or it has no
/// numeric System/EventID. Other missing System fields are left empty or zero. Values keep
/// their exact text (no trimming), with entities and character references decoded; a value made
/// of nested elements gives the concatenation of their text. Unnamed (or empty-named) Data
/// elements are named after their position among the Data elements: "Data1", "Data2", ...
pub fn parse_event_xml(xml: &str) -> Option<EventRecord> {
    // EvtRender counts the terminating NUL in its output: tolerate it if a caller keeps it.
    let event = parse_xml(xml.trim_end_matches('\0'))?;
    if event.name() != "Event" {
        return None;
    }
    let system = event.child("System")?;
    let id = system.child("EventID")?.text().trim().parse().ok()?;
    let provider = system
        .child("Provider")
        .and_then(|provider| provider.attribute("Name"))
        .unwrap_or_default()
        .to_string();
    let channel = system
        .child("Channel")
        .map(|channel| channel.text().trim().to_string())
        .unwrap_or_default();
    let record_id = system
        .child("EventRecordID")
        .and_then(|record| record.text().trim().parse().ok())
        .unwrap_or(0);
    let time = system
        .child("TimeCreated")
        .and_then(|created| created.attribute("SystemTime"))
        .and_then(parse_system_time)
        .unwrap_or(0);

    let data = if let Some(event_data) = event.child("EventData") {
        event_data
            .elements()
            .filter(|element| element.name() == "Data")
            .enumerate()
            .map(|(index, element)| {
                let name = match element.attribute("Name") {
                    Some(name) if !name.is_empty() => name.to_string(),
                    _ => format!("Data{}", index + 1),
                };
                (name, element.text())
            })
            .collect()
    } else if let Some(user_data) = event.child("UserData") {
        user_data
            .elements()
            .next()
            .map(|first| {
                first
                    .elements()
                    .map(|element| (element.name().to_string(), element.text()))
                    .collect()
            })
            .unwrap_or_default()
    } else {
        Vec::new()
    };

    Some(EventRecord {
        channel,
        provider,
        id,
        record_id,
        time,
        data,
    })
}

/// Converts an event time such as "2026-12-18T01:23:45.1234567Z" to a FILETIME (UTC, 100 ns
/// units since 1601-01-01).
///
/// The fraction may have any number of digits or be absent: digits beyond the seventh (below
/// 100 ns) are ignored. The trailing `Z` is optional; any other time zone suffix is rejected, as
/// are out-of-range fields (such as February 30) and years outside 1601..=9999.
pub fn parse_system_time(s: &str) -> Option<u64> {
    let s = s.trim();
    let s = s.strip_suffix('Z').unwrap_or(s);
    let bytes = s.as_bytes();
    if bytes.len() < 19
        || bytes[4] != b'-'
        || bytes[7] != b'-'
        || bytes[10] != b'T'
        || bytes[13] != b':'
        || bytes[16] != b':'
    {
        return None;
    }
    let year = parse_digits(&bytes[0..4])?;
    let month = parse_digits(&bytes[5..7])?;
    let day = parse_digits(&bytes[8..10])?;
    let hour = parse_digits(&bytes[11..13])?;
    let minute = parse_digits(&bytes[14..16])?;
    let second = parse_digits(&bytes[17..19])?;
    let fraction = match &bytes[19..] {
        [] => 0,
        [b'.', digits @ ..] if !digits.is_empty() && digits.iter().all(u8::is_ascii_digit) => {
            // Seven digits make 100 ns units: pad shorter fractions, drop the extra digits.
            (0..7).fold(0, |value, i| {
                value * 10 + digits.get(i).map_or(0, |digit| u64::from(digit - b'0'))
            })
        }
        _ => return None,
    };
    if !(1601..=9999).contains(&year)
        || !(1..=12).contains(&month)
        || !(1..=days_in_month(year, month)).contains(&day)
        || hour > 23
        || minute > 59
        || second > 59
    {
        return None;
    }
    let days = days_since_1601(year, month, day);
    let seconds = ((days * 24 + hour) * 60 + minute) * 60 + second;
    Some(seconds * FILETIME_TICKS_PER_SECOND + fraction)
}

/// Builds the XPath filter of a query, for example
/// `*[System[(EventID=7045 or EventID=104) and TimeCreated[timediff(@SystemTime) <= 2592000000]]]`.
///
/// * IDs: `EventID=n`, or `(EventID=a or EventID=b ...)` for several (duplicates removed); no ID
///   clause when `ids` is empty.
/// * Time: `TimeCreated[timediff(@SystemTime) <= ms]` for the last `days` days; none when
///   `days == 0`.
/// * Level: `Level=1` when `level_max == 1`, otherwise `(Level>=1 and Level<=level_max)`. Level 0
///   ("LogAlways") is deliberately left out although it is numerically lower: it is used by
///   audit events (the whole Security log, classic audit success/failure entries) and by events
///   logged unconditionally, none of which is a warning or an error.
/// * Filter: appended as ` and (filter)` next to the System predicate. The parentheses keep a
///   filter that contains `or` from changing the meaning of the whole expression.
///
/// With no clause at all the result is `*` (every event).
#[cfg_attr(not(test), allow(dead_code))] // The reader builds the filter of each part of a split query
pub fn build_xpath(q: &EventQuery, days: u32) -> String {
    xpath_for(q.ids, q.level_max, q.filter, days)
}

// =================================================================================================
// Query execution
// =================================================================================================

/// Problem reported when the channel does not exist on this computer.
const NOT_FOUND: &str = "not found on this PC";
/// Problem reported when the current user may not read the channel.
const ADMIN_NEEDED: &str = "administrator rights are needed";

/// Event handles requested from `EvtNext` per call.
const BATCH_SIZE: usize = 64;
/// Longest wait of one `EvtNext` call. When a filter has to scan a large log the call ends with
/// ERROR_TIMEOUT and the next call resumes where the service stopped, so this only keeps each
/// call short; [`QUERY_TIME_LIMIT`] bounds the whole query.
const NEXT_TIMEOUT_MS: u32 = 1_000;
/// Time after which a query that keeps timing out is abandoned (a hung or overloaded service).
/// The events read until then are kept.
const QUERY_TIME_LIMIT: Duration = Duration::from_secs(30);
/// Initial size of the render buffer in UTF-16 units; it grows when an event needs more.
const INITIAL_RENDER_UNITS: usize = 8 * 1024;
/// Milliseconds per day, the unit of `timediff` in event log XPath.
const MILLISECONDS_PER_DAY: u64 = 86_400_000;
/// FILETIME ticks (100 ns) per second.
const FILETIME_TICKS_PER_SECOND: u64 = 10_000_000;

/// Owns a wevtapi handle (a query result set or an event) and closes it when dropped, so each
/// handle is released exactly once on every path, early returns and panics included.
struct EvtHandle(EVT_HANDLE);

impl Drop for EvtHandle {
    fn drop(&mut self) {
        // SAFETY: the handle is a valid, non-null wevtapi handle owned by this guard alone.
        unsafe {
            EvtClose(self.0);
        }
    }
}

/// Reads the events of `query` restricted to `ids` (already free of duplicates) into `found`,
/// newest first, at most `query.max`; reasons for failures go to `reasons`.
///
/// When the service rejects the expression as invalid and there are several IDs, the list is
/// split in two halves read separately: the service refuses more than about twenty `EventID`
/// comparisons in one expression. A filter that is invalid in itself still ends with the
/// Windows error once a single ID is left.
fn read_ids(
    source: Source,
    query: &EventQuery,
    ids: &[u32],
    days: u32,
    render_buffer: &mut Vec<u16>,
    found: &mut Vec<EventRecord>,
    reasons: &mut Vec<String>,
) {
    let xpath = xpath_for(ids, query.level_max, query.filter, days);
    match open_query(source, query.channel, &xpath) {
        Ok(results) => {
            if let Err(reason) = fetch_events(&results, query, render_buffer, found) {
                reasons.push(reason);
            }
        }
        Err(ERROR_EVT_INVALID_QUERY) if ids.len() > 1 => {
            let (first, second) = ids.split_at(ids.len() / 2);
            read_ids(source, query, first, days, render_buffer, found, reasons);
            read_ids(source, query, second, days, render_buffer, found, reasons);
        }
        Err(code) => reasons.push(describe_error(code)),
    }
}

/// Opens a newest-first query on a channel of the local computer, or on a saved log file.
fn open_query(source: Source, channel: &str, xpath: &str) -> Result<EvtHandle, u32> {
    let (path, flags) = match source {
        Source::Channel => (to_wide(channel), EvtQueryChannelPath),
        Source::File(file) => (to_wide(file), EvtQueryFilePath),
    };
    let xpath = to_wide(xpath);
    // SAFETY: both pointers are NUL-terminated UTF-16 strings that outlive the call; a null
    // session handle means the local computer.
    let handle = unsafe {
        EvtQuery(
            0,
            path.as_ptr(),
            xpath.as_ptr(),
            flags | EvtQueryReverseDirection,
        )
    };
    if handle == 0 {
        Err(last_error())
    } else {
        Ok(EvtHandle(handle))
    }
}

/// Fetches up to `query.max` events from an open query and appends them to `found`.
///
/// Events read before an error are kept and the error is returned as the reason to report.
/// Events that cannot be rendered or decoded are skipped and reported once, with their count.
fn fetch_events(
    results: &EvtHandle,
    query: &EventQuery,
    render_buffer: &mut Vec<u16>,
    found: &mut Vec<EventRecord>,
) -> Result<(), String> {
    let started = Instant::now();
    let mut kept = 0;
    let mut skipped = 0usize;
    let mut skip_reason = String::new();

    while kept < query.max {
        let wanted = (query.max - kept).min(BATCH_SIZE);
        // Cleared before each call so that only handles written by this call are ever closed.
        let mut slots: [EVT_HANDLE; BATCH_SIZE] = [0; BATCH_SIZE];
        let mut returned = 0u32;
        // SAFETY: `slots` has room for `wanted` handles and `returned` is a valid out pointer.
        let ok = unsafe {
            EvtNext(
                results.0,
                wanted as u32,
                slots.as_mut_ptr(),
                NEXT_TIMEOUT_MS,
                0,
                &mut returned,
            )
        } != 0;
        let error = if ok { 0 } else { last_error() };

        // Take ownership of every returned handle before anything else, so each one is closed.
        let count = (returned as usize).min(wanted);
        let batch: Vec<EvtHandle> = slots[..count]
            .iter()
            .filter(|&&handle| handle != 0)
            .map(|&handle| EvtHandle(handle))
            .collect();

        for event in &batch {
            let record = render_event_xml(event.0, render_buffer)
                .map_err(describe_error)
                .and_then(|xml| {
                    parse_event_xml(&xml).ok_or_else(|| "unreadable event XML".to_string())
                });
            match record {
                Ok(mut record) => {
                    if record.channel.is_empty() {
                        record.channel = query.channel.to_string();
                    }
                    found.push(record);
                    kept += 1;
                }
                Err(reason) => {
                    if skipped == 0 {
                        skip_reason = reason;
                    }
                    skipped += 1;
                }
            }
        }

        if !ok {
            match error {
                ERROR_NO_MORE_ITEMS => break,
                // A long scan was cut by the per-call timeout: ask again, the query resumes.
                ERROR_TIMEOUT if started.elapsed() < QUERY_TIME_LIMIT => continue,
                _ => return Err(describe_error(error)),
            }
        }
        if batch.is_empty() {
            // Success without any event: nothing more will come, and looping could never end.
            break;
        }
    }

    if skipped > 0 {
        return Err(format!(
            "{skipped} event(s) could not be read: {skip_reason}"
        ));
    }
    Ok(())
}

/// Renders an event as XML, growing `buffer` when Windows asks for more room.
fn render_event_xml(event: EVT_HANDLE, buffer: &mut Vec<u16>) -> Result<String, u32> {
    if buffer.is_empty() {
        buffer.resize(INITIAL_RENDER_UNITS, 0);
    }
    loop {
        // EvtRender counts in bytes while the XML is UTF-16.
        let capacity = u32::try_from(buffer.len() * 2).unwrap_or(u32::MAX - 1);
        let mut used = 0u32;
        let mut property_count = 0u32;
        // SAFETY: `buffer` is writable for `capacity` bytes, the out pointers are valid, and the
        // rendering context must be null for EvtRenderEventXml.
        let ok = unsafe {
            EvtRender(
                0,
                event,
                EvtRenderEventXml,
                capacity,
                buffer.as_mut_ptr().cast::<c_void>(),
                &mut used,
                &mut property_count,
            )
        } != 0;
        if ok {
            let units = (used as usize / 2).min(buffer.len());
            let xml = &buffer[..units];
            // `used` includes the terminating NUL.
            let end = xml.iter().position(|&unit| unit == 0).unwrap_or(units);
            return Ok(String::from_utf16_lossy(&xml[..end]));
        }
        let error = last_error();
        let needed = (used as usize).div_ceil(2);
        // Retry only when Windows asks for a larger buffer, so the loop always ends.
        if error != ERROR_INSUFFICIENT_BUFFER || needed <= buffer.len() {
            return Err(error);
        }
        buffer.resize(needed, 0);
    }
}

/// Text reported for a failed call: the two expected cases in plain words, anything else as
/// the Windows message followed by its code.
fn describe_error(code: u32) -> String {
    match code {
        ERROR_EVT_CHANNEL_NOT_FOUND => NOT_FOUND.to_string(),
        ERROR_ACCESS_DENIED => ADMIN_NEEDED.to_string(),
        // std formats the system message (FormatMessageW), such as
        // "The specified query is invalid. (os error 15001)".
        _ => std::io::Error::from_raw_os_error(code as i32).to_string(),
    }
}

/// The calling thread's last Windows error code.
fn last_error() -> u32 {
    // SAFETY: GetLastError has no preconditions.
    unsafe { GetLastError() }
}

/// NUL-terminated UTF-16 copy of `text` for the wide-string APIs.
fn to_wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

/// The IDs in their first-seen order, without duplicates.
fn unique_ids(ids: &[u32]) -> Vec<u32> {
    let mut unique = Vec::with_capacity(ids.len());
    for &id in ids {
        if !unique.contains(&id) {
            unique.push(id);
        }
    }
    unique
}

/// [`build_xpath`] on its parts, so that a split ID list can reuse it.
fn xpath_for(ids: &[u32], level_max: u8, filter: &str, days: u32) -> String {
    let mut system = Vec::new();
    match unique_ids(ids).as_slice() {
        [] => {}
        [id] => system.push(format!("EventID={id}")),
        many => {
            let terms: Vec<String> = many.iter().map(|id| format!("EventID={id}")).collect();
            system.push(format!("({})", terms.join(" or ")));
        }
    }
    if days > 0 {
        let window = u64::from(days) * MILLISECONDS_PER_DAY;
        system.push(format!("TimeCreated[timediff(@SystemTime) <= {window}]"));
    }
    match level_max {
        0 => {}
        1 => system.push("Level=1".to_string()),
        max => system.push(format!("(Level>=1 and Level<={max})")),
    }

    let mut predicates = Vec::new();
    if !system.is_empty() {
        predicates.push(format!("System[{}]", system.join(" and ")));
    }
    let filter = filter.trim();
    if !filter.is_empty() {
        predicates.push(format!("({filter})"));
    }
    if predicates.is_empty() {
        "*".to_string()
    } else {
        format!("*[{}]", predicates.join(" and "))
    }
}

// =================================================================================================
// Time conversion
// =================================================================================================

/// Value of an ASCII decimal number, `None` if a byte is not a digit.
fn parse_digits(digits: &[u8]) -> Option<u64> {
    digits.iter().try_fold(0u64, |value, &digit| {
        digit
            .is_ascii_digit()
            .then(|| value * 10 + u64::from(digit - b'0'))
    })
}

/// Gregorian rule: every fourth year, except the centuries not divisible by 400.
fn is_leap_year(year: u64) -> bool {
    (year.is_multiple_of(4) && !year.is_multiple_of(100)) || year.is_multiple_of(400)
}

fn days_in_month(year: u64, month: u64) -> u64 {
    match month {
        2 if is_leap_year(year) => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

/// Days from 1601-01-01 to the given date (valid, year >= 1601).
fn days_since_1601(year: u64, month: u64, day: u64) -> u64 {
    /// Days before the first of each month in a common year.
    const DAYS_BEFORE_MONTH: [u64; 12] = [0, 31, 59, 90, 120, 151, 181, 212, 243, 273, 304, 334];
    // 1601 starts a 400-year Gregorian cycle, so the leap years before `year` are simply counted.
    let years = year - 1601;
    let mut days = years * 365 + years / 4 - years / 100 + years / 400;
    days += DAYS_BEFORE_MONTH[(month - 1) as usize];
    if month > 2 && is_leap_year(year) {
        days += 1;
    }
    days + day - 1
}

// =================================================================================================
// Minimal XML reader
// =================================================================================================

/// Deepest element nesting accepted. Event XML is about five levels deep; the limit keeps the
/// recursive helpers (text collection and drop) far from the stack limit on hostile input.
const MAX_XML_DEPTH: usize = 64;
/// Longest entity or character reference looked for after an `&`, `;` included ("&#x10FFFF;").
const MAX_ENTITY_LEN: usize = 12;

/// An element of a parsed document.
struct XmlElement<'a> {
    /// Name as written in the tags, with its namespace prefix if any.
    qualified_name: &'a str,
    /// Attributes as (local name, decoded value); namespace declarations are left out.
    attributes: Vec<(&'a str, Cow<'a, str>)>,
    children: Vec<XmlNode<'a>>,
}

/// A child of an element: another element, or text (character data or CDATA), already decoded.
enum XmlNode<'a> {
    Element(XmlElement<'a>),
    Text(Cow<'a, str>),
}

impl<'a> XmlElement<'a> {
    fn new(qualified_name: &'a str) -> Self {
        XmlElement {
            qualified_name,
            attributes: Vec::new(),
            children: Vec::new(),
        }
    }

    /// Name without its namespace prefix.
    fn name(&self) -> &'a str {
        local_name(self.qualified_name)
    }

    /// Child elements, in document order.
    fn elements<'s>(&'s self) -> impl Iterator<Item = &'s XmlElement<'a>> + 's {
        self.children.iter().filter_map(|child| match child {
            XmlNode::Element(element) => Some(element),
            XmlNode::Text(_) => None,
        })
    }

    /// First child element with this local name.
    fn child(&self, name: &str) -> Option<&XmlElement<'a>> {
        self.elements().find(|element| element.name() == name)
    }

    /// Decoded value of the attribute with this local name.
    fn attribute(&self, name: &str) -> Option<&str> {
        self.attributes
            .iter()
            .find(|(attribute, _)| *attribute == name)
            .map(|(_, value)| value.as_ref())
    }

    /// Text content: all descendant text concatenated, as XPath `string()` gives it.
    fn text(&self) -> String {
        let mut text = String::new();
        self.append_text(&mut text);
        text
    }

    fn append_text(&self, out: &mut String) {
        for child in &self.children {
            match child {
                XmlNode::Text(text) => out.push_str(text),
                XmlNode::Element(element) => element.append_text(out),
            }
        }
    }
}

/// Parses a complete document and returns its root element, or `None` when it is not well
/// formed: unclosed or mismatched tags, text or a second element outside the root, an
/// unterminated construct, or nesting deeper than [`MAX_XML_DEPTH`].
fn parse_xml(xml: &str) -> Option<XmlElement<'_>> {
    let mut open: Vec<XmlElement<'_>> = Vec::new();
    let mut root = None;
    let mut rest = xml.strip_prefix('\u{feff}').unwrap_or(xml);

    while !rest.is_empty() {
        if !rest.starts_with('<') {
            // Character data, up to the next markup.
            let end = rest.find('<').unwrap_or(rest.len());
            let (raw, tail) = rest.split_at(end);
            match open.last_mut() {
                Some(parent) => parent.children.push(XmlNode::Text(decode_entities(raw))),
                None if raw.trim().is_empty() => {}
                None => return None,
            }
            rest = tail;
        } else if let Some(body) = rest.strip_prefix("<!--") {
            rest = &body[body.find("-->")? + 3..];
        } else if let Some(body) = rest.strip_prefix("<![CDATA[") {
            let end = body.find("]]>")?;
            let parent = open.last_mut()?;
            parent
                .children
                .push(XmlNode::Text(Cow::Borrowed(&body[..end])));
            rest = &body[end + 3..];
        } else if let Some(body) = rest.strip_prefix("<?") {
            // Processing instruction, such as the XML declaration.
            rest = &body[body.find("?>")? + 2..];
        } else if rest.starts_with("<!") {
            // Document type declaration (never produced for events): skipped.
            rest = &rest[rest.find('>')? + 1..];
        } else if let Some(body) = rest.strip_prefix("</") {
            let end = body.find('>')?;
            let element = open.pop()?;
            if body[..end].trim_end() != element.qualified_name {
                return None;
            }
            attach(element, &mut open, &mut root)?;
            rest = &body[end + 1..];
        } else {
            let (element, self_closing, tail) = parse_start_tag(rest)?;
            if self_closing {
                attach(element, &mut open, &mut root)?;
            } else if open.len() < MAX_XML_DEPTH {
                open.push(element);
            } else {
                return None;
            }
            rest = tail;
        }
    }

    if open.is_empty() {
        root
    } else {
        None
    }
}

/// Adds a complete element to its parent, or makes it the root when no element is open.
/// Fails on a second top-level element.
fn attach<'a>(
    element: XmlElement<'a>,
    open: &mut [XmlElement<'a>],
    root: &mut Option<XmlElement<'a>>,
) -> Option<()> {
    if let Some(parent) = open.last_mut() {
        parent.children.push(XmlNode::Element(element));
    } else if root.is_none() {
        *root = Some(element);
    } else {
        return None;
    }
    Some(())
}

/// Parses the start tag at the beginning of `input`: `<name attr='value' ...>` or `<name .../>`.
/// Returns the element, whether the tag is self-closing, and the input after the tag.
fn parse_start_tag(input: &str) -> Option<(XmlElement<'_>, bool, &str)> {
    let is_space = |c: char| c.is_ascii_whitespace();
    let after_bracket = &input[1..];
    let name_len = after_bracket.find(|c: char| is_space(c) || c == '>' || c == '/')?;
    if name_len == 0 {
        return None;
    }
    let mut element = XmlElement::new(&after_bracket[..name_len]);
    let mut rest = &after_bracket[name_len..];
    loop {
        rest = rest.trim_start_matches(is_space);
        if let Some(tail) = rest.strip_prefix("/>") {
            return Some((element, true, tail));
        }
        if let Some(tail) = rest.strip_prefix('>') {
            return Some((element, false, tail));
        }
        // An attribute: name = 'value' or name = "value".
        let name_len = rest.find(|c: char| is_space(c) || matches!(c, '=' | '>' | '/'))?;
        if name_len == 0 {
            return None;
        }
        let name = &rest[..name_len];
        rest = rest[name_len..].trim_start_matches(is_space);
        rest = rest.strip_prefix('=')?.trim_start_matches(is_space);
        let quote = rest.chars().next().filter(|&c| c == '\'' || c == '"')?;
        let value_len = rest[1..].find(quote)?;
        let value = &rest[1..1 + value_len];
        rest = &rest[value_len + 2..];
        if name != "xmlns" && !name.starts_with("xmlns:") {
            element
                .attributes
                .push((local_name(name), decode_entities(value)));
        }
    }
}

/// Name without its namespace prefix: "ev:Event" gives "Event".
fn local_name(qualified_name: &str) -> &str {
    qualified_name
        .rsplit_once(':')
        .map_or(qualified_name, |(_, local)| local)
}

/// Replaces the predefined entities (`&lt;` `&gt;` `&amp;` `&quot;` `&apos;`) and the character
/// references (`&#NN;` `&#xNN;`). Anything else after an `&` is kept as written.
fn decode_entities(raw: &str) -> Cow<'_, str> {
    if !raw.contains('&') {
        return Cow::Borrowed(raw);
    }
    let mut decoded = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(ampersand) = rest.find('&') {
        decoded.push_str(&rest[..ampersand]);
        rest = &rest[ampersand..];
        // References are short: look for their ';' within the next few bytes only.
        let reference = rest
            .bytes()
            .take(MAX_ENTITY_LEN)
            .position(|byte| byte == b';')
            .and_then(|end| decode_reference(&rest[1..end]).map(|c| (c, end)));
        match reference {
            Some((c, end)) => {
                decoded.push(c);
                rest = &rest[end + 1..];
            }
            None => {
                decoded.push('&');
                rest = &rest[1..];
            }
        }
    }
    decoded.push_str(rest);
    Cow::Owned(decoded)
}

/// Character for an entity name or character reference written between `&` and `;`.
fn decode_reference(name: &str) -> Option<char> {
    match name {
        "lt" => Some('<'),
        "gt" => Some('>'),
        "amp" => Some('&'),
        "quot" => Some('"'),
        "apos" => Some('\''),
        _ => {
            let number = name.strip_prefix('#')?;
            let code = match number.strip_prefix('x') {
                Some(hex) if !hex.is_empty() && hex.bytes().all(|b| b.is_ascii_hexdigit()) => {
                    u32::from_str_radix(hex, 16).ok()?
                }
                None if !number.is_empty() && number.bytes().all(|b| b.is_ascii_digit()) => {
                    number.parse().ok()?
                }
                _ => return None,
            };
            // NUL is not a valid XML character; surrogates are not characters at all.
            char::from_u32(code).filter(|&c| c != '\0')
        }
    }
}

// =================================================================================================
// Tests
// =================================================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::{BTreeMap, HashSet};
    use std::time::{SystemTime, UNIX_EPOCH};

    /// Seconds between 1601-01-01 and 1970-01-01.
    const UNIX_EPOCH_SECONDS: u64 = 11_644_473_600;

    /// FILETIME of a Unix time plus a fraction in 100 ns units.
    fn filetime(unix_seconds: u64, ticks: u64) -> u64 {
        (unix_seconds + UNIX_EPOCH_SECONDS) * FILETIME_TICKS_PER_SECOND + ticks
    }

    /// "YYYY-MM-DDThh:mm:ssZ" for a FILETIME, written independently of `days_since_1601`.
    fn format_filetime(filetime: u64) -> String {
        let seconds = filetime / FILETIME_TICKS_PER_SECOND;
        let (mut days, second_of_day) = (seconds / 86_400, seconds % 86_400);
        let mut year = 1601;
        loop {
            let length = if is_leap_year(year) { 366 } else { 365 };
            if days < length {
                break;
            }
            days -= length;
            year += 1;
        }
        let mut month = 1;
        while days >= days_in_month(year, month) {
            days -= days_in_month(year, month);
            month += 1;
        }
        format!(
            "{year:04}-{month:02}-{:02}T{:02}:{:02}:{:02}Z",
            days + 1,
            second_of_day / 3600,
            second_of_day % 3600 / 60,
            second_of_day % 60
        )
    }

    fn now_filetime() -> u64 {
        let since_epoch = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
        filetime(
            since_epoch.as_secs(),
            u64::from(since_epoch.subsec_nanos()) / 100,
        )
    }

    /// Value of the first data field with this name.
    fn field<'r>(record: &'r EventRecord, name: &str) -> Option<&'r str> {
        record
            .data
            .iter()
            .find(|(field, _)| field == name)
            .map(|(_, value)| value.as_str())
    }

    fn pairs(items: &[(&str, &str)]) -> Vec<(String, String)> {
        items
            .iter()
            .map(|(name, value)| (name.to_string(), value.to_string()))
            .collect()
    }

    // ---------------------------------------------------------------------------------------------
    // Hand-written samples shaped like EvtRender output (all values are invented).
    // ---------------------------------------------------------------------------------------------

    /// System 7045: a service was installed (classic event with Qualifiers).
    const SERVICE_INSTALLED: &str = r#"<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Service Control Manager' Guid='{555908d1-a6d7-4695-8e1e-26931d2012f4}' EventSourceName='Service Control Manager'/><EventID Qualifiers='16384'>7045</EventID><Version>0</Version><Level>4</Level><Task>0</Task><Opcode>0</Opcode><Keywords>0x8080000000000000</Keywords><TimeCreated SystemTime='2026-12-17T09:15:02.4687500Z'/><EventRecordID>48213</EventRecordID><Correlation/><Execution ProcessID='812' ThreadID='9020'/><Channel>System</Channel><Computer>WORKSTATION-01</Computer><Security UserID='S-1-5-21-1111111111-2222222222-3333333333-1001'/></System><EventData><Data Name='ServiceName'>Example Updater</Data><Data Name='ImagePath'>&quot;C:\Program Files\Example\updater.exe&quot; --service</Data><Data Name='ServiceType'>user mode service</Data><Data Name='StartType'>auto start</Data><Data Name='AccountName'>LocalSystem</Data></EventData></Event>"#;

    /// System 104: a log was cleared (UserData instead of EventData; its Channel child must not
    /// be mistaken for System/Channel).
    const LOG_CLEARED: &str = r#"<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Microsoft-Windows-Eventlog' Guid='{fc65ddd8-d6ef-4962-83d5-6e5cfe9ce148}'/><EventID>104</EventID><Version>1</Version><Level>4</Level><Task>104</Task><Opcode>0</Opcode><Keywords>0x8000000000000000</Keywords><TimeCreated SystemTime='2026-12-16T22:04:11.0731429Z'/><EventRecordID>48190</EventRecordID><Correlation/><Execution ProcessID='1532' ThreadID='4410'/><Channel>System</Channel><Computer>WORKSTATION-01</Computer><Security UserID='S-1-5-21-1111111111-2222222222-3333333333-1001'/></System><UserData><LogFileCleared xmlns='http://manifests.microsoft.com/win/2004/08/windows/eventlog'><SubjectUserName>alice</SubjectUserName><SubjectDomainName>WORKSTATION-01</SubjectDomainName><Channel>Application</Channel><BackupPath></BackupPath><ClientProcessId>6120</ClientProcessId><ClientProcessStartKey>8162774324609223</ClientProcessStartKey></LogFileCleared></UserData></Event>"#;

    /// Security 4624: a remote interactive logon (28 Data fields; LogonProcessName really ends
    /// with a space).
    const LOGON: &str = r#"<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Microsoft-Windows-Security-Auditing' Guid='{54849625-5478-4994-a5ba-3e3b0328c30d}'/><EventID>4624</EventID><Version>3</Version><Level>0</Level><Task>12544</Task><Opcode>0</Opcode><Keywords>0x8020000000000000</Keywords><TimeCreated SystemTime='2026-12-15T07:42:19.9361870Z'/><EventRecordID>1048576</EventRecordID><Correlation ActivityID='{a3c1e2f4-0b6d-4c1e-9f7a-2d4b6c8e0f12}'/><Execution ProcessID='788' ThreadID='1204'/><Channel>Security</Channel><Computer>WORKSTATION-01</Computer><Security/></System><EventData><Data Name='SubjectUserSid'>S-1-5-18</Data><Data Name='SubjectUserName'>WORKSTATION-01$</Data><Data Name='SubjectDomainName'>WORKGROUP</Data><Data Name='SubjectLogonId'>0x3e7</Data><Data Name='TargetUserSid'>S-1-5-21-1111111111-2222222222-3333333333-1001</Data><Data Name='TargetUserName'>alice</Data><Data Name='TargetDomainName'>WORKSTATION-01</Data><Data Name='TargetLogonId'>0x2a5f1c3</Data><Data Name='LogonType'>10</Data><Data Name='LogonProcessName'>User32 </Data><Data Name='AuthenticationPackageName'>Negotiate</Data><Data Name='WorkstationName'>WORKSTATION-01</Data><Data Name='LogonGuid'>{00000000-0000-0000-0000-000000000000}</Data><Data Name='TransmittedServices'>-</Data><Data Name='LmPackageName'>-</Data><Data Name='KeyLength'>0</Data><Data Name='ProcessId'>0x1f4</Data><Data Name='ProcessName'>C:\Windows\System32\svchost.exe</Data><Data Name='IpAddress'>192.0.2.15</Data><Data Name='IpPort'>0</Data><Data Name='ImpersonationLevel'>%%1833</Data><Data Name='RestrictedAdminMode'>%%1843</Data><Data Name='RemoteCredentialGuard'>-</Data><Data Name='TargetOutboundUserName'>-</Data><Data Name='TargetOutboundDomainName'>-</Data><Data Name='VirtualAccount'>%%1843</Data><Data Name='TargetLinkedLogonId'>0x2a5f1e0</Data><Data Name='ElevatedToken'>%%1842</Data></EventData></Event>"#;

    /// Windows Defender 1116: malware detected (double-quoted attributes, Data names with
    /// spaces, self-closing and empty Data, entities in a URL, three fraction digits).
    const THREAT_DETECTED: &str = r#"<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><Provider Name="Microsoft-Windows-Windows Defender" Guid="{11cd958a-c507-4ef3-b3f2-5fd9dfbd2c78}"/><EventID>1116</EventID><Version>0</Version><Level>3</Level><Task>0</Task><Opcode>0</Opcode><Keywords>0x8000000000000000</Keywords><TimeCreated SystemTime="2026-12-14T16:03:27.512Z"/><EventRecordID>731</EventRecordID><Correlation/><Execution ProcessID="4012" ThreadID="7316"/><Channel>Microsoft-Windows-Windows Defender/Operational</Channel><Computer>WORKSTATION-01</Computer><Security UserID="S-1-5-18"/></System><EventData><Data Name="Product Name">Microsoft Defender Antivirus</Data><Data Name="Product Version">4.18.25110.5</Data><Data Name="Detection ID">{5B3A1F0C-7E2D-4A9B-8C61-0D4E2F7A9B13}</Data><Data Name="Detection Time">2026-12-14T16:03:27.498Z</Data><Data Name="Unused"/><Data Name="Unused2"></Data><Data Name="Threat ID">2147519003</Data><Data Name="Threat Name">Virus:DOS/EICAR_Test_File</Data><Data Name="Severity ID">5</Data><Data Name="Severity Name">Severe</Data><Data Name="Category ID">42</Data><Data Name="Category Name">Virus</Data><Data Name="FWLink">https://go.microsoft.com/fwlink/?linkid=37020&amp;name=Virus:DOS/EICAR_Test_File&amp;threatid=2147519003&amp;enterprise=0</Data><Data Name="Status Code">1</Data><Data Name="State">1</Data><Data Name="Source ID">3</Data><Data Name="Source Name">Real-Time Protection</Data><Data Name="Process Name">C:\Windows\explorer.exe</Data><Data Name="Detection User">WORKSTATION-01\alice</Data><Data Name="Path">file:_C:\Users\Public\Downloads\eicar.com.txt</Data><Data Name="Origin Name">Local machine</Data><Data Name="Action Name">Not Applicable</Data><Data Name="Security intelligence Version">AV: 1.441.112.0, AS: 1.441.112.0, NIS: 1.441.112.0</Data><Data Name="Engine Version">AM: 1.1.25110.1, NIS: 1.1.25110.1</Data></EventData></Event>"#;

    /// Classic Application event: unnamed, empty-named and self-closing Data, plus Binary.
    const CLASSIC: &str = r#"<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Example Classic Source'/><EventID Qualifiers='0'>1000</EventID><Version>0</Version><Level>2</Level><Task>100</Task><Opcode>0</Opcode><Keywords>0x80000000000000</Keywords><TimeCreated SystemTime='2026-12-13T11:00:00Z'/><EventRecordID>5</EventRecordID><Correlation/><Execution ProcessID='0' ThreadID='0'/><Channel>Application</Channel><Computer>WORKSTATION-01</Computer><Security/></System><EventData><Data>first value</Data><Data/><Data Name=''>third value</Data><Binary>0A0B0C</Binary></EventData></Event>"#;

    /// PowerShell 4104 as Event Viewer shows it: declaration, comment, indentation, spaces
    /// before "/>", nine fraction digits and a CDATA section.
    const PRETTY_SCRIPT_BLOCK: &str = r#"<?xml version="1.0" encoding="utf-16"?>
<!-- Written by hand for the tests -->
<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
  <System>
    <Provider Name="Microsoft-Windows-PowerShell" Guid="{a0c1853b-5c40-4b15-8766-3cf1c58f985a}" />
    <EventID>4104</EventID>
    <Version>1</Version>
    <Level>3</Level>
    <Task>2</Task>
    <Opcode>15</Opcode>
    <Keywords>0x0</Keywords>
    <TimeCreated SystemTime="2026-12-12T08:30:00.123456789Z" />
    <EventRecordID>77</EventRecordID>
    <Correlation ActivityID="{d2b6c1a0-0000-0000-0000-000000000000}" />
    <Execution ProcessID="5000" ThreadID="5004" />
    <Channel>Microsoft-Windows-PowerShell/Operational</Channel>
    <Computer>WORKSTATION-01</Computer>
    <Security UserID="S-1-5-21-1111111111-2222222222-3333333333-1001" />
  </System>
  <EventData>
    <Data Name="MessageNumber">1</Data>
    <Data Name="MessageTotal">1</Data>
    <Data Name="ScriptBlockText"><![CDATA[if ($a -lt 1) { "<ok> & done" }]]></Data>
    <Data Name="ScriptBlockId">3f2a6c0e-1d4b-4e8a-9c5f-7b1d2e3f4a5b</Data>
    <Data Name="Path" />
  </EventData>
</Event>
"#;

    /// Minimal event wrapping the given EventData content.
    fn with_event_data(event_data: &str) -> String {
        format!(
            "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System>\
             <Provider Name='Test'/><EventID>1</EventID><Channel>Application</Channel></System>\
             <EventData>{event_data}</EventData></Event>"
        )
    }

    // ---------------------------------------------------------------------------------------------
    // parse_event_xml
    // ---------------------------------------------------------------------------------------------

    #[test]
    fn parses_service_installed() {
        let record = parse_event_xml(SERVICE_INSTALLED).expect("valid event");
        assert_eq!(
            record,
            EventRecord {
                channel: "System".into(),
                provider: "Service Control Manager".into(),
                id: 7045,
                record_id: 48213,
                // 2026-12-17T09:15:02Z is Unix time 1_797_498_902.
                time: filetime(1_797_498_902, 4_687_500),
                data: pairs(&[
                    ("ServiceName", "Example Updater"),
                    (
                        "ImagePath",
                        r#""C:\Program Files\Example\updater.exe" --service"#
                    ),
                    ("ServiceType", "user mode service"),
                    ("StartType", "auto start"),
                    ("AccountName", "LocalSystem"),
                ]),
            }
        );
    }

    #[test]
    fn parses_log_cleared_user_data() {
        let record = parse_event_xml(LOG_CLEARED).expect("valid event");
        assert_eq!(
            record.channel, "System",
            "System/Channel, not UserData/.../Channel"
        );
        assert_eq!(record.provider, "Microsoft-Windows-Eventlog");
        assert_eq!(record.id, 104);
        assert_eq!(record.record_id, 48190);
        assert_eq!(
            format_filetime(record.time),
            "2026-12-16T22:04:11Z",
            "whole seconds"
        );
        assert_eq!(record.time % FILETIME_TICKS_PER_SECOND, 731_429);
        assert_eq!(
            record.data,
            pairs(&[
                ("SubjectUserName", "alice"),
                ("SubjectDomainName", "WORKSTATION-01"),
                ("Channel", "Application"),
                ("BackupPath", ""),
                ("ClientProcessId", "6120"),
                ("ClientProcessStartKey", "8162774324609223"),
            ])
        );
    }

    #[test]
    fn parses_logon_with_many_fields() {
        let record = parse_event_xml(LOGON).expect("valid event");
        assert_eq!(record.channel, "Security");
        assert_eq!(record.provider, "Microsoft-Windows-Security-Auditing");
        assert_eq!(record.id, 4624);
        assert_eq!(record.record_id, 1_048_576);
        assert_eq!(format_filetime(record.time), "2026-12-15T07:42:19Z");
        assert_eq!(record.data.len(), 28);
        assert_eq!(record.data[0], ("SubjectUserSid".into(), "S-1-5-18".into()));
        assert_eq!(record.data[27], ("ElevatedToken".into(), "%%1842".into()));
        assert_eq!(field(&record, "LogonType"), Some("10"));
        assert_eq!(
            field(&record, "LogonProcessName"),
            Some("User32 "),
            "not trimmed"
        );
        assert_eq!(field(&record, "IpAddress"), Some("192.0.2.15"));
        assert_eq!(
            field(&record, "ProcessName"),
            Some(r"C:\Windows\System32\svchost.exe")
        );
    }

    #[test]
    fn parses_defender_detection() {
        let record = parse_event_xml(THREAT_DETECTED).expect("valid event");
        assert_eq!(
            record.channel,
            "Microsoft-Windows-Windows Defender/Operational"
        );
        assert_eq!(record.provider, "Microsoft-Windows-Windows Defender");
        assert_eq!(record.id, 1116);
        assert_eq!(record.record_id, 731);
        // 2026-12-14T16:03:27Z is Unix time 1_797_264_207; ".512" is 5_120_000 ticks.
        assert_eq!(record.time, filetime(1_797_264_207, 5_120_000));
        assert_eq!(record.data.len(), 24);
        assert_eq!(
            field(&record, "Threat Name"),
            Some("Virus:DOS/EICAR_Test_File")
        );
        assert_eq!(field(&record, "Severity Name"), Some("Severe"));
        assert_eq!(field(&record, "Unused"), Some(""), "self-closing Data");
        assert_eq!(field(&record, "Unused2"), Some(""), "empty Data");
        assert_eq!(
            field(&record, "FWLink"),
            Some("https://go.microsoft.com/fwlink/?linkid=37020&name=Virus:DOS/EICAR_Test_File&threatid=2147519003&enterprise=0")
        );
        assert_eq!(
            field(&record, "Detection User"),
            Some(r"WORKSTATION-01\alice")
        );
    }

    #[test]
    fn names_unnamed_data_by_position_and_skips_binary() {
        let record = parse_event_xml(CLASSIC).expect("valid event");
        assert_eq!(record.id, 1000, "EventID text, Qualifiers ignored");
        assert_eq!(record.provider, "Example Classic Source");
        assert_eq!(format_filetime(record.time), "2026-12-13T11:00:00Z");
        assert_eq!(record.time % FILETIME_TICKS_PER_SECOND, 0);
        assert_eq!(
            record.data,
            pairs(&[
                ("Data1", "first value"),
                ("Data2", ""),
                ("Data3", "third value")
            ])
        );
    }

    #[test]
    fn parses_pretty_printed_xml_with_declaration_comment_and_cdata() {
        let record = parse_event_xml(PRETTY_SCRIPT_BLOCK).expect("valid event");
        assert_eq!(record.id, 4104);
        assert_eq!(record.channel, "Microsoft-Windows-PowerShell/Operational");
        assert_eq!(record.provider, "Microsoft-Windows-PowerShell");
        assert_eq!(record.record_id, 77);
        // Nine fraction digits: only the first seven count.
        assert_eq!(record.time % FILETIME_TICKS_PER_SECOND, 1_234_567);
        assert_eq!(
            record.data,
            pairs(&[
                ("MessageNumber", "1"),
                ("MessageTotal", "1"),
                ("ScriptBlockText", r#"if ($a -lt 1) { "<ok> & done" }"#),
                ("ScriptBlockId", "3f2a6c0e-1d4b-4e8a-9c5f-7b1d2e3f4a5b"),
                ("Path", ""),
            ])
        );
    }

    #[test]
    fn decodes_entities_in_text_and_attributes() {
        let xml = with_event_data(
            "<Data Name='Command &amp; Line'>cmd.exe /c &quot;echo a &amp;&amp; echo b&quot; \
             &gt; out.txt &lt; in.txt &apos;q&apos; &#65;&#x42;&#x20AC;&#128512;</Data>",
        );
        let record = parse_event_xml(&xml).expect("valid event");
        assert_eq!(
            record.data,
            pairs(&[(
                "Command & Line",
                "cmd.exe /c \"echo a && echo b\" > out.txt < in.txt 'q' AB\u{20ac}\u{1f600}"
            )])
        );
    }

    #[test]
    fn keeps_unknown_or_invalid_references_as_written() {
        let xml = with_event_data(
            "<Data Name='Odd'>&unknown; &amp &#xZZ; &#; &#0; &#xD800; &#X41; & AT&amp;T</Data>",
        );
        let record = parse_event_xml(&xml).expect("valid event");
        assert_eq!(
            field(&record, "Odd"),
            Some("&unknown; &amp &#xZZ; &#; &#0; &#xD800; &#X41; & AT&T")
        );
    }

    #[test]
    fn handles_attribute_quirks() {
        let xml = with_event_data(
            "<Data Name = \"a>b\" >v1</Data><Data Name='say \"hi\"'>v2</Data>\
             <Data\tName='tab'\n>v3</Data >",
        );
        let record = parse_event_xml(&xml).expect("valid event");
        assert_eq!(
            record.data,
            pairs(&[("a>b", "v1"), ("say \"hi\"", "v2"), ("tab", "v3")])
        );
    }

    #[test]
    fn concatenates_nested_text_in_user_data() {
        let xml = "<Event><System><EventID>1149</EventID></System><UserData>\
                   <EventXML xmlns='Event_NS'><Param1>alice</Param1>\
                   <Nested><A>1</A><B>2</B></Nested><Empty/></EventXML>\
                   <Ignored><X>y</X></Ignored></UserData></Event>";
        let record = parse_event_xml(xml).expect("valid event");
        assert_eq!(
            record.data,
            pairs(&[("Param1", "alice"), ("Nested", "12"), ("Empty", "")])
        );
    }

    #[test]
    fn accepts_namespace_prefixes() {
        let xml = "<ev:Event xmlns:ev='http://schemas.microsoft.com/win/2004/08/events/event'>\
                   <ev:System><ev:Provider ev:Name='P'/><ev:EventID>7</ev:EventID>\
                   <ev:Channel>C</ev:Channel></ev:System>\
                   <ev:EventData><ev:Data Name='k'>v</ev:Data></ev:EventData></ev:Event>";
        let record = parse_event_xml(xml).expect("valid event");
        assert_eq!(record.id, 7);
        assert_eq!(record.channel, "C");
        assert_eq!(record.provider, "P");
        assert_eq!(record.data, pairs(&[("k", "v")]));
    }

    #[test]
    fn defaults_missing_system_fields() {
        let record = parse_event_xml("<Event><System><EventID> 42 </EventID></System></Event>")
            .expect("valid event");
        assert_eq!(
            record,
            EventRecord {
                id: 42,
                ..EventRecord::default()
            }
        );
    }

    #[test]
    fn tolerates_trailing_nul_and_byte_order_mark() {
        let with_nul = format!("{SERVICE_INSTALLED}\0");
        assert_eq!(
            parse_event_xml(&with_nul),
            parse_event_xml(SERVICE_INSTALLED)
        );
        let with_bom = format!("\u{feff}{SERVICE_INSTALLED}");
        assert_eq!(
            parse_event_xml(&with_bom),
            parse_event_xml(SERVICE_INSTALLED)
        );
    }

    #[test]
    fn rejects_malformed_or_foreign_documents() {
        let rejected = [
            "",
            "   ",
            "not xml",
            "<Event>",
            "<Event><System><EventID>1</EventID></System>",
            "<Event><System><EventID>1</EventID></Sys></Event>",
            "<Other><System><EventID>1</EventID></System></Other>",
            "<Event><EventData/></Event>",
            "<Event><System/></Event>",
            "<Event><System><EventID>abc</EventID></System></Event>",
            "<Event><System><EventID>-1</EventID></System></Event>",
            "<Event><System><EventID>1</EventID></System></Event><Event/>",
            "text<Event><System><EventID>1</EventID></System></Event>",
            "<Event><System><EventID>1</EventID></System></Event>text",
            "<Event><System><Provider Name='x/></System></Event>",
            "<Event><System><Provider Name=x/><EventID>1</EventID></System></Event>",
            "<Event><System><Provider Name/><EventID>1</EventID></System></Event>",
            "<Event><System><EventID>1</EventID></System><!-- open</Event>",
            "<Event><System><EventID>1</EventID></System><![CDATA[x</Event>",
            "<Event><System><EventID>1</EventID></System>< /Event>",
            "<Event><System><EventID>1</EventID></System></Event",
        ];
        for xml in rejected {
            assert_eq!(parse_event_xml(xml), None, "{xml:?}");
        }
    }

    #[test]
    fn rejects_every_truncation_without_panicking() {
        for sample in [SERVICE_INSTALLED, THREAT_DETECTED, PRETTY_SCRIPT_BLOCK] {
            let complete = sample.trim_end();
            for end in (0..complete.len()).filter(|&end| complete.is_char_boundary(end)) {
                assert_eq!(parse_event_xml(&complete[..end]), None, "cut at {end}");
            }
        }
    }

    #[test]
    fn limits_nesting_depth() {
        let nested = |depth: usize| {
            format!(
                "<Event><System><EventID>1</EventID></System><UserData>{}{}</UserData></Event>",
                "<a>".repeat(depth),
                "</a>".repeat(depth)
            )
        };
        assert!(parse_event_xml(&nested(50)).is_some());
        assert_eq!(parse_event_xml(&nested(10_000)), None);
    }

    // ---------------------------------------------------------------------------------------------
    // parse_system_time
    // ---------------------------------------------------------------------------------------------

    #[test]
    fn converts_system_times_to_filetime() {
        assert_eq!(parse_system_time("1601-01-01T00:00:00Z"), Some(0));
        assert_eq!(
            parse_system_time("1970-01-01T00:00:00Z"),
            Some(116_444_736_000_000_000)
        );
        // 2026-12-18T01:23:45Z is Unix time 1_797_557_025.
        assert_eq!(
            parse_system_time("2026-12-18T01:23:45.1234567Z"),
            Some(filetime(1_797_557_025, 1_234_567))
        );
        assert_eq!(
            parse_system_time("2026-12-18T01:23:45Z"),
            Some(filetime(1_797_557_025, 0))
        );
        assert_eq!(
            parse_system_time("2026-12-18T01:23:45.5Z"),
            Some(filetime(1_797_557_025, 5_000_000))
        );
        assert_eq!(
            parse_system_time("2026-12-18T01:23:45.123Z"),
            Some(filetime(1_797_557_025, 1_230_000))
        );
        assert_eq!(
            parse_system_time("2026-12-18T01:23:45.123456789Z"),
            Some(filetime(1_797_557_025, 1_234_567))
        );
        assert_eq!(
            parse_system_time("2026-12-18T01:23:45.1234567"),
            Some(filetime(1_797_557_025, 1_234_567)),
            "Z is optional"
        );
        assert_eq!(
            parse_system_time(" 2026-12-18T01:23:45Z "),
            Some(filetime(1_797_557_025, 0))
        );
        assert_eq!(
            parse_system_time("9999-12-31T23:59:59.9999999Z"),
            Some(2_650_467_743_999_999_999)
        );
    }

    #[test]
    fn handles_leap_years_and_month_ends() {
        let day = 86_400 * FILETIME_TICKS_PER_SECOND;
        let at = |s: &str| parse_system_time(s).unwrap_or_else(|| panic!("{s}"));
        assert_eq!(at("2024-03-01T00:00:00Z") - at("2024-02-29T00:00:00Z"), day);
        assert_eq!(
            at("2000-03-01T00:00:00Z") - at("2000-02-28T00:00:00Z"),
            2 * day
        );
        assert_eq!(at("1900-03-01T00:00:00Z") - at("1900-02-28T00:00:00Z"), day);
        assert_eq!(at("2027-01-01T00:00:00Z") - at("2026-12-31T00:00:00Z"), day);
        assert_eq!(parse_system_time("2026-02-29T00:00:00Z"), None);
        assert_eq!(parse_system_time("1900-02-29T00:00:00Z"), None);
        assert_eq!(parse_system_time("2026-04-31T00:00:00Z"), None);
    }

    #[test]
    fn agrees_with_an_independent_calendar_walk() {
        for year in (1601..=2400).step_by(7) {
            for month in 1..=12 {
                let text = format!("{year:04}-{month:02}-28T13:14:15Z");
                let parsed = parse_system_time(&text).expect("valid date");
                assert_eq!(format_filetime(parsed), text);
            }
        }
    }

    #[test]
    fn rejects_invalid_system_times() {
        let rejected = [
            "",
            "2026-12-18",
            "2026-12-18T01:23",
            "2026-12-18T01:23:45.Z",
            "2026-12-18T01:23:45.12a4Z",
            "2026-12-18T01:23:45+01:00",
            "2026-12-18T01:23:45ZZ",
            "2026-12-18 01:23:45Z",
            "2026/12/18T01:23:45Z",
            "2026-12-18T24:00:00Z",
            "2026-12-18T01:60:00Z",
            "2026-12-18T01:23:60Z",
            "2026-00-10T00:00:00Z",
            "2026-13-10T00:00:00Z",
            "2026-12-00T00:00:00Z",
            "2026-12-32T00:00:00Z",
            "1600-12-31T23:59:59Z",
            "+026-12-18T01:23:45Z",
            "２０２６-12-18T01:23:45Z",
            "2026-12-18T01:23:4\u{e9}Z",
        ];
        for text in rejected {
            assert_eq!(parse_system_time(text), None, "{text:?}");
        }
    }

    // ---------------------------------------------------------------------------------------------
    // build_xpath
    // ---------------------------------------------------------------------------------------------

    fn query(ids: &'static [u32], filter: &'static str, level_max: u8) -> EventQuery {
        EventQuery {
            channel: "System",
            ids,
            filter,
            level_max,
            max: 10,
        }
    }

    #[test]
    fn builds_the_documented_example() {
        assert_eq!(
            build_xpath(&query(&[7045, 104], "", 0), 30),
            "*[System[(EventID=7045 or EventID=104) and TimeCreated[timediff(@SystemTime) <= 2592000000]]]"
        );
    }

    #[test]
    fn builds_level_and_filter_clauses() {
        assert_eq!(
            build_xpath(&query(&[4104], "", 3), 7),
            "*[System[EventID=4104 and TimeCreated[timediff(@SystemTime) <= 604800000] and (Level>=1 and Level<=3)]]"
        );
        assert_eq!(
            build_xpath(&query(&[1], "", 1), 1),
            "*[System[EventID=1 and TimeCreated[timediff(@SystemTime) <= 86400000] and Level=1]]"
        );
        assert_eq!(
            build_xpath(
                &query(&[4624], "EventData[Data[@Name='LogonType']='10']", 0),
                1
            ),
            "*[System[EventID=4624 and TimeCreated[timediff(@SystemTime) <= 86400000]] and (EventData[Data[@Name='LogonType']='10'])]"
        );
        assert_eq!(
            build_xpath(&query(&[11707, 11724], "System[Provider[@Name='MsiInstaller']]", 2), 0),
            "*[System[(EventID=11707 or EventID=11724) and (Level>=1 and Level<=2)] and (System[Provider[@Name='MsiInstaller']])]"
        );
    }

    #[test]
    fn omits_empty_clauses() {
        assert_eq!(build_xpath(&query(&[], "", 0), 0), "*");
        assert_eq!(
            build_xpath(&query(&[4624], "", 0), 0),
            "*[System[EventID=4624]]"
        );
        assert_eq!(
            build_xpath(&query(&[], "", 0), 2),
            "*[System[TimeCreated[timediff(@SystemTime) <= 172800000]]]"
        );
        assert_eq!(
            build_xpath(&query(&[], "  EventData[Data='x']  ", 0), 0),
            "*[(EventData[Data='x'])]"
        );
        assert_eq!(build_xpath(&query(&[], " ", 0), 0), "*");
    }

    #[test]
    fn removes_duplicate_ids_and_handles_extremes() {
        assert_eq!(
            build_xpath(&query(&[4624, 4624, 4625, 4624], "", 0), 0),
            "*[System[(EventID=4624 or EventID=4625)]]"
        );
        let longest = u64::from(u32::MAX) * MILLISECONDS_PER_DAY;
        assert_eq!(
            build_xpath(&query(&[], "", 255), u32::MAX),
            format!(
                "*[System[TimeCreated[timediff(@SystemTime) <= {longest}] and (Level>=1 and Level<=255)]]"
            )
        );
    }

    #[test]
    fn describes_expected_errors_in_plain_words() {
        assert_eq!(describe_error(ERROR_EVT_CHANNEL_NOT_FOUND), NOT_FOUND);
        assert_eq!(describe_error(ERROR_ACCESS_DENIED), ADMIN_NEEDED);
        assert!(describe_error(ERROR_EVT_INVALID_QUERY).ends_with("(os error 15001)"));
    }

    // ---------------------------------------------------------------------------------------------
    // Live tests: `cargo test -- --ignored --nocapture`. They print only channels, event IDs,
    // times and field names, never field values.
    // ---------------------------------------------------------------------------------------------

    #[test]
    #[ignore = "reads the event logs of this computer"]
    fn live_counts() {
        const DAYS: u32 = 30;
        const MISSING: &str = "Microsoft-Windows-DoesNotExist/Operational";
        const QUERIES: &[EventQuery] = &[
            EventQuery {
                channel: "System",
                ids: &[7045, 104],
                filter: "",
                level_max: 0,
                max: 50,
            },
            EventQuery {
                channel: "Application",
                ids: &[11707, 11724],
                filter: "System[Provider[@Name='MsiInstaller']]",
                level_max: 0,
                max: 50,
            },
            EventQuery {
                channel: "Microsoft-Windows-Windows Defender/Operational",
                ids: &[1116, 1117, 5001, 5007, 5010, 5012],
                filter: "",
                level_max: 0,
                max: 50,
            },
            EventQuery {
                channel: "Microsoft-Windows-PowerShell/Operational",
                ids: &[4104],
                filter: "",
                level_max: 3,
                max: 20,
            },
            EventQuery {
                channel: "Security",
                ids: &[4624],
                filter: "EventData[Data[@Name='LogonType']='10']",
                level_max: 0,
                max: 20,
            },
            EventQuery {
                channel: MISSING,
                ids: &[1],
                filter: "",
                level_max: 0,
                max: 10,
            },
        ];

        let started = Instant::now();
        let scan = read_events(QUERIES, DAYS);
        let elapsed = started.elapsed();

        println!(
            "read_events: {} queries, last {DAYS} days, {} events, {} problems, {:.1} ms",
            QUERIES.len(),
            scan.events.len(),
            scan.problems.len(),
            elapsed.as_secs_f64() * 1000.0
        );
        println!("xpath:");
        for query in QUERIES {
            println!("  {}: {}", query.channel, build_xpath(query, DAYS));
        }
        let mut counts: BTreeMap<(&str, u32), usize> = BTreeMap::new();
        for event in &scan.events {
            *counts
                .entry((event.channel.as_str(), event.id))
                .or_default() += 1;
        }
        println!("counts:");
        for query in QUERIES {
            for &id in query.ids {
                let count = counts.get(&(query.channel, id)).copied().unwrap_or(0);
                println!("  {} / {id}: {count}", query.channel);
            }
        }
        println!("problems:");
        for (channel, reason) in &scan.problems {
            println!("  {channel}: {reason}");
        }
        println!("samples (newest per channel and ID; field names only):");
        let mut shown = HashSet::new();
        for event in &scan.events {
            if shown.insert((event.channel.as_str(), event.id)) {
                let names: Vec<&str> = event.data.iter().map(|(name, _)| name.as_str()).collect();
                println!(
                    "  {} / {} at {}: [{}]",
                    event.channel,
                    event.id,
                    format_filetime(event.time),
                    names.join(", ")
                );
            }
        }

        assert!(scan
            .problems
            .contains(&(MISSING.to_string(), NOT_FOUND.to_string())));
        let oldest_allowed =
            now_filetime() - u64::from(DAYS + 1) * 86_400 * FILETIME_TICKS_PER_SECOND;
        for event in &scan.events {
            let query = QUERIES
                .iter()
                .find(|query| query.channel == event.channel)
                .expect("event from a queried channel");
            assert!(query.ids.contains(&event.id), "unexpected ID {}", event.id);
            assert!(event.time >= oldest_allowed, "event older than the window");
        }
        for query in QUERIES {
            let times: Vec<u64> = scan
                .events
                .iter()
                .filter(|event| event.channel == query.channel)
                .map(|event| event.time)
                .collect();
            assert!(times.len() <= query.max, "{} over its max", query.channel);
            assert!(
                times.windows(2).all(|pair| pair[0] >= pair[1]),
                "{} not newest first",
                query.channel
            );
        }
    }

    /// Sixty IDs in one query are more than the service accepts in one expression: the result
    /// must equal the union of small queries.
    #[test]
    #[ignore = "reads the event logs of this computer"]
    fn live_many_ids() {
        static MANY: [u32; 60] = {
            let mut ids = [0u32; 60];
            let mut i = 0;
            while i < ids.len() {
                ids[i] = 7000 + i as u32;
                i += 1;
            }
            ids
        };
        let whole = EventQuery {
            channel: "System",
            ids: &MANY,
            filter: "",
            level_max: 0,
            max: 100_000,
        };
        let parts: Vec<EventQuery> = MANY
            .chunks(10)
            .map(|ids| EventQuery { ids, ..whole })
            .collect();

        let started = Instant::now();
        let together = read_events(&[whole], 0);
        let elapsed = started.elapsed();
        let separately = read_events(&parts, 0);
        assert!(together.problems.is_empty(), "{:?}", together.problems);
        assert!(separately.problems.is_empty(), "{:?}", separately.problems);

        // Events written between the two scans are left out of the comparison.
        let last = together
            .events
            .iter()
            .map(|e| e.record_id)
            .max()
            .unwrap_or(0);
        let mut expected: Vec<u64> = separately
            .events
            .iter()
            .map(|event| event.record_id)
            .filter(|&record| record <= last)
            .collect();
        expected.sort_unstable();
        let mut actual: Vec<u64> = together.events.iter().map(|e| e.record_id).collect();
        actual.sort_unstable();
        println!(
            "60 IDs at once: {} events in {:.1} ms (split automatically); in chunks of 10: {}",
            actual.len(),
            elapsed.as_secs_f64() * 1000.0,
            expected.len()
        );
        assert_eq!(actual, expected);
        assert!(together
            .events
            .windows(2)
            .all(|pair| pair[0].time >= pair[1].time));
    }
}
