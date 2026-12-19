//! HTTPS requests with WinHTTP: the system proxy settings apply, the server certificate is
//! checked, and redirections are refused, so that only the server asked is ever read from.

use std::ffi::c_void;

use windows_sys::Win32::Foundation::SYSTEMTIME;

/// WinHTTP, declared here (the windows-sys features of the project do not include it).
mod winhttp {
    use std::ffi::c_void;
    windows_targets::link!("winhttp.dll" "system" fn WinHttpOpen(agent: *const u16, access_type: u32, proxy: *const u16, bypass: *const u16, flags: u32) -> *mut c_void);
    windows_targets::link!("winhttp.dll" "system" fn WinHttpConnect(session: *mut c_void, server: *const u16, port: u16, reserved: u32) -> *mut c_void);
    windows_targets::link!("winhttp.dll" "system" fn WinHttpOpenRequest(connect: *mut c_void, verb: *const u16, object: *const u16, version: *const u16, referrer: *const u16, accept_types: *const *const u16, flags: u32) -> *mut c_void);
    windows_targets::link!("winhttp.dll" "system" fn WinHttpSetOption(handle: *mut c_void, option: u32, buffer: *const c_void, length: u32) -> i32);
    windows_targets::link!("winhttp.dll" "system" fn WinHttpSetTimeouts(handle: *mut c_void, resolve: i32, connect: i32, send: i32, receive: i32) -> i32);
    windows_targets::link!("winhttp.dll" "system" fn WinHttpSendRequest(request: *mut c_void, headers: *const u16, headers_length: u32, optional: *const c_void, optional_length: u32, total_length: u32, context: usize) -> i32);
    windows_targets::link!("winhttp.dll" "system" fn WinHttpReceiveResponse(request: *mut c_void, reserved: *mut c_void) -> i32);
    windows_targets::link!("winhttp.dll" "system" fn WinHttpQueryHeaders(request: *mut c_void, info_level: u32, name: *const u16, buffer: *mut c_void, length: *mut u32, index: *mut u32) -> i32);
    windows_targets::link!("winhttp.dll" "system" fn WinHttpQueryDataAvailable(request: *mut c_void, available: *mut u32) -> i32);
    windows_targets::link!("winhttp.dll" "system" fn WinHttpReadData(request: *mut c_void, buffer: *mut c_void, to_read: u32, read: *mut u32) -> i32);
    windows_targets::link!("winhttp.dll" "system" fn WinHttpCloseHandle(handle: *mut c_void) -> i32);

    pub const ACCESS_TYPE_DEFAULT_PROXY: u32 = 0;
    pub const ACCESS_TYPE_AUTOMATIC_PROXY: u32 = 4;
    pub const FLAG_SECURE: u32 = 0x0080_0000;
    pub const OPTION_REDIRECT_POLICY: u32 = 88;
    pub const REDIRECT_POLICY_NEVER: u32 = 0;
    pub const OPTION_DECOMPRESSION: u32 = 118;
    pub const DECOMPRESSION_GZIP_DEFLATE: u32 = 1 | 2;
    pub const QUERY_STATUS_CODE: u32 = 19;
    pub const QUERY_LAST_MODIFIED: u32 = 11;
    pub const QUERY_FLAG_NUMBER: u32 = 0x2000_0000;
    pub const QUERY_FLAG_SYSTEMTIME: u32 = 0x4000_0000;
}

/// A WinHTTP handle, closed when dropped.
struct Internet(*mut c_void);

impl Drop for Internet {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                winhttp::WinHttpCloseHandle(self.0);
            }
        }
    }
}

/// Why a request failed.
pub enum Failure {
    /// No answer: why, and at which step ("the server did not answer in time (send)")
    Connection(String),
    /// The server answered with this HTTP status instead of 200 (0: none could be read)
    Status(u32),
    /// The server sent more than the most expected
    TooLarge,
    Cancelled,
}

/// What the server sent: the data, and the date it gives for it (Last-Modified).
pub struct Answer {
    pub data: Vec<u8>,
    pub modified: Option<SYSTEMTIME>,
}

/// The last WinHTTP error, in words, with the step that failed.
fn connection_failure(what: &str) -> Failure {
    let code = unsafe { windows_sys::Win32::Foundation::GetLastError() };
    let why = match code {
        12002 => "the server did not answer in time".to_string(),
        12007 => "the server name could not be resolved: is the PC connected to the Internet?".to_string(),
        12029 => "the connection to the server failed".to_string(),
        12030 => "the connection was closed".to_string(),
        12037 | 12038 | 12044 | 12045 | 12169 | 12175 => "the secure connection could not be established (certificate or TLS problem)".to_string(),
        _ => format!("WinHTTP error {}", code),
    };
    Failure::Connection(format!("{} ({})", why, what))
}

fn set_option(h: *mut c_void, option: u32, value: u32) -> bool {
    unsafe { winhttp::WinHttpSetOption(h, option, &value as *const u32 as *const c_void, 4) != 0 }
}

/// GETs https://`host``path` as "DeltaScope/<version>", with the extra request `headers` ("Name:
/// value" lines separated by CRLF, or nothing). `max`: the most bytes accepted. `go_on` gets the
/// number of bytes received so far, before each read: false cancels.
pub fn get(host: &str, path: &str, headers: &str, max: usize, mut go_on: impl FnMut(usize) -> bool) -> Result<Answer, Failure> {
    use winhttp::*;
    let agent = crate::win::wide(&format!("DeltaScope/{}", env!("CARGO_PKG_VERSION")));
    let host = crate::win::wide(host);
    let path = crate::win::wide(path);
    let verb = crate::win::wide("GET");
    let headers = (!headers.is_empty()).then(|| crate::win::wide(headers));
    let none = std::ptr::null::<u16>;
    unsafe {
        let mut session = Internet(WinHttpOpen(agent.as_ptr(), ACCESS_TYPE_AUTOMATIC_PROXY, none(), none(), 0));
        if session.0.is_null() {
            // Before Windows 8.1
            session = Internet(WinHttpOpen(agent.as_ptr(), ACCESS_TYPE_DEFAULT_PROXY, none(), none(), 0));
        }
        if session.0.is_null() {
            return Err(connection_failure("open"));
        }
        WinHttpSetTimeouts(session.0, 30_000, 30_000, 30_000, 60_000);
        set_option(session.0, OPTION_DECOMPRESSION, DECOMPRESSION_GZIP_DEFLATE);
        let connection = Internet(WinHttpConnect(session.0, host.as_ptr(), 443, 0));
        if connection.0.is_null() {
            return Err(connection_failure("connect"));
        }
        let request = Internet(WinHttpOpenRequest(connection.0, verb.as_ptr(), path.as_ptr(), none(), none(), std::ptr::null(), FLAG_SECURE));
        if request.0.is_null() {
            return Err(connection_failure("request"));
        }
        // Only this server: a redirection elsewhere is an error
        set_option(request.0, OPTION_REDIRECT_POLICY, REDIRECT_POLICY_NEVER);
        // The headers end with a null: their length is then counted by WinHTTP (u32::MAX)
        let (h, h_len) = headers.as_ref().map_or((none(), 0), |h| (h.as_ptr(), u32::MAX));
        if WinHttpSendRequest(request.0, h, h_len, std::ptr::null(), 0, 0, 0) == 0 || WinHttpReceiveResponse(request.0, std::ptr::null_mut()) == 0 {
            return Err(connection_failure("send"));
        }
        let mut status = 0u32;
        let mut len = 4u32;
        let ok = WinHttpQueryHeaders(request.0, QUERY_STATUS_CODE | QUERY_FLAG_NUMBER, none(), &mut status as *mut u32 as *mut c_void, &mut len, std::ptr::null_mut());
        if ok == 0 || status != 200 {
            return Err(Failure::Status(status));
        }
        let mut st: SYSTEMTIME = std::mem::zeroed();
        let mut len = std::mem::size_of_val(&st) as u32;
        let ok = WinHttpQueryHeaders(request.0, QUERY_LAST_MODIFIED | QUERY_FLAG_SYSTEMTIME, none(), &mut st as *mut _ as *mut c_void, &mut len, std::ptr::null_mut());
        let modified = (ok != 0).then_some(st);
        let mut data: Vec<u8> = Vec::new();
        loop {
            if !go_on(data.len()) {
                return Err(Failure::Cancelled);
            }
            let mut available = 0u32;
            if WinHttpQueryDataAvailable(request.0, &mut available) == 0 {
                return Err(connection_failure("receive"));
            }
            if available == 0 {
                break;
            }
            let start = data.len();
            if start + available as usize > max {
                return Err(Failure::TooLarge);
            }
            data.resize(start + available as usize, 0);
            let mut read = 0u32;
            if WinHttpReadData(request.0, data[start..].as_mut_ptr() as *mut c_void, available, &mut read) == 0 {
                return Err(connection_failure("receive"));
            }
            data.truncate(start + read as usize);
            if read == 0 {
                break;
            }
        }
        Ok(Answer { data, modified })
    }
}
