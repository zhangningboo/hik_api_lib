use base64::engine::general_purpose::STANDARD as BASE64_STD;
use base64::Engine;
use hmac::{Hmac, Mac};
use libc::{c_char, c_int};
use reqwest::blocking::Client;
use reqwest::header::{HeaderMap, HeaderName, HeaderValue, ACCEPT, CONTENT_TYPE};
use sha2::Sha256;
use std::cell::Cell;
use std::ffi::{CStr, CString};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use url::Url;
use uuid::Uuid;

pub const HTTPUTIL_ERR_SUCCESS: i32 = 0;
pub const HTTPUTIL_ERR_BASE: i32 = 10000;
pub const HTTPUTIL_ERR_PARAM: i32 = HTTPUTIL_ERR_BASE + 1;
pub const HTTPUTIL_ERR_ALLOC_SESSION: i32 = HTTPUTIL_ERR_BASE + 2;
pub const HTTPUTIL_ERR_SET_HEADER_FIELD: i32 = HTTPUTIL_ERR_BASE + 3;
pub const HTTPUTIL_ERR_SEND_REQUEST: i32 = HTTPUTIL_ERR_BASE + 4;
pub const HTTPUTIL_ERR_ALLOC_MEM: i32 = HTTPUTIL_ERR_BASE + 5;
pub const HTTPUTIL_ERR_GET_REDIRECT_URL: i32 = HTTPUTIL_ERR_BASE + 6;
pub const HTTPUTIL_ERR_OTHER: i32 = HTTPUTIL_ERR_BASE + 10000;

thread_local! {
    static LAST_STATUS: Cell<i32> = const { Cell::new(HTTPUTIL_ERR_SUCCESS) };
}

fn set_last_status(status: i32) {
    LAST_STATUS.with(|s| s.set(status));
}

fn get_last_status() -> i32 {
    LAST_STATUS.with(|s| s.get())
}

fn millis_since_epoch() -> i64 {
    let now = SystemTime::now();
    let dur = now
        .duration_since(UNIX_EPOCH)
        .unwrap_or_else(|_| Duration::from_millis(0));
    dur.as_millis() as i64
}

fn parse_cstr(ptr: *const c_char) -> Result<String, i32> {
    if ptr.is_null() {
        return Err(HTTPUTIL_ERR_PARAM);
    }
    let s = unsafe { CStr::from_ptr(ptr) };
    Ok(s.to_string_lossy().into_owned())
}

fn header_insert(map: &mut HeaderMap, name: HeaderName, value: &str) -> Result<(), i32> {
    let v = HeaderValue::from_str(value).map_err(|_| HTTPUTIL_ERR_SET_HEADER_FIELD)?;
    map.insert(name, v);
    Ok(())
}

fn canonical_path_and_query(url: &Url) -> String {
    let mut out = url.path().to_string();
    if let Some(q) = url.query() {
        if !q.is_empty() {
            out.push('?');
            let mut pairs: Vec<(String, String)> = url
                .query_pairs()
                .map(|(k, v)| (k.into_owned(), v.into_owned()))
                .collect();
            pairs.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
            for (idx, (k, v)) in pairs.into_iter().enumerate() {
                if idx > 0 {
                    out.push('&');
                }
                out.push_str(&k);
                out.push('=');
                out.push_str(&v);
            }
        }
    }
    out
}

fn build_string_to_sign(
    method: &str,
    accept: &str,
    content_md5: &str,
    content_type: &str,
    signed_headers: &[(String, String)],
    path_and_query: &str,
) -> String {
    let mut s = String::new();
    s.push_str(method);
    s.push('\n');
    s.push_str(accept);
    s.push('\n');
    s.push_str(content_md5);
    s.push('\n');
    s.push_str(content_type);
    s.push('\n');
    for (k, v) in signed_headers {
        s.push_str(k);
        s.push(':');
        s.push_str(v);
        s.push('\n');
    }
    s.push_str(path_and_query);
    s
}

fn hmac_sha256_base64(secret: &str, data: &str) -> String {
    let mut mac = Hmac::<Sha256>::new_from_slice(secret.as_bytes()).unwrap_or_else(|_| {
        Hmac::<Sha256>::new_from_slice(b"").expect("HMAC can be constructed from empty key")
    });
    mac.update(data.as_bytes());
    let bytes = mac.finalize().into_bytes();
    BASE64_STD.encode(bytes)
}

fn content_md5_base64(body: &[u8]) -> String {
    let digest = md5::compute(body);
    BASE64_STD.encode(digest.0)
}

fn build_client(timeout_secs: i32) -> Result<Client, i32> {
    if timeout_secs <= 0 {
        return Err(HTTPUTIL_ERR_PARAM);
    }
    let timeout = Duration::from_secs(timeout_secs as u64);
    Client::builder()
        .timeout(timeout)
        .danger_accept_invalid_certs(true)
        .build()
        .map_err(|_| HTTPUTIL_ERR_ALLOC_SESSION)
}

fn send_request(
    method: &str,
    url: &str,
    body: Option<&[u8]>,
    appkey: &str,
    secret: &str,
    timeout_secs: i32,
    language: Option<&str>,
) -> Result<Vec<u8>, i32> {
    let url = Url::parse(url).map_err(|_| HTTPUTIL_ERR_PARAM)?;
    let path_and_query = canonical_path_and_query(&url);

    let nonce = Uuid::new_v4().to_string();
    let timestamp = millis_since_epoch().to_string();

    let accept = "application/json";
    let content_type = if body.is_some() {
        "application/json;charset=UTF-8"
    } else {
        ""
    };
    let content_md5 = body.map(content_md5_base64).unwrap_or_default();

    let mut signed_headers: Vec<(String, String)> = vec![
        ("x-ca-key".to_string(), appkey.to_string()),
        ("x-ca-nonce".to_string(), nonce.clone()),
        ("x-ca-timestamp".to_string(), timestamp.clone()),
        ("x-ca-signature-method".to_string(), "HmacSHA256".to_string()),
    ];
    signed_headers.sort_by(|a, b| a.0.cmp(&b.0));

    let string_to_sign = build_string_to_sign(
        method,
        accept,
        &content_md5,
        content_type,
        &signed_headers,
        &path_and_query,
    );
    let signature = hmac_sha256_base64(secret, &string_to_sign);
    let signature_headers = signed_headers
        .iter()
        .map(|(k, _)| k.as_str())
        .collect::<Vec<_>>()
        .join(",");

    let mut headers = HeaderMap::new();
    header_insert(&mut headers, ACCEPT, accept)?;
    if !content_type.is_empty() {
        header_insert(&mut headers, CONTENT_TYPE, content_type)?;
    }
    if !content_md5.is_empty() {
        header_insert(
            &mut headers,
            HeaderName::from_static("content-md5"),
            &content_md5,
        )?;
    }
    if let Some(lang) = language {
        if !lang.is_empty() {
            header_insert(&mut headers, HeaderName::from_static("accept-language"), lang)?;
        }
    }
    header_insert(
        &mut headers,
        HeaderName::from_static("x-ca-signature-method"),
        "HmacSHA256",
    )?;
    header_insert(
        &mut headers,
        HeaderName::from_static("x-ca-signature-headers"),
        &signature_headers,
    )?;
    header_insert(
        &mut headers,
        HeaderName::from_static("x-ca-key"),
        appkey,
    )?;
    header_insert(
        &mut headers,
        HeaderName::from_static("x-ca-nonce"),
        &nonce,
    )?;
    header_insert(
        &mut headers,
        HeaderName::from_static("x-ca-timestamp"),
        &timestamp,
    )?;
    header_insert(
        &mut headers,
        HeaderName::from_static("x-ca-signature"),
        &signature,
    )?;

    let client = build_client(timeout_secs)?;
    let mut req = match method {
        "GET" => client.get(url),
        "POST" => client.post(url),
        _ => return Err(HTTPUTIL_ERR_PARAM),
    }
    .headers(headers);
    if let Some(body) = body {
        req = req.body(body.to_vec());
    }

    let resp = req.send().map_err(|_| HTTPUTIL_ERR_SEND_REQUEST)?;
    let status = resp.status();
    if !status.is_success() {
        return Err(status.as_u16() as i32);
    }
    resp.bytes()
        .map(|b| b.to_vec())
        .map_err(|_| HTTPUTIL_ERR_OTHER)
}

fn alloc_bytes_for_c(bytes: &[u8], data_len_out: *mut c_int) -> Result<*mut c_char, i32> {
    if data_len_out.is_null() {
        return Err(HTTPUTIL_ERR_PARAM);
    }
    let len = bytes.len();
    unsafe {
        *data_len_out = len as c_int;
        let alloc_size = if len == 0 { 1 } else { len };
        let ptr = libc::malloc(alloc_size) as *mut u8;
        if ptr.is_null() {
            return Err(HTTPUTIL_ERR_ALLOC_MEM);
        }
        if len > 0 {
            std::ptr::copy_nonoverlapping(bytes.as_ptr(), ptr, len);
        }
        Ok(ptr as *mut c_char)
    }
}

pub fn post(url: &str, body: &str, appkey: &str, secret: &str, timeout_secs: i32) -> Result<Vec<u8>, i32> {
    send_request(
        "POST",
        url,
        Some(body.as_bytes()),
        appkey,
        secret,
        timeout_secs,
        None,
    )
}

pub fn get(url: &str, appkey: &str, secret: &str, timeout_secs: i32) -> Result<Vec<u8>, i32> {
    send_request("GET", url, None, appkey, secret, timeout_secs, None)
}

#[no_mangle]
pub extern "C" fn HTTPUTIL_Post(
    url: *const c_char,
    body: *const c_char,
    appkey: *const c_char,
    secret: *const c_char,
    timeout: c_int,
    data_len: *mut c_int,
) -> *mut c_char {
    set_last_status(HTTPUTIL_ERR_SUCCESS);
    let url = match parse_cstr(url) {
        Ok(v) => v,
        Err(e) => {
            set_last_status(e);
            return std::ptr::null_mut();
        }
    };
    let body = match parse_cstr(body) {
        Ok(v) => v,
        Err(e) => {
            set_last_status(e);
            return std::ptr::null_mut();
        }
    };
    let appkey = match parse_cstr(appkey) {
        Ok(v) => v,
        Err(e) => {
            set_last_status(e);
            return std::ptr::null_mut();
        }
    };
    let secret = match parse_cstr(secret) {
        Ok(v) => v,
        Err(e) => {
            set_last_status(e);
            return std::ptr::null_mut();
        }
    };

    match send_request(
        "POST",
        &url,
        Some(body.as_bytes()),
        &appkey,
        &secret,
        timeout as i32,
        None,
    ) {
        Ok(bytes) => match alloc_bytes_for_c(&bytes, data_len) {
            Ok(ptr) => ptr,
            Err(e) => {
                set_last_status(e);
                std::ptr::null_mut()
            }
        },
        Err(e) => {
            set_last_status(e);
            std::ptr::null_mut()
        }
    }
}

#[no_mangle]
pub extern "C" fn HTTPUTIL_Get(
    url: *const c_char,
    appkey: *const c_char,
    secret: *const c_char,
    timeout: c_int,
    data_len: *mut c_int,
) -> *mut c_char {
    set_last_status(HTTPUTIL_ERR_SUCCESS);
    let url = match parse_cstr(url) {
        Ok(v) => v,
        Err(e) => {
            set_last_status(e);
            return std::ptr::null_mut();
        }
    };
    let appkey = match parse_cstr(appkey) {
        Ok(v) => v,
        Err(e) => {
            set_last_status(e);
            return std::ptr::null_mut();
        }
    };
    let secret = match parse_cstr(secret) {
        Ok(v) => v,
        Err(e) => {
            set_last_status(e);
            return std::ptr::null_mut();
        }
    };

    match send_request("GET", &url, None, &appkey, &secret, timeout as i32, None) {
        Ok(bytes) => match alloc_bytes_for_c(&bytes, data_len) {
            Ok(ptr) => ptr,
            Err(e) => {
                set_last_status(e);
                std::ptr::null_mut()
            }
        },
        Err(e) => {
            set_last_status(e);
            std::ptr::null_mut()
        }
    }
}

#[no_mangle]
pub extern "C" fn HTTPUTIL_PostWithLanguage(
    url: *const c_char,
    body: *const c_char,
    appkey: *const c_char,
    secret: *const c_char,
    timeout: c_int,
    data_len: *mut c_int,
    language: *const c_char,
) -> *mut c_char {
    set_last_status(HTTPUTIL_ERR_SUCCESS);
    let url = match parse_cstr(url) {
        Ok(v) => v,
        Err(e) => {
            set_last_status(e);
            return std::ptr::null_mut();
        }
    };
    let body = match parse_cstr(body) {
        Ok(v) => v,
        Err(e) => {
            set_last_status(e);
            return std::ptr::null_mut();
        }
    };
    let appkey = match parse_cstr(appkey) {
        Ok(v) => v,
        Err(e) => {
            set_last_status(e);
            return std::ptr::null_mut();
        }
    };
    let secret = match parse_cstr(secret) {
        Ok(v) => v,
        Err(e) => {
            set_last_status(e);
            return std::ptr::null_mut();
        }
    };
    let language = if language.is_null() {
        Some("zh_CN".to_string())
    } else {
        match parse_cstr(language) {
            Ok(v) => Some(v),
            Err(_) => Some("zh_CN".to_string()),
        }
    };

    match send_request(
        "POST",
        &url,
        Some(body.as_bytes()),
        &appkey,
        &secret,
        timeout as i32,
        language.as_deref(),
    ) {
        Ok(bytes) => match alloc_bytes_for_c(&bytes, data_len) {
            Ok(ptr) => ptr,
            Err(e) => {
                set_last_status(e);
                std::ptr::null_mut()
            }
        },
        Err(e) => {
            set_last_status(e);
            std::ptr::null_mut()
        }
    }
}

#[no_mangle]
pub extern "C" fn HTTPUTIL_GetWithLanguage(
    url: *const c_char,
    appkey: *const c_char,
    secret: *const c_char,
    timeout: c_int,
    data_len: *mut c_int,
    language: *const c_char,
) -> *mut c_char {
    set_last_status(HTTPUTIL_ERR_SUCCESS);
    let url = match parse_cstr(url) {
        Ok(v) => v,
        Err(e) => {
            set_last_status(e);
            return std::ptr::null_mut();
        }
    };
    let appkey = match parse_cstr(appkey) {
        Ok(v) => v,
        Err(e) => {
            set_last_status(e);
            return std::ptr::null_mut();
        }
    };
    let secret = match parse_cstr(secret) {
        Ok(v) => v,
        Err(e) => {
            set_last_status(e);
            return std::ptr::null_mut();
        }
    };
    let language = if language.is_null() {
        Some("zh_CN".to_string())
    } else {
        match parse_cstr(language) {
            Ok(v) => Some(v),
            Err(_) => Some("zh_CN".to_string()),
        }
    };

    match send_request(
        "GET",
        &url,
        None,
        &appkey,
        &secret,
        timeout as i32,
        language.as_deref(),
    ) {
        Ok(bytes) => match alloc_bytes_for_c(&bytes, data_len) {
            Ok(ptr) => ptr,
            Err(e) => {
                set_last_status(e);
                std::ptr::null_mut()
            }
        },
        Err(e) => {
            set_last_status(e);
            std::ptr::null_mut()
        }
    }
}

#[no_mangle]
pub extern "C" fn HTTPUTIL_Free(buffer: *mut c_char) {
    if buffer.is_null() {
        return;
    }
    unsafe {
        libc::free(buffer as *mut libc::c_void);
    }
}

#[no_mangle]
pub extern "C" fn HTTPUTIL_GetLastStatus() -> c_int {
    get_last_status() as c_int
}

pub fn post_with_language(
    url: &str,
    body: &str,
    appkey: &str,
    secret: &str,
    timeout_secs: i32,
    language: &str,
) -> Result<Vec<u8>, i32> {
    send_request(
        "POST",
        url,
        Some(body.as_bytes()),
        appkey,
        secret,
        timeout_secs,
        Some(language),
    )
}

pub fn get_with_language(
    url: &str,
    appkey: &str,
    secret: &str,
    timeout_secs: i32,
    language: &str,
) -> Result<Vec<u8>, i32> {
    send_request(
        "GET",
        url,
        None,
        appkey,
        secret,
        timeout_secs,
        Some(language),
    )
}

pub fn bytes_to_string_lossy(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

pub fn status_to_string(status: i32) -> String {
    if status == HTTPUTIL_ERR_SUCCESS {
        return "success".to_string();
    }
    if status > 0 && status < HTTPUTIL_ERR_BASE {
        return format!("http_status={status}");
    }
    match status {
        HTTPUTIL_ERR_PARAM => "param_error".to_string(),
        HTTPUTIL_ERR_ALLOC_SESSION => "alloc_session_error".to_string(),
        HTTPUTIL_ERR_SET_HEADER_FIELD => "set_header_error".to_string(),
        HTTPUTIL_ERR_SEND_REQUEST => "send_request_error".to_string(),
        HTTPUTIL_ERR_ALLOC_MEM => "alloc_mem_error".to_string(),
        HTTPUTIL_ERR_GET_REDIRECT_URL => "get_redirect_url_error".to_string(),
        _ => format!("error={status}"),
    }
}

pub fn c_string_from_bytes(bytes: &[u8]) -> Result<CString, i32> {
    CString::new(bytes).map_err(|_| HTTPUTIL_ERR_OTHER)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_path_and_query_sorts_pairs() {
        let url = Url::parse("https://example.com/a/b?b=2&a=1&b=1").unwrap();
        assert_eq!(canonical_path_and_query(&url), "/a/b?a=1&b=1&b=2");
    }

    #[test]
    fn build_string_to_sign_formatting() {
        let signed = vec![
            ("x-ca-key".to_string(), "k".to_string()),
            ("x-ca-nonce".to_string(), "n".to_string()),
        ];
        let s = build_string_to_sign(
            "POST",
            "application/json",
            "md5",
            "application/json;charset=UTF-8",
            &signed,
            "/artemis/api/test",
        );
        assert_eq!(
            s,
            "POST\napplication/json\nmd5\napplication/json;charset=UTF-8\nx-ca-key:k\nx-ca-nonce:n\n/artemis/api/test"
        );
    }

    #[test]
    fn hmac_is_stable() {
        let sig = hmac_sha256_base64("secret", "data");
        assert_eq!(sig, "GywWt1vSqHDBFBU8zaW8/KYzFLxyL6Fg1pDeEzzLuds=");
    }
}
