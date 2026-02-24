use std::env;

fn main() {
    let url = env::var("HIK_URL")
        .unwrap_or_else(|_| "https://127.0.0.1:443/artemis/api/resource/v1/cameras".to_string());
    let body = env::var("HIK_BODY")
        .unwrap_or_else(|_| r#"{"pageNo":1,"pageSize":20,"treeCode":"0"}"#.to_string());
    let appkey = env::var("HIK_APPKEY").unwrap_or_else(|_| "your_appkey".to_string());
    let secret = env::var("HIK_SECRET").unwrap_or_else(|_| "your_secret".to_string());
    let timeout = env::var("HIK_TIMEOUT")
        .ok()
        .and_then(|v| v.parse::<i32>().ok())
        .unwrap_or(15);
    let language = env::var("HIK_LANGUAGE").unwrap_or_else(|_| "zh_CN".to_string());
    let method = env::var("HIK_METHOD").unwrap_or_else(|_| "POST".to_string());

    let resp = match method.to_uppercase().as_str() {
        "GET" => HttpUtil::get_with_language(&url, &appkey, &secret, timeout, &language),
        _ => HttpUtil::post_with_language(&url, &body, &appkey, &secret, timeout, &language),
    };

    match resp {
        Ok(bytes) => {
            print!("{}", HttpUtil::bytes_to_string_lossy(&bytes));
        }
        Err(status) => {
            eprintln!(
                "Http request fail, status is {} ({})",
                status,
                HttpUtil::status_to_string(status)
            );
            std::process::exit(1);
        }
    }
}
