# rust_version

该目录是对 [c++_version](file:///data/workspace/hik-api-test/c++_version) 中 `HttpUtil` 的 Rust 改写实现。`c++_version` 目录不做任何改动。

提供能力：
- 与 C++ 头文件一致的 C ABI：`HTTPUTIL_Post / HTTPUTIL_Get / HTTPUTIL_*WithLanguage / HTTPUTIL_Free / HTTPUTIL_GetLastStatus`
- 一个示例程序：`HttpUtilTest`（等价于 C++ 的 `HttpUtilTest.cpp`，发起一次请求并打印响应）

## 构建

```bash
cd rust_version
cargo build --release
```

产物：
- 动态库：`target/release/libHttpUtil.so`
- 示例程序：`target/release/HttpUtilTest`

## 运行示例

示例程序通过环境变量配置请求参数：

```bash
cd rust_version
HIK_URL='https://127.0.0.1:443/artemis/api/video/v2/cameras/previewURLs' \
HIK_BODY='{"pageNo":1,"pageSize":20,"treeCode":"0","cameraIndexCode":"123"}' \
HIK_APPKEY='你的APPKey' \
HIK_SECRET='你的APPSecret' \
HIK_TIMEOUT=15 \
HIK_LANGUAGE='zh_CN' \
HIK_METHOD='POST' \
cargo run --release --bin HttpUtilTest
```

失败时会输出 `status`（与 C++ 版本约定一致：`0` 成功；`10000~20000` 为库内部错误；`0~9999` 为 HTTP 状态码）。

注意：当前实现默认跳过 TLS 证书校验（适配常见自签名/内网环境）。如需启用严格校验，请调整 [lib.rs](file:///data/workspace/hik-api-test/rust_version/src/lib.rs) 中的 `Client::builder()` 配置。

## 签名说明

该实现使用 `x-ca-*` 头的 HmacSHA256 + Base64 摘要签名方式生成 `x-ca-signature`，签名串格式参考 API 网关通用规则（`HTTPMethod / Accept / Content-MD5 / Content-Type / Date / Headers / PathAndParameters`）。

当服务端返回 `Invalid Signature` 并携带 `StringToSign` 时，可直接对比服务端给出的 `StringToSign` 与本地拼接的字符串是否逐字符一致（尤其是多出来/缺少的换行）。

## C/C++ 调用

可直接包含 [include/HttpUtil.h](file:///data/workspace/hik-api-test/rust_version/include/HttpUtil.h) 并链接 `libHttpUtil.so`。
