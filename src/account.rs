//! 账号凭证归一化与身份提取。
//!
//! ── 三种登录方式最终都归一成同一个 secret 结构 ──
//!
//! ```json
//! {
//!   "kind": "cookie" | "password" | "sms",
//!   "cookie": "session=...; ks_device=...",
//!   "userId": "1155551346",
//!   "label": "187****3414",
//!   "deviceId": "..."
//! }
//! ```
//!
//! 上层（chat / models）只认 `cookie` 字段，不关心是怎么登进来的。
//! 这样三种登录方式共用同一条转发链路，不用写三套。

use crate::util;
use agent2api_wasm_sdk::{json, Error, Result, Value};

/// 从 params.secret 或 params.source 里取出归一化后的账号。
///
/// ── 输入形态不止一种 ──
///
/// 1. 密码登录成功后：插件自己构造 { kind:"password", cookie:... }
/// 2. Cookie 粘贴：用户可能贴整行 "a=1; b=2"，也可能只贴单个值
/// 3. 凭据文件导入：整个 JSON 里带 cookie 字段
///
/// 这里全部收敛到同一条路径。
pub fn normalize(params: &Value) -> Result<Value> {
    // 优先读 secret（已保存账号再归一化时走这条）
    let source = if params.get("secret").is_some_and(|v| !v.is_null()) {
        &params["secret"]
    } else {
        params.get("source").unwrap_or(&Value::Null)
    };
    if source.is_null() {
        return Err(Error::http(400, "缺少账号凭据"));
    }

    // source.payload 里可能是 JSON 字符串，也可能是对象
    let payload = unwrap_payload(source);

    // 1. 找现成的 cookie 字符串
    let mut raw_cookie = util::text(&payload, &["cookie", "cookieHeader", "Cookie"]);
    if raw_cookie.is_empty() {
        // 也可能是单值字段
        raw_cookie = util::text(&payload, &["session", "sessionId", "sid", "token"]);
        if !raw_cookie.is_empty() {
            raw_cookie = format!("session={raw_cookie}");
        }
    }
    if raw_cookie.is_empty() {
        return Err(Error::http(400, "没有找到 cookie 或 session，请重新登录"));
    }

    // 2. 清洗并挑出有意义的字段
    let raw_cookie = util::safe_text(&raw_cookie, 8192);
    let pairs = util::parse_cookie_header(&raw_cookie);
    if pairs.is_empty() {
        return Err(Error::http(400, "Cookie 解析后为空，格式可能不对"));
    }
    let kept = util::pick_auth_cookies(&pairs);
    // 一个都没认出来时，把原始对全部保留 —— 宁可多带也别漏掉身份字段
    let kept = if kept.is_empty() { pairs } else { kept };
    let cookie = util::join_cookies(&kept);

    // 3. 身份标识：先找 userid，找不到就用 cookie 的稳定哈希
    let user_id = {
        let from_cookie = util::extract_user_id(&kept);
        if !from_cookie.is_empty() {
            from_cookie
        } else {
            util::text(&payload, &["userId", "user_id", "uid"])
        }
    };
    let identity = if user_id.is_empty() {
        format!("leo-{}", util::short_hash(&cookie))
    } else {
        user_id.clone()
    };

    // 4. 展示名：手机号打码，否则用 identity
    let phone = util::text(&payload, &["phone", "mobile", "accountName"]);
    let label = if phone.is_empty() {
        identity.clone()
    } else {
        mask_phone(&phone)
    };

    let kind = {
        let k = util::text(&payload, &["kind", "loginKind"]);
        if k.is_empty() {
            "cookie".to_string()
        } else {
            k
        }
    };

    let device_id = util::text(&payload, &["deviceId", "device_id"]);

    Ok(json!({
        "kind": kind,
        "cookie": cookie,
        "userId": identity,
        "label": label,
        "deviceId": device_id,
    }))
}

/// 把 source.payload 解出来。
///
/// 用户从剪贴板粘的可能是 JSON 字符串，也可能是纯 cookie 文本。
fn unwrap_payload(source: &Value) -> Value {
    let payload = source.get("payload").unwrap_or(source);
    // 字符串：先尝试当 JSON 解析，失败就当裸 cookie
    if let Some(raw) = payload.as_str() {
        let trimmed = raw.trim();
        if trimmed.starts_with('{') {
            if let Ok(parsed) = serde_json::from_str::<Value>(trimmed) {
                return parsed;
            }
        }
        return json!({ "cookie": trimmed });
    }
    payload.clone()
}

/// 手机号打码：187****3414。
///
/// 完整手机号属于敏感信息，不进 label、不落日志。
pub fn mask_phone(phone: &str) -> String {
    let digits: String = phone.chars().filter(|c| c.is_ascii_digit()).collect();
    if digits.len() < 7 {
        return "已登录账号".to_string();
    }
    let head = &digits[..3];
    let tail = &digits[digits.len() - 4..];
    format!("{head}****{tail}")
}

/// 账号对外展示视图。
///
/// ── 为什么不能直接把 secret 返回 ──
///
/// 面板会把这个结果渲染到列表里。cookie 是完整身份凭证，
/// 一旦回显就等于明文展示，截图或日志泄露都能被冒用。
/// 所以这里只返回打码后的信息。
pub fn view(secret: &Value) -> Value {
    let user_id = util::text(secret, &["userId"]);
    let label = util::text(secret, &["label"]);
    let kind = util::text(secret, &["kind"]);
    let cookie = util::text(secret, &["cookie"]);
    json!({
        "account": if label.is_empty() { user_id.clone() } else { label },
        "userId": user_id,
        "loginKind": kind,
        // 只给一个长度，让用户能判断「有没有填对」，但不泄露内容
        "cookieLength": cookie.chars().count(),
    })
}

/// 身份信息：给网关做账号去重与路由用。
pub fn identity(secret: &Value) -> Value {
    let user_id = util::text(secret, &["userId"]);
    let label = util::text(secret, &["label"]);
    json!({
        "uid": user_id,
        "account": label,
        "identifier": if user_id.is_empty() { Vec::new() } else { vec![user_id] },
    })
}

/// 取当前账号的 cookie，供 chat / models 使用。
pub fn cookie_of(secret: &Value) -> Result<String> {
    let cookie = util::text(secret, &["cookie"]);
    if cookie.is_empty() {
        return Err(Error::http(401, "账号缺少 cookie，请重新登录")
            .with_code("leo_no_cookie"));
    }
    Ok(cookie)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_full_cookie_line() {
        let params = json!({
            "source": {
                "kind": "manual",
                "payload": { "cookie": "session=abc123; ks_device=d1; _ga=xx" }
            }
        });
        let out = normalize(&params).unwrap();
        // _ga 应被丢掉
        assert_eq!(out["cookie"], "session=abc123; ks_device=d1");
        assert!(out["userId"].as_str().unwrap().starts_with("leo-"));
    }

    #[test]
    fn normalize_json_string_payload() {
        let params = json!({
            "source": { "payload": "{\"cookie\":\"session=zzz\",\"userId\":\"1155551346\"}" }
        });
        let out = normalize(&params).unwrap();
        assert_eq!(out["userId"], "1155551346");
    }

    #[test]
    fn mask_keeps_head_and_tail() {
        assert_eq!(mask_phone("18723143414"), "187****3414");
    }

    #[test]
    fn view_hides_cookie() {
        let secret = json!({ "cookie": "session=secret", "userId": "42", "label": "42" });
        let v = view(&secret);
        assert!(v.get("cookie").is_none());
        assert_eq!(v["cookieLength"], 14);
    }
}