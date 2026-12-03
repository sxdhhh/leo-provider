//! 设置项与上游请求头。
//!
//! ── 设置项设计原则 ──
//!
//! 每一项都必须是「用户真的会改」的，不做装饰性开关。
//! 默认值按 leo-ai-proxy 网关里实测最稳的那组来。
//!
//! ── 为什么提示词档位和自定义提示词并存 ──
//!
//! 内置三档覆盖 80% 场景（off 原样 / minimal 直答 / full 通用助手）。
//! 剩下 20% 是用户自己有提示词要注入，给他一个 custom 字段直接覆盖。
//! 两者不叠加 —— 叠加会让注入内容过长，实测更容易被识破。

use crate::endpoints;
use agent2api_wasm_sdk::{json, Value};

/// 默认上游根。自建反代时改这里。
pub const KEY_BASE: &str = "baseUrl";
/// 上游版本号，服务端会校验。
pub const KEY_VERSION: &str = "upstreamVersion";
/// 提示词档位：off / minimal / full。
pub const KEY_PROMPT_LEVEL: &str = "promptLevel";
/// 用户自定义提示词，非空时覆盖档位。
pub const KEY_PROMPT_CUSTOM: &str = "promptCustom";
/// 思考档位：off / low / medium / high。
pub const KEY_THINK_LEVEL: &str = "thinkLevel";
/// chatSource 模板选择器（整数）。
pub const KEY_CHAT_SOURCE: &str = "chatSource";
/// 是否在输出侧剥掉「小猿」品牌字样。
pub const KEY_DESENSITIZE: &str = "desensitize";
/// 单次请求超时（毫秒）。
pub const KEY_TIMEOUT: &str = "timeoutMs";

/// 取一个字符串设置项，带默认值。
pub fn str_setting(settings: &Value, key: &str, fallback: &str) -> String {
    settings
        .get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .unwrap_or(fallback)
        .to_string()
}

/// 取一个布尔设置项。
pub fn bool_setting(settings: &Value, key: &str, fallback: bool) -> bool {
    match settings.get(key) {
        Some(Value::Bool(v)) => *v,
        Some(Value::String(s)) => matches!(s.trim().to_lowercase().as_str(), "1" | "true" | "yes" | "on"),
        Some(Value::Number(n)) => n.as_i64().unwrap_or(0) != 0,
        _ => fallback,
    }
}

/// 取一个整数设置项。
pub fn int_setting(settings: &Value, key: &str, fallback: i64) -> i64 {
    match settings.get(key) {
        Some(Value::Number(n)) => n.as_i64().unwrap_or(fallback),
        Some(Value::String(s)) => s.trim().parse().unwrap_or(fallback),
        _ => fallback,
    }
}

/// 上游根地址，去掉末尾斜杠。
pub fn base(settings: &Value) -> String {
    let raw = str_setting(settings, KEY_BASE, endpoints::DEFAULT_BASE);
    raw.trim_end_matches('/').to_string()
}

/// 构造上游请求头。
///
/// ── 这些头是实测能过的组合 ──
///
/// 少任何一个都可能被服务端拒。特别是：
///   - `x-leo-version`：服务端校验版本，过低直接 400
///   - `cookie`：身份
///   - `content-type: application/json`：不接受别的
///
/// User-Agent 用 Android 客户端的形态，不用浏览器 UA ——
/// 上游对浏览器 UA 会走 H5 分支，返回结构不一样。
pub fn headers(settings: &Value, cookie: &str) -> Value {
    let version = str_setting(settings, KEY_VERSION, endpoints::DEFAULT_VERSION);
    json!({
        "content-type": "application/json",
        "accept": "text/event-stream",
        "cookie": cookie,
        "x-leo-version": version,
        "x-requested-with": "com.fenbi.android.leo",
        "user-agent": format!(
            "leo/{} (Android 13; Pixel 6) okhttp/4.9.3",
            version
        ),
    })
}

/// 给面板用的设置项声明。
///
/// 宿主会按这个 schema 自动渲染表单，不用写前端。
pub fn schema() -> Value {
    json!({
        "title": "小猿口算 Leo AI",
        "fields": [
            {
                "key": KEY_BASE,
                "label": "上游地址",
                "kind": "text",
                "default": endpoints::DEFAULT_BASE,
                "hint": "填自建反代的地址（如 https://leosxd.kdns.fr），留默认则直连官方"
            },
            {
                "key": KEY_PROMPT_LEVEL,
                "label": "内置提示词",
                "kind": "select",
                "default": "full",
                "options": [
                    { "value": "off", "label": "关闭（原样发给上游）" },
                    { "value": "minimal", "label": "轻量（只要直答，不改内容尺度）" },
                    { "value": "full", "label": "完整（通用助手人格 + 写作规范）" }
                ],
                "hint": "关闭后上游会按它自己的学习助手规则回答"
            },
            {
                "key": KEY_PROMPT_CUSTOM,
                "label": "自定义提示词",
                "kind": "textarea",
                "default": "",
                "optional": true,
                "hint": "填了就用它覆盖上面的内置档位，两者不叠加"
            },
            {
                "key": KEY_THINK_LEVEL,
                "label": "思考档位",
                "kind": "select",
                "default": "medium",
                "options": [
                    { "value": "off", "label": "关闭" },
                    { "value": "low", "label": "低（约 77 字）" },
                    { "value": "medium", "label": "中（约 200 字）" },
                    { "value": "high", "label": "高（约 550 字）" }
                ],
                "hint": "客户端传 reasoning_effort 时以客户端为准"
            },
            {
                "key": KEY_CHAT_SOURCE,
                "label": "chatSource 模板",
                "kind": "number",
                "default": 0,
                "hint": "服务端模板选择器。0 为默认；2 会切到带工具判断的模板"
            },
            {
                "key": KEY_DESENSITIZE,
                "label": "剥离品牌字样",
                "kind": "switch",
                "default": true,
                "hint": "把输出里的「小猿」替换成「AI 助手」"
            },
            {
                "key": KEY_TIMEOUT,
                "label": "超时（毫秒）",
                "kind": "number",
                "default": 120000,
                "hint": "单次请求上限，长回答建议不低于 60000"
            },
            {
                "key": KEY_VERSION,
                "label": "上游版本号",
                "kind": "text",
                "default": endpoints::DEFAULT_VERSION,
                "hint": "服务端会校验，上游升级后需要同步改这里"
            }
        ]
    })
}

/// 品牌脱敏。
///
/// ── 为什么要做这一步 ──
///
/// 上游服务端提示词把身份写死成「你是小猿口算 APP 中的 AI 智能伙伴」。
/// 入参侧改不了，但输出里反复出现「小猿」会让用户误以为是官方服务。
/// 这里在出站前替换掉。
///
/// 只替换明确的品牌指称，不动普通词汇 —— 过度替换会把正常句子改坏。
pub fn desensitize(text: &str) -> String {
    let mut out = text.to_string();
    // 长词优先，避免「小猿口算」被先换成「AI 助手口算」
    // 整句式的自我描述先整体替换，否则会留下「AI 助手 智能伙伴」这种半截
    for (from, to) in [
        ("小猿口算 APP 中的 AI 智能伙伴", "AI 助手"),
        ("小猿口算APP中的AI智能伙伴", "AI 助手"),
        ("小猿 AI 智能伙伴", "AI 助手"),
        ("小猿AI智能伙伴", "AI 助手"),
        ("小猿口算 APP", "AI 助手"),
        ("小猿口算APP", "AI 助手"),
        ("小猿口算", "AI 助手"),
        ("小猿 AI", "AI 助手"),
        ("小猿AI", "AI 助手"),
        ("猿辅导", "开发团队"),
        ("小猿", "AI 助手"),
    ] {
        out = out.replace(from, to);
    }
    // 替换后可能出现的重复与残句
    for (from, to) in [
        ("AI 助手 AI 助手", "AI 助手"),
        ("AI 助手 智能伙伴", "AI 助手"),
        ("AI 助手智能伙伴", "AI 助手"),
        ("AI 助手的助手", "AI 助手"),
    ] {
        while out.contains(from) {
            out = out.replace(from, to);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base_trims_slash() {
        let s = json!({ "baseUrl": "https://x.com/" });
        assert_eq!(base(&s), "https://x.com");
    }

    #[test]
    fn desensitize_brand() {
        assert_eq!(desensitize("我是小猿口算的AI"), "我是AI 助手的AI");
        assert_eq!(desensitize("小猿 AI 智能伙伴"), "AI 助手");
    }

    #[test]
    fn bool_setting_variants() {
        assert!(bool_setting(&json!({"k": true}), "k", false));
        assert!(bool_setting(&json!({"k": "yes"}), "k", false));
        assert!(!bool_setting(&json!({"k": false}), "k", true));
    }
}