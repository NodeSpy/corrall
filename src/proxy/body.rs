//! Request-body rewrites applied before forwarding, all operating on one parsed
//! JSON object so a body is parsed at most once per request: `account_uuid`
//! alignment, model mapping, field stripping, and orphaned tool_use/tool_result
//! repair. Every function is a no-op on any shape surprise.

use std::collections::{BTreeMap, HashSet};

use bytes::Bytes;
use serde_json::{Map, Value};

pub type Obj = Map<String, Value>;

pub fn parse(body: &[u8]) -> Option<Obj> {
    match serde_json::from_slice::<Value>(body).ok()? {
        Value::Object(m) => Some(m),
        _ => None,
    }
}

pub fn encode(m: &Obj) -> Bytes {
    Bytes::from(serde_json::to_vec(&Value::Object(m.clone())).unwrap_or_default())
}

/// Claude Code sends `metadata.user_id` as a JSON string that itself embeds
/// `"account_uuid":"<uuid>"`. Rewrite that uuid to the serving account's so
/// upstream attributes the request to the token it carries.
pub fn patch_account_uuid(m: &mut Obj, new_uuid: &str) -> bool {
    if new_uuid.len() != 36 {
        return false;
    }
    let Some(Value::String(user_id)) = m.get("metadata").and_then(|md| md.get("user_id")) else { return false };
    let needle = "\"account_uuid\":\"";
    let Some(pos) = user_id.find(needle) else { return false };
    let start = pos + needle.len();
    let Some(end) = user_id[start..].find('"').map(|e| start + e) else { return false };
    if &user_id[start..end] == new_uuid {
        return false;
    }
    let patched = format!("{}{}{}", &user_id[..start], new_uuid, &user_id[end..]);
    if let Some(Value::Object(md)) = m.get_mut("metadata") {
        md.insert("user_id".into(), Value::String(patched));
        return true;
    }
    false
}

/// Rewrite the top-level `model` through an account's model map.
pub fn rewrite_model(m: &mut Obj, map: &BTreeMap<String, String>) -> bool {
    if map.is_empty() {
        return false;
    }
    let Some(Value::String(model)) = m.get("model") else { return false };
    let Some(target) = map.get(model) else { return false };
    let t = target.clone();
    m.insert("model".into(), Value::String(t));
    true
}

/// Drop configured top-level fields (third-party upstreams reject some).
pub fn strip_fields(m: &mut Obj, fields: &[String]) -> bool {
    let mut changed = false;
    for f in fields {
        if m.remove(f).is_some() {
            changed = true;
        }
    }
    changed
}

fn tool_use_ids(blocks: &[Value]) -> Vec<String> {
    blocks
        .iter()
        .filter(|b| b.get("type").and_then(Value::as_str) == Some("tool_use"))
        .filter_map(|b| b.get("id").and_then(Value::as_str).map(str::to_string))
        .collect()
}

/// Remove orphaned `tool_use` blocks (no matching `tool_result` in the next
/// user turn) and orphaned `tool_result` blocks (no preceding `tool_use`), so a
/// compacted or interrupted transcript cannot wedge the session with a
/// non-retryable 400.
pub fn sanitize_tool_pairs(m: &mut Obj) -> bool {
    let Some(Value::Array(messages)) = m.get("messages").cloned() else { return false };
    let mut out: Vec<Value> = Vec::with_capacity(messages.len());
    let mut changed = false;
    for (i, msg) in messages.iter().enumerate() {
        let role = msg.get("role").and_then(Value::as_str).unwrap_or("");
        let Some(Value::Array(blocks)) = msg.get("content") else {
            out.push(msg.clone());
            continue;
        };
        let kept: Vec<Value> = match role {
            "assistant" => {
                let uses = tool_use_ids(blocks);
                if uses.is_empty() {
                    out.push(msg.clone());
                    continue;
                }
                let results: HashSet<String> = messages
                    .get(i + 1)
                    .filter(|n| n.get("role").and_then(Value::as_str) == Some("user"))
                    .and_then(|n| n.get("content"))
                    .and_then(Value::as_array)
                    .map(|bl| {
                        bl.iter()
                            .filter(|b| b.get("type").and_then(Value::as_str) == Some("tool_result"))
                            .filter_map(|b| b.get("tool_use_id").and_then(Value::as_str).map(str::to_string))
                            .collect()
                    })
                    .unwrap_or_default();
                blocks
                    .iter()
                    .filter(|b| {
                        b.get("type").and_then(Value::as_str) != Some("tool_use")
                            || b.get("id").and_then(Value::as_str).map(|id| results.contains(id)).unwrap_or(false)
                    })
                    .cloned()
                    .collect()
            }
            "user" => {
                let prev_uses: HashSet<String> = out
                    .last()
                    .filter(|p| p.get("role").and_then(Value::as_str) == Some("assistant"))
                    .and_then(|p| p.get("content"))
                    .and_then(Value::as_array)
                    .map(|bl| tool_use_ids(bl).into_iter().collect())
                    .unwrap_or_default();
                blocks
                    .iter()
                    .filter(|b| {
                        b.get("type").and_then(Value::as_str) != Some("tool_result")
                            || b.get("tool_use_id").and_then(Value::as_str).map(|id| prev_uses.contains(id)).unwrap_or(false)
                    })
                    .cloned()
                    .collect()
            }
            _ => {
                out.push(msg.clone());
                continue;
            }
        };
        if kept.len() == blocks.len() {
            out.push(msg.clone());
            continue;
        }
        changed = true;
        if kept.is_empty() {
            continue; // nothing left in this turn
        }
        let mut nm = msg.clone();
        nm["content"] = Value::Array(kept);
        out.push(nm);
    }
    if changed {
        m.insert("messages".into(), Value::Array(out));
    }
    changed
}

/// The line Anthropic looks for at the head of the system prompt before it
/// serves current models on a Claude subscription (OAuth) token.
pub const CLAUDE_CODE_IDENTITY: &str = "You are Claude Code, Anthropic's official CLI for Claude.";

/// What counts as already identified. Unterminated so the Agent SDK variant
/// ("…for Claude, running within the Claude Agent SDK.") matches too.
const IDENTITY_PREFIX: &str = "You are Claude Code, Anthropic's official CLI for Claude";

fn identity_block() -> Value {
    serde_json::json!({ "type": "text", "text": CLAUDE_CODE_IDENTITY })
}

/// Claude Code (and the Agent SDK) lead `system` with a block like this. It
/// carries per-request ids (`cc_prev_req`, `cc_prompt_id`), and Anthropic
/// only lifts it out of the cached prompt while it is the first block.
const BILLING_HEADER_PREFIX: &str = "x-anthropic-billing-header:";

/// Put [`CLAUDE_CODE_IDENTITY`] at the head of `system` unless some system
/// text already starts with it. Any block is checked, not only the first:
/// Claude Code may lead with a billing-header block. A string `system`
/// becomes `[identity, original]`; a missing one becomes `[identity]`. The
/// added block carries no `cache_control`, so it takes no cache breakpoint,
/// and being constant it leaves the cached prefix stable across turns.
///
/// A leading billing-header block stays first and the identity goes right
/// after it. Pushed down to second place, the header (different on every
/// request) becomes ordinary prompt text and every turn misses the cache.
pub fn ensure_claude_code_identity(m: &mut Obj) -> bool {
    let has = |t: &str| t.trim_start().starts_with(IDENTITY_PREFIX);
    let new = match m.get("system") {
        None | Some(Value::Null) => Value::Array(vec![identity_block()]),
        Some(Value::String(s)) if has(s) => return false,
        Some(Value::String(s)) if s.trim().is_empty() => Value::Array(vec![identity_block()]),
        Some(Value::String(s)) => Value::Array(vec![identity_block(), serde_json::json!({ "type": "text", "text": s })]),
        Some(Value::Array(blocks)) => {
            if blocks.iter().any(|b| b.get("text").and_then(Value::as_str).is_some_and(has)) {
                return false;
            }
            let is_billing = |b: &Value| b.get("text").and_then(Value::as_str).is_some_and(|t| t.trim_start().starts_with(BILLING_HEADER_PREFIX));
            let at = usize::from(blocks.first().is_some_and(is_billing));
            let mut v = blocks.clone();
            v.insert(at, identity_block());
            Value::Array(v)
        }
        Some(_) => return false, // not a shape we understand; let upstream judge it
    };
    m.insert("system".into(), new);
    true
}

/// Everything the forwarder applies for an Anthropic-shaped account, in one
/// pass over an already-parsed body. Returns the bytes to send.
pub fn apply_all(
    original: &Bytes,
    parsed: Option<&Obj>,
    account_uuid: Option<&str>,
    anthropic_shaped: bool,
    inject_identity: bool,
    model_map: &BTreeMap<String, String>,
    strip: &[String],
) -> Bytes {
    let Some(p) = parsed else { return original.clone() };
    let mut m = p.clone();
    let mut changed = false;
    if anthropic_shaped {
        changed |= sanitize_tool_pairs(&mut m);
        if let Some(u) = account_uuid {
            changed |= patch_account_uuid(&mut m, u);
        }
        if inject_identity {
            let added = ensure_claude_code_identity(&mut m);
            if added {
                tracing::debug!("added the Claude Code identity line to the system prompt");
            }
            changed |= added;
        }
    }
    changed |= rewrite_model(&mut m, model_map);
    changed |= strip_fields(&mut m, strip);
    if changed {
        encode(&m)
    } else {
        original.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn obj(s: &str) -> Obj {
        parse(s.as_bytes()).unwrap()
    }

    #[test]
    fn uuid_patch() {
        let uuid_a = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa";
        let uuid_b = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb";
        let mut m = obj(&format!(r#"{{"model":"m","metadata":{{"user_id":"{{\"device_id\":\"x\",\"account_uuid\":\"{uuid_a}\"}}"}}}}"#));
        assert!(patch_account_uuid(&mut m, uuid_b));
        let s = String::from_utf8(encode(&m).to_vec()).unwrap();
        assert!(s.contains(uuid_b) && !s.contains(uuid_a));
        assert!(!patch_account_uuid(&mut m, "short"));
        assert!(!patch_account_uuid(&mut obj("{}"), uuid_b));
    }

    #[test]
    fn model_map_and_strip() {
        let mut m = obj(r#"{"model":"claude-sonnet-4-6","context_management":{},"x":1}"#);
        let mut map = BTreeMap::new();
        map.insert("claude-sonnet-4-6".to_string(), "deepseek-v4".to_string());
        assert!(rewrite_model(&mut m, &map));
        assert_eq!(m["model"], "deepseek-v4");
        assert!(strip_fields(&mut m, &["context_management".into()]));
        assert!(!m.contains_key("context_management"));
        assert!(!strip_fields(&mut m, &["nope".into()]));
    }

    #[test]
    fn tool_pairs() {
        let mut m = obj(r#"{"messages":[
              {"role":"assistant","content":[{"type":"text","text":"hi"},{"type":"tool_use","id":"t1","name":"x","input":{}}]},
              {"role":"user","content":[{"type":"text","text":"next"}]}
            ]}"#);
        assert!(sanitize_tool_pairs(&mut m));
        assert_eq!(m["messages"][0]["content"].as_array().unwrap().len(), 1);
        let mut ok = obj(r#"{"messages":[
              {"role":"assistant","content":[{"type":"tool_use","id":"t1","name":"x","input":{}}]},
              {"role":"user","content":[{"type":"tool_result","tool_use_id":"t1","content":"r"}]}
            ]}"#);
        assert!(!sanitize_tool_pairs(&mut ok));
        let mut orphan =
            obj(r#"{"messages":[{"role":"user","content":[{"type":"tool_result","tool_use_id":"zz","content":"r"},{"type":"text","text":"k"}]}]}"#);
        assert!(sanitize_tool_pairs(&mut orphan));
        assert_eq!(orphan["messages"][0]["content"].as_array().unwrap().len(), 1);
    }

    #[test]
    fn apply_all_is_identity_when_nothing_changes() {
        let b = Bytes::from_static(br#"{"model":"claude-opus-5","messages":[]}"#);
        let p = parse(&b);
        assert_eq!(apply_all(&b, p.as_ref(), None, true, false, &BTreeMap::new(), &[]), b);
        assert_eq!(apply_all(&Bytes::from_static(b"not json"), None, None, true, false, &BTreeMap::new(), &[]), Bytes::from_static(b"not json"));
    }

    fn system(m: &Obj) -> Value {
        m.get("system").cloned().unwrap_or(Value::Null)
    }

    #[test]
    fn identity_added_when_system_missing() {
        let mut m = obj(r#"{"model":"m","messages":[]}"#);
        assert!(ensure_claude_code_identity(&mut m));
        assert_eq!(system(&m), serde_json::json!([{ "type": "text", "text": CLAUDE_CODE_IDENTITY }]));
    }

    #[test]
    fn identity_prepended_to_string_system() {
        let mut m = obj(r#"{"system":"Be brief."}"#);
        assert!(ensure_claude_code_identity(&mut m));
        assert_eq!(system(&m), serde_json::json!([{ "type": "text", "text": CLAUDE_CODE_IDENTITY }, { "type": "text", "text": "Be brief." }]));
    }

    #[test]
    fn identity_prepended_to_block_system_keeping_cache_control() {
        let mut m = obj(r#"{"system":[{"type":"text","text":"Be brief.","cache_control":{"type":"ephemeral"}}]}"#);
        assert!(ensure_claude_code_identity(&mut m));
        let s = system(&m);
        assert_eq!(s[0], serde_json::json!({ "type": "text", "text": CLAUDE_CODE_IDENTITY }));
        assert_eq!(s[1], serde_json::json!({ "type": "text", "text": "Be brief.", "cache_control": { "type": "ephemeral" } }));
    }

    #[test]
    fn identity_goes_after_a_leading_billing_header() {
        // An Agent SDK session: billing header first, no Claude Code line.
        let header = "x-anthropic-billing-header: cc_version=2.1.333; cc_prev_req=req_1; cc_prompt_id=abc;";
        let sdk = "You are a Claude agent, built on Anthropic's Claude Agent SDK.";
        let mut m = obj(&format!(
            r#"{{"system":[{{"type":"text","text":"{header}"}},{{"type":"text","text":"{sdk}"}},{{"type":"text","text":"Big.","cache_control":{{"type":"ephemeral"}}}}]}}"#
        ));
        assert!(ensure_claude_code_identity(&mut m));
        let s = system(&m);
        assert_eq!(s.as_array().unwrap().len(), 4);
        assert_eq!(s[0]["text"], header, "the billing header must stay first or caching breaks");
        assert_eq!(s[1], serde_json::json!({ "type": "text", "text": CLAUDE_CODE_IDENTITY }));
        assert_eq!(s[2]["text"], sdk);
        assert_eq!(s[3]["cache_control"]["type"], "ephemeral");
    }

    #[test]
    fn identity_left_alone_when_present() {
        let cases = [
            format!(r#"{{"system":"{CLAUDE_CODE_IDENTITY}\nMore."}}"#),
            format!(r#"{{"system":[{{"type":"text","text":"{CLAUDE_CODE_IDENTITY}"}}]}}"#),
            // Claude Code leading with a billing-header block.
            format!(r#"{{"system":[{{"type":"text","text":"x-anthropic-billing-header: cc_version=1"}},{{"type":"text","text":"{CLAUDE_CODE_IDENTITY}"}}]}}"#),
            r#"{"system":"You are Claude Code, Anthropic's official CLI for Claude, running within the Claude Agent SDK."}"#.to_string(),
        ];
        for c in cases {
            let mut m = obj(&c);
            let before = m.clone();
            assert!(!ensure_claude_code_identity(&mut m), "{c}");
            assert_eq!(m, before);
        }
    }

    #[test]
    fn apply_all_injects_only_when_asked() {
        let b = Bytes::from_static(br#"{"model":"m","system":"Be brief.","messages":[]}"#);
        let p = parse(&b);
        assert_eq!(apply_all(&b, p.as_ref(), None, true, false, &BTreeMap::new(), &[]), b);
        let out = parse(&apply_all(&b, p.as_ref(), None, true, true, &BTreeMap::new(), &[])).unwrap();
        assert_eq!(out["system"][0]["text"], CLAUDE_CODE_IDENTITY);
    }
}
