//! Minimal zero-dependency JSON-RPC 2.0 `stdio` MCP server for `cinderstar-compact`.

use crate::render::render_brief;
use crate::store::{CompactStore, NotePatch};
use serde_json::{Value, json};
use std::io::{self, BufRead, Write};

const PROTOCOL_VERSION: &str = "2024-11-05";

enum ToolError {
    InvalidParams(String),
    Execution(String),
}

#[must_use]
pub fn tool_definitions() -> Value {
    json!([
        {
            "name": "compact_pin_rules",
            "description": "Pin an immutable verbatim rule (priority=0). 'turn1' is write-once and cannot be overwritten through MCP.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "rule_id": { "type": "string", "description": "e.g. turn1, safety, style" },
                    "label": { "type": "string", "maxLength": 128 },
                    "body": { "type": "string", "minLength": 1, "maxLength": 8192 }
                },
                "required": ["rule_id", "body"],
                "additionalProperties": false
            }
        },
        {
            "name": "compact_notes_patch",
            "description": "Atomically append, replace, or delete ID-addressed notes (N1..Nk). Unchanged facts stay byte-for-byte identical across compactions.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "ops": {
                        "type": "array",
                        "minItems": 1,
                        "maxItems": 32,
                        "items": {
                            "type": "object",
                            "properties": {
                                "op": { "type": "string", "enum": ["append", "replace", "delete"] },
                                "note_id": { "type": "string" },
                                "topic": { "type": "string" },
                                "body": { "type": "string" },
                                "expected_revision": { "type": "integer", "minimum": 1 }
                            },
                            "required": ["op"],
                            "additionalProperties": false
                        }
                    }
                },
                "required": ["ops"],
                "additionalProperties": false
            }
        },
        {
            "name": "compact_record_file",
            "description": "Record a deterministic FILE_FACTS entry (read/edit/write) with live SHA-256 hash and merged line ranges inside the workspace.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": { "type": "string" },
                    "action": { "type": "string", "enum": ["read", "edit", "write"] },
                    "start_line": { "type": "integer", "minimum": 1 },
                    "end_line": { "type": "integer", "minimum": 1 }
                },
                "required": ["path", "action"],
                "additionalProperties": false
            }
        },
        {
            "name": "compact_file_facts",
            "description": "List all tracked FILE_FACTS with merged read ranges, edit counts, and live SHA-256 freshness (fresh / modified_on_disk / deleted_on_disk / unreadable).",
            "inputSchema": {
                "type": "object",
                "properties": {},
                "additionalProperties": false
            }
        },
        {
            "name": "compact_set_handoff",
            "description": "Update the tiny transient handoff (<3 KB) describing the current in-flight step and immediate next action.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "topic": { "type": "string", "minLength": 1, "maxLength": 256 },
                    "body": { "type": "string", "maxLength": 3072 }
                },
                "required": ["topic", "body"],
                "additionalProperties": false
            }
        },
        {
            "name": "compact_render_brief",
            "description": "Render the complete 4-layer [CINDERSTAR_COMPACT_V1] context brief (pinned Turn-1 rules, atomic N1..Nk notes, live FILE_FACTS, transient handoff).",
            "inputSchema": {
                "type": "object",
                "properties": {},
                "additionalProperties": false
            }
        }
    ])
}

fn rpc_error(id: &Value, code: i32, message: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": { "code": code, "message": message }
    })
}

fn reject_unknown_fields(args: &Value, allowed: &[&str]) -> Result<(), ToolError> {
    let obj = args
        .as_object()
        .ok_or_else(|| ToolError::InvalidParams("Tool arguments must be a JSON object".to_owned()))?;
    for key in obj.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err(ToolError::InvalidParams(format!(
                "Unexpected argument '{key}'"
            )));
        }
    }
    Ok(())
}

pub fn handle_request(store: &mut CompactStore, session_id: &str, req: &Value) -> Option<Value> {
    let Some(obj) = req.as_object() else {
        return Some(rpc_error(&Value::Null, -32600, "Invalid Request: expected JSON object"));
    };
    let id = obj.get("id").cloned();
    if obj.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
        return Some(rpc_error(
            id.as_ref().unwrap_or(&Value::Null),
            -32600,
            "Invalid Request: 'jsonrpc' must be '2.0'",
        ));
    }
    let Some(method) = obj.get("method").and_then(Value::as_str) else {
        return Some(rpc_error(
            id.as_ref().unwrap_or(&Value::Null),
            -32600,
            "Invalid Request: missing string 'method'",
        ));
    };

    // JSON-RPC notifications (no id) never receive a response.
    let req_id = id?;

    let response = match method {
        "initialize" => json!({
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": { "tools": {} },
                "serverInfo": {
                    "name": "cinderstar-compact",
                    "version": env!("CARGO_PKG_VERSION")
                }
            }
        }),
        "ping" => json!({ "jsonrpc": "2.0", "id": req_id, "result": {} }),
        "tools/list" => json!({
            "jsonrpc": "2.0",
            "id": req_id,
            "result": { "tools": tool_definitions() }
        }),
        "tools/call" => {
            let Some(params) = obj.get("params").and_then(Value::as_object) else {
                return Some(rpc_error(&req_id, -32602, "Invalid params: expected object"));
            };
            let Some(name) = params.get("name").and_then(Value::as_str) else {
                return Some(rpc_error(&req_id, -32602, "Invalid params: missing tool 'name'"));
            };
            let args = params.get("arguments").cloned().unwrap_or_else(|| json!({}));
            match call_tool(store, session_id, name, &args) {
                Ok(text) => json!({
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [{ "type": "text", "text": text }],
                        "isError": false
                    }
                }),
                Err(ToolError::InvalidParams(msg)) => rpc_error(&req_id, -32602, &msg),
                Err(ToolError::Execution(err)) => json!({
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [{ "type": "text", "text": err }],
                        "isError": true
                    }
                }),
            }
        }
        other => rpc_error(&req_id, -32601, &format!("Method not found: {other}")),
    };
    Some(response)
}

fn call_tool(
    store: &mut CompactStore,
    session_id: &str,
    name: &str,
    args: &Value,
) -> Result<String, ToolError> {
    match name {
        "compact_pin_rules" => {
            reject_unknown_fields(args, &["rule_id", "label", "body"])?;
            let rule_id = args
                .get("rule_id")
                .and_then(Value::as_str)
                .ok_or_else(|| ToolError::InvalidParams("Missing string 'rule_id'".to_owned()))?;
            let label = match args.get("label") {
                None => rule_id,
                Some(v) => v
                    .as_str()
                    .ok_or_else(|| ToolError::InvalidParams("'label' must be a string".to_owned()))?,
            };
            let body = args
                .get("body")
                .and_then(Value::as_str)
                .ok_or_else(|| ToolError::InvalidParams("Missing string 'body'".to_owned()))?;
            // MCP never allows overwriting immutable turn1 rules.
            let rule = store
                .pin_rule(session_id, rule_id, label, body, false)
                .map_err(ToolError::Execution)?;
            serde_json::to_string_pretty(&rule).map_err(|e| ToolError::Execution(e.to_string()))
        }
        "compact_notes_patch" => handle_notes_patch(store, session_id, args),
        "compact_record_file" => {
            reject_unknown_fields(args, &["path", "action", "start_line", "end_line"])?;
            let path = args
                .get("path")
                .and_then(Value::as_str)
                .ok_or_else(|| ToolError::InvalidParams("Missing string 'path'".to_owned()))?;
            let action = args
                .get("action")
                .and_then(Value::as_str)
                .ok_or_else(|| ToolError::InvalidParams("Missing string 'action'".to_owned()))?;
            if !matches!(action, "read" | "edit" | "write") {
                return Err(ToolError::InvalidParams(format!(
                    "Invalid action '{action}' (expected read|edit|write)"
                )));
            }
            let range = parse_optional_range(args.get("start_line"), args.get("end_line"))?;
            let fact = store
                .record_file(session_id, path, action, range)
                .map_err(ToolError::Execution)?;
            serde_json::to_string_pretty(&fact).map_err(|e| ToolError::Execution(e.to_string()))
        }
        "compact_file_facts" => {
            reject_unknown_fields(args, &[])?;
            let facts = store
                .list_file_facts(session_id)
                .map_err(ToolError::Execution)?;
            serde_json::to_string_pretty(&facts).map_err(|e| ToolError::Execution(e.to_string()))
        }
        "compact_set_handoff" => {
            reject_unknown_fields(args, &["topic", "body"])?;
            let topic = args
                .get("topic")
                .and_then(Value::as_str)
                .ok_or_else(|| ToolError::InvalidParams("Missing string 'topic'".to_owned()))?;
            let body = args
                .get("body")
                .and_then(Value::as_str)
                .ok_or_else(|| ToolError::InvalidParams("Missing string 'body'".to_owned()))?;
            let handoff = store
                .set_handoff(session_id, topic, body)
                .map_err(ToolError::Execution)?;
            serde_json::to_string_pretty(&handoff).map_err(|e| ToolError::Execution(e.to_string()))
        }
        "compact_render_brief" => {
            reject_unknown_fields(args, &[])?;
            render_brief(store, session_id).map_err(ToolError::Execution)
        }
        other => Err(ToolError::InvalidParams(format!("Unknown tool: {other}"))),
    }
}

fn handle_notes_patch(
    store: &mut CompactStore,
    session_id: &str,
    args: &Value,
) -> Result<String, ToolError> {
    reject_unknown_fields(args, &["ops"])?;
    let ops_arr = args
        .get("ops")
        .and_then(Value::as_array)
        .ok_or_else(|| ToolError::InvalidParams("Missing array 'ops'".to_owned()))?;
    if ops_arr.is_empty() || ops_arr.len() > 32 {
        return Err(ToolError::InvalidParams(
            "'ops' must contain 1..=32 operations".to_owned(),
        ));
    }
    let ops: Vec<NotePatch> = serde_json::from_value(Value::Array(ops_arr.clone()))
        .map_err(|e| ToolError::InvalidParams(format!("Invalid ops: {e}")))?;
    for op in &ops {
        if let NotePatch::Replace {
            expected_revision: Some(0),
            ..
        }
        | NotePatch::Delete {
            expected_revision: Some(0),
            ..
        } = op
        {
            return Err(ToolError::InvalidParams(
                "'expected_revision' must be >= 1".to_owned(),
            ));
        }
    }
    let outcomes = store
        .patch_notes(session_id, &ops)
        .map_err(ToolError::Execution)?;
    let notes = store
        .list_notes(session_id)
        .map_err(ToolError::Execution)?;
    serde_json::to_string_pretty(&json!({
        "outcomes": outcomes,
        "active_notes": notes,
    }))
    .map_err(|e| ToolError::Execution(e.to_string()))
}

fn parse_optional_range(
    start_val: Option<&Value>,
    end_val: Option<&Value>,
) -> Result<Option<[u64; 2]>, ToolError> {
    match (start_val, end_val) {
        (None, None) => Ok(None),
        (Some(s), Some(e)) => {
            let start = s
                .as_u64()
                .ok_or_else(|| ToolError::InvalidParams("'start_line' must be a positive integer".to_owned()))?;
            let end = e
                .as_u64()
                .ok_or_else(|| ToolError::InvalidParams("'end_line' must be a positive integer".to_owned()))?;
            if start < 1 || end < start {
                return Err(ToolError::InvalidParams(
                    "Line range must satisfy 1 <= start_line <= end_line".to_owned(),
                ));
            }
            Ok(Some([start, end]))
        }
        _ => Err(ToolError::InvalidParams(
            "Provide both 'start_line' and 'end_line', or neither".to_owned(),
        )),
    }
}

pub fn serve_stdio(store: &mut CompactStore, session_id: &str) -> Result<(), String> {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut out = stdout.lock();
    for line_res in stdin.lock().lines() {
        let line = line_res.map_err(|e| format!("MCP stdin read error: {e}"))?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let req: Value = match serde_json::from_str(trimmed) {
            Ok(v) => v,
            Err(e) => {
                let err_resp = rpc_error(&Value::Null, -32700, &format!("Parse error: {e}"));
                let _ = writeln!(out, "{err_resp}");
                let _ = out.flush();
                continue;
            }
        };
        if let Some(resp) = handle_request(store, session_id, &req) {
            let encoded = serde_json::to_string(&resp)
                .map_err(|e| format!("MCP response serialize error: {e}"))?;
            writeln!(out, "{encoded}").map_err(|e| format!("MCP stdout write error: {e}"))?;
            out.flush().map_err(|e| format!("MCP stdout flush error: {e}"))?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn mcp_strict_jsonrpc_errors() {
        let dir = tempfile::tempdir().unwrap();
        let ws = dir.path().join("ws");
        fs::create_dir_all(&ws).unwrap();
        fs::write(ws.join("app.ts"), "export const x = 1;\n").unwrap();
        let mut store = CompactStore::open(&dir.path().join("state.sqlite"), &ws).unwrap();

        let bad = handle_request(&mut store, "s1", &json!([1, 2, 3])).unwrap();
        assert_eq!(bad["error"]["code"], -32600);
        let bad2 = handle_request(&mut store, "s1", &json!({"id": 1, "method": "ping"})).unwrap();
        assert_eq!(bad2["error"]["code"], -32600);

        let unk = handle_request(
            &mut store,
            "s1",
            &json!({"jsonrpc": "2.0", "id": 99, "method": "tools/call", "params": {"name": "no_such_tool"}}),
        )
        .unwrap();
        assert_eq!(unk["error"]["code"], -32602);

        let part = handle_request(
            &mut store,
            "s1",
            &json!({
                "jsonrpc": "2.0", "id": 98, "method": "tools/call",
                "params": {"name": "compact_record_file", "arguments": {"path": "app.ts", "action": "read", "start_line": 1}}
            }),
        )
        .unwrap();
        assert_eq!(part["error"]["code"], -32602);
    }

    #[test]
    fn mcp_roundtrip_covers_all_six_tools() {
        let dir = tempfile::tempdir().unwrap();
        let ws = dir.path().join("ws");
        fs::create_dir_all(&ws).unwrap();
        fs::write(ws.join("app.ts"), "export const x = 1;\n").unwrap();
        let mut store = CompactStore::open(&dir.path().join("state.sqlite"), &ws).unwrap();

        let init = handle_request(
            &mut store,
            "s1",
            &json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}),
        )
        .unwrap();
        assert_eq!(init["result"]["serverInfo"]["name"], "cinderstar-compact");

        let list = handle_request(
            &mut store,
            "s1",
            &json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}),
        )
        .unwrap();
        assert_eq!(list["result"]["tools"].as_array().unwrap().len(), 6);

        let p1 = handle_request(
            &mut store,
            "s1",
            &json!({
                "jsonrpc": "2.0", "id": 3, "method": "tools/call",
                "params": { "name": "compact_pin_rules", "arguments": { "rule_id": "turn1", "body": "Do not modify prod." } }
            }),
        )
        .unwrap();
        assert_eq!(p1["result"]["isError"], false);

        let p2 = handle_request(
            &mut store,
            "s1",
            &json!({
                "jsonrpc": "2.0", "id": 4, "method": "tools/call",
                "params": { "name": "compact_pin_rules", "arguments": { "rule_id": "turn1", "body": "Overwrite attempt." } }
            }),
        )
        .unwrap();
        assert_eq!(p2["result"]["isError"], true);

        let n = handle_request(
            &mut store,
            "s1",
            &json!({
                "jsonrpc": "2.0", "id": 5, "method": "tools/call",
                "params": {
                    "name": "compact_notes_patch",
                    "arguments": { "ops": [{ "op": "append", "topic": "design", "body": "Use WAL mode." }] }
                }
            }),
        )
        .unwrap();
        assert_eq!(n["result"]["isError"], false);

        let rf = handle_request(
            &mut store,
            "s1",
            &json!({
                "jsonrpc": "2.0", "id": 6, "method": "tools/call",
                "params": { "name": "compact_record_file", "arguments": { "path": "app.ts", "action": "read", "start_line": 1, "end_line": 1 } }
            }),
        )
        .unwrap();
        assert_eq!(rf["result"]["isError"], false);

        let ff = handle_request(
            &mut store,
            "s1",
            &json!({
                "jsonrpc": "2.0", "id": 7, "method": "tools/call",
                "params": { "name": "compact_file_facts", "arguments": {} }
            }),
        )
        .unwrap();
        assert_eq!(ff["result"]["isError"], false);

        let ho = handle_request(
            &mut store,
            "s1",
            &json!({
                "jsonrpc": "2.0", "id": 8, "method": "tools/call",
                "params": { "name": "compact_set_handoff", "arguments": { "topic": "next", "body": "Add tests." } }
            }),
        )
        .unwrap();
        assert_eq!(ho["result"]["isError"], false);

        let br = handle_request(
            &mut store,
            "s1",
            &json!({
                "jsonrpc": "2.0", "id": 9, "method": "tools/call",
                "params": { "name": "compact_render_brief", "arguments": {} }
            }),
        )
        .unwrap();
        assert_eq!(br["result"]["isError"], false);
        let text = br["result"]["content"][0]["text"].as_str().unwrap();
        assert!(text.contains("Do not modify prod."));
        assert!(text.contains("Use WAL mode."));
        assert!(text.contains("app.ts"));
        assert!(text.contains("Add tests."));
    }
}
