//! Universal JSON hook handler for `OpenClaw`, `OpenCode`, Codex CLI, and Goose.

use crate::render::{COMPACTION_INSTRUCTIONS, render_brief};
use crate::secret;
use crate::store::{CompactStore, MAX_PINNED_RULE_BYTES, default_db_path, truncate_utf8};
use serde_json::{Value, json};
use std::io::{self, Read};
use std::path::{Path, PathBuf};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OutputFormat {
    Text,
    Json,
    HookSpecific,
}

impl OutputFormat {
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "text" => Ok(Self::Text),
            "json" => Ok(Self::Json),
            "codex" | "goose" | "hook-specific" => Ok(Self::HookSpecific),
            other => Err(format!(
                "Unknown output format '{other}' (expected text|json|codex|goose)"
            )),
        }
    }
}

pub fn run_hook(
    event: &str,
    format: OutputFormat,
    workspace_override: Option<&Path>,
    session_override: Option<&str>,
    db_override: Option<&Path>,
) -> Result<String, String> {
    let mut raw_stdin = String::new();
    io::stdin()
        .read_to_string(&mut raw_stdin)
        .map_err(|e| format!("Failed to read hook stdin: {e}"))?;
    let payload: Value = if raw_stdin.trim().is_empty() {
        json!({})
    } else {
        serde_json::from_str(&raw_stdin)
            .map_err(|e| format!("Invalid hook stdin JSON: {e}"))?
    };
    handle_hook_payload(event, &payload, format, workspace_override, session_override, db_override)
}

pub fn handle_hook_payload(
    event: &str,
    payload: &Value,
    format: OutputFormat,
    workspace_override: Option<&Path>,
    session_override: Option<&str>,
    db_override: Option<&Path>,
) -> Result<String, String> {
    let session_id = [
        session_override,
        payload.get("session_id").and_then(Value::as_str),
        payload.get("sessionID").and_then(Value::as_str),
        payload.get("sessionId").and_then(Value::as_str),
    ]
    .into_iter()
    .flatten()
    .map(str::trim)
    .find(|s| !s.is_empty())
    .unwrap_or("default");

    let workspace = [
        workspace_override.and_then(|p| p.to_str()),
        payload.get("cwd").and_then(Value::as_str),
        payload.get("working_dir").and_then(Value::as_str),
    ]
    .into_iter()
    .flatten()
    .map(str::trim)
    .find(|s| !s.is_empty())
    .map(PathBuf::from)
    .or_else(|| std::env::current_dir().ok())
    .ok_or_else(|| "Unable to determine workspace root".to_owned())?;

    let db_path = db_override.map_or_else(default_db_path, Path::to_path_buf);
    let store = CompactStore::open(&db_path, &workspace)?;

    match event.trim().to_ascii_lowercase().as_str() {
        "user-prompt" | "user_prompt" | "prompt" => {
            if let Some(prompt) = payload
                .get("prompt")
                .or_else(|| payload.get("text"))
                .or_else(|| payload.get("message"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                let rules = store.list_pinned_rules(session_id)?;
                if !rules.iter().any(|r| r.rule_id == "turn1") {
                    let safe_prompt = secret::redact_secrets(prompt);
                    let bounded = truncate_utf8(&safe_prompt, MAX_PINNED_RULE_BYTES);
                    let _ = store.pin_rule(
                        session_id,
                        "turn1",
                        "Turn-1 Goal & Rules",
                        bounded,
                        false,
                    )?;
                }
            }
            Ok(String::new())
        }
        "post-tool" | "post_tool" | "tool" => {
            let tool = payload
                .get("tool_name")
                .or_else(|| payload.get("tool"))
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_ascii_lowercase();
            let args = payload
                .get("tool_input")
                .or_else(|| payload.get("args"))
                .or_else(|| payload.get("input"))
                .unwrap_or(&Value::Null);
            let action = classify_tool_action(&tool, args);
            if let Some(act) = action
                && let Some(path) = args
                    .get("file_path")
                    .or_else(|| args.get("filePath"))
                    .or_else(|| args.get("path"))
                    .and_then(Value::as_str)
            {
                let range = extract_line_range(args);
                let _ = store.record_file(session_id, path, act, range);
            }
            Ok(String::new())
        }
        "pre-compact" | "pre_compact" => {
            let _ = store.bump_compaction_count(session_id)?;
            let brief = render_brief(&store, session_id)?;
            let combined = format!("{COMPACTION_INSTRUCTIONS}\n\n{brief}");
            Ok(format_output("PreCompact", &combined, format))
        }
        "post-compact" | "post_compact" | "brief" | "session-start" => {
            let brief = render_brief(&store, session_id)?;
            Ok(format_output("SessionStart", &brief, format))
        }
        other => Err(format!(
            "Unknown hook event '{other}' (expected user-prompt|post-tool|pre-compact|post-compact)"
        )),
    }
}

fn classify_tool_action(tool: &str, args: &Value) -> Option<&'static str> {
    match tool {
        "read" | "file.read" | "read_file" => Some("read"),
        "edit" | "file.edit" | "file.patch" | "edit_file" | "patch" | "apply_patch" => {
            Some("edit")
        }
        "developer__text_editor" => {
            let cmd = args
                .get("command")
                .and_then(Value::as_str)
                .unwrap_or("edit")
                .to_ascii_lowercase();
            if cmd == "view" {
                Some("read")
            } else if cmd == "create" {
                Some("write")
            } else {
                Some("edit")
            }
        }
        "write" | "file.write" | "write_file" => Some("write"),
        _ => None,
    }
}

fn extract_line_range(args: &Value) -> Option<[u64; 2]> {
    if let (Some(s), Some(e)) = (
        args.get("start_line").and_then(Value::as_u64),
        args.get("end_line").and_then(Value::as_u64),
    ) && s >= 1
        && e >= s
    {
        return Some([s, e]);
    }
    if let Some(offset) = args.get("offset").and_then(Value::as_u64) {
        let limit = args.get("limit").and_then(Value::as_u64).unwrap_or(200);
        if limit == 0 {
            return None;
        }
        let start = offset.max(1);
        return Some([start, start.saturating_add(limit.saturating_sub(1))]);
    }
    None
}

fn format_output(hook_event_name: &str, text: &str, format: OutputFormat) -> String {
    match format {
        OutputFormat::Text => text.to_owned(),
        OutputFormat::Json => json!({ "additionalContext": text }).to_string(),
        OutputFormat::HookSpecific => json!({
            "hookSpecificOutput": {
                "hookEventName": hook_event_name,
                "additionalContext": text
            }
        })
        .to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn hook_lifecycle_pins_tracks_and_reinjects() {
        let dir = tempfile::tempdir().unwrap();
        let ws = dir.path().join("ws");
        fs::create_dir_all(&ws).unwrap();
        fs::write(ws.join("lib.rs"), "pub fn ping() {}\n").unwrap();
        let db = dir.path().join("state.sqlite");

        // Turn-1 prompt pins once; second prompt must NOT overwrite turn1.
        let long_rule = format!("Rule 1: Keep diffs minimal. {}", "z".repeat(9_000));
        handle_hook_payload(
            "user-prompt",
            &json!({"session_id": "abc", "prompt": long_rule}),
            OutputFormat::Text,
            Some(&ws),
            None,
            Some(&db),
        )
        .unwrap();
        handle_hook_payload(
            "user-prompt",
            &json!({"session_id": "abc", "prompt": "Later follow-up prompt."}),
            OutputFormat::Text,
            Some(&ws),
            None,
            Some(&db),
        )
        .unwrap();

        // Post-tool tracks FILE_FACTS via working_dir (Goose style).
        handle_hook_payload(
            "post-tool",
            &json!({
                "session_id": "abc",
                "working_dir": ws.to_string_lossy(),
                "tool_name": "read",
                "tool_input": { "filePath": "lib.rs", "offset": 1, "limit": 25 }
            }),
            OutputFormat::Text,
            None,
            None,
            Some(&db),
        )
        .unwrap();

        // Unknown format returns error.
        assert!(OutputFormat::parse("bogus").is_err());

        let pre = handle_hook_payload(
            "pre-compact",
            &json!({"session_id": "abc"}),
            OutputFormat::Text,
            Some(&ws),
            None,
            Some(&db),
        )
        .unwrap();
        assert!(pre.contains("Rule 1: Keep diffs minimal."));
        assert!(pre.contains("lib.rs"));

        let post = handle_hook_payload(
            "post-compact",
            &json!({"session_id": "abc"}),
            OutputFormat::HookSpecific,
            Some(&ws),
            None,
            Some(&db),
        )
        .unwrap();
        let parsed: Value = serde_json::from_str(&post).unwrap();
        assert_eq!(parsed["hookSpecificOutput"]["hookEventName"], "SessionStart");
        let ctx = parsed["hookSpecificOutput"]["additionalContext"].as_str().unwrap();
        assert!(ctx.contains("Rule 1: Keep diffs minimal."));
        assert!(!ctx.contains("Later follow-up prompt."));
        assert!(ctx.contains("L1-25"));
        assert!(ctx.contains("compactions=1"));
    }
}
