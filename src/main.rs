#![forbid(unsafe_code)]

//! Cinderstar Compact — zero-drift compaction memory core for `OpenClaw`, `OpenCode`,
//! Codex CLI, Goose, and generic MCP clients.

mod hooks;
mod mcp;
mod render;
mod secret;
mod store;

use hooks::{OutputFormat, run_hook};
use render::{COMPACTION_INSTRUCTIONS, render_brief};
use store::{CompactStore, NotePatch, default_db_path};
use std::env;
use std::path::PathBuf;

const USAGE: &str = "\
cinderstar-compact v0.1.0 — zero-drift compaction memory core

Usage:
  cinderstar-compact mcp [OPTIONS]
  cinderstar-compact hook <user-prompt|post-tool|pre-compact|post-compact> [--format text|json|codex|goose] [OPTIONS]
  cinderstar-compact pin --rule-id <ID> [--label <LABEL>] --body <TEXT> [--force] [OPTIONS]
  cinderstar-compact notes <list|append|replace|delete> [ARGS] [OPTIONS]
  cinderstar-compact record-file --path <REL_PATH> --action <read|edit|write> [--start-line N --end-line M] [OPTIONS]
  cinderstar-compact file-facts [OPTIONS]
  cinderstar-compact handoff --topic <TOPIC> --body <TEXT> [OPTIONS]
  cinderstar-compact brief [--bump-compaction] [OPTIONS]
  cinderstar-compact instructions
  cinderstar-compact status [OPTIONS]

Common options:
  --workspace <DIR>   Workspace root (default: current directory)
  --session <ID>      Session ID (default: 'default')
  --db <FILE>         SQLite DB path (must be outside workspace root)
  -h, --help          Show this help message
  -V, --version       Show version";

#[derive(Default)]
struct CliFlags {
    workspace: Option<PathBuf>,
    session: Option<String>,
    db: Option<PathBuf>,
    format: Option<String>,
    rule_id: Option<String>,
    label: Option<String>,
    body: Option<String>,
    topic: Option<String>,
    note_id: Option<String>,
    expected_rev: Option<u64>,
    path: Option<String>,
    action: Option<String>,
    start_line: Option<u64>,
    end_line: Option<u64>,
    force: bool,
    bump_compaction: bool,
}

fn take_val(args: &mut impl Iterator<Item = String>, flag: &str) -> Result<String, String> {
    args.next()
        .ok_or_else(|| format!("Missing value for {flag}"))
}

fn parse_flags(iter: impl Iterator<Item = String>) -> Result<(Vec<String>, CliFlags), String> {
    let mut pos = Vec::new();
    let mut flags = CliFlags::default();
    let mut it = iter;
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--workspace" => flags.workspace = Some(PathBuf::from(take_val(&mut it, "--workspace")?)),
            "--session" => flags.session = Some(take_val(&mut it, "--session")?),
            "--db" => flags.db = Some(PathBuf::from(take_val(&mut it, "--db")?)),
            "--format" => flags.format = Some(take_val(&mut it, "--format")?),
            "--rule-id" => flags.rule_id = Some(take_val(&mut it, "--rule-id")?),
            "--label" => flags.label = Some(take_val(&mut it, "--label")?),
            "--body" => flags.body = Some(take_val(&mut it, "--body")?),
            "--topic" => flags.topic = Some(take_val(&mut it, "--topic")?),
            "--note-id" => flags.note_id = Some(take_val(&mut it, "--note-id")?),
            "--expected-revision" => {
                let raw = take_val(&mut it, "--expected-revision")?;
                flags.expected_rev = Some(
                    raw.parse::<u64>()
                        .map_err(|_| format!("Invalid --expected-revision '{raw}'"))?,
                );
            }
            "--path" => flags.path = Some(take_val(&mut it, "--path")?),
            "--action" => flags.action = Some(take_val(&mut it, "--action")?),
            "--start-line" => {
                let raw = take_val(&mut it, "--start-line")?;
                flags.start_line = Some(
                    raw.parse::<u64>()
                        .map_err(|_| format!("Invalid --start-line '{raw}'"))?,
                );
            }
            "--end-line" => {
                let raw = take_val(&mut it, "--end-line")?;
                flags.end_line = Some(
                    raw.parse::<u64>()
                        .map_err(|_| format!("Invalid --end-line '{raw}'"))?,
                );
            }
            "--force" => flags.force = true,
            "--bump-compaction" => flags.bump_compaction = true,
            other if other.starts_with('-') => return Err(format!("Unknown flag: {other}")),
            other => pos.push(other.to_owned()),
        }
    }
    Ok((pos, flags))
}

fn open_store(flags: &CliFlags) -> Result<(CompactStore, String), String> {
    let workspace = flags
        .workspace
        .clone()
        .or_else(|| env::current_dir().ok())
        .ok_or_else(|| "Unable to determine workspace root".to_owned())?;
    let db = flags.db.clone().unwrap_or_else(default_db_path);
    let session = flags
        .session
        .clone()
        .unwrap_or_else(|| "default".to_owned());
    let store = CompactStore::open(&db, &workspace)?;
    Ok((store, session))
}

fn run() -> Result<(), String> {
    let mut raw_args = env::args().skip(1);
    let Some(cmd) = raw_args.next() else {
        println!("{USAGE}");
        return Ok(());
    };
    match cmd.as_str() {
        "-h" | "--help" | "help" => {
            println!("{USAGE}");
            return Ok(());
        }
        "-V" | "--version" | "version" => {
            println!("cinderstar-compact {}", env!("CARGO_PKG_VERSION"));
            return Ok(());
        }
        "instructions" => {
            println!("{COMPACTION_INSTRUCTIONS}");
            return Ok(());
        }
        _ => {}
    }

    let (pos, flags) = parse_flags(raw_args)?;
    match cmd.as_str() {
        "mcp" => {
            let (mut store, session) = open_store(&flags)?;
            mcp::serve_stdio(&mut store, &session)
        }
        "hook" => {
            let event = pos
                .first()
                .ok_or_else(|| "Missing hook event (user-prompt|post-tool|pre-compact|post-compact)".to_owned())?;
            let format = OutputFormat::parse(flags.format.as_deref().unwrap_or("text"))?;
            let out = run_hook(
                event,
                format,
                flags.workspace.as_deref(),
                flags.session.as_deref(),
                flags.db.as_deref(),
            )?;
            if !out.is_empty() {
                println!("{out}");
            }
            Ok(())
        }
        "pin" => {
            let (store, session) = open_store(&flags)?;
            let rule_id = flags.rule_id.as_deref().ok_or("Missing --rule-id")?;
            let body = flags.body.as_deref().ok_or("Missing --body")?;
            let label = flags.label.as_deref().unwrap_or(rule_id);
            let rule = store.pin_rule(&session, rule_id, label, body, flags.force)?;
            println!(
                "{}",
                serde_json::to_string_pretty(&rule).map_err(|e| e.to_string())?
            );
            Ok(())
        }
        "notes" => {
            let (mut store, session) = open_store(&flags)?;
            run_notes(&mut store, &session, &pos, flags)
        }
        "record-file" => run_record_file(&flags),
        "file-facts" => {
            let (store, session) = open_store(&flags)?;
            let facts = store.list_file_facts(&session)?;
            println!(
                "{}",
                serde_json::to_string_pretty(&facts).map_err(|e| e.to_string())?
            );
            Ok(())
        }
        "handoff" => {
            let (store, session) = open_store(&flags)?;
            let topic = flags.topic.as_deref().ok_or("Missing --topic")?;
            let body = flags.body.as_deref().ok_or("Missing --body")?;
            let h = store.set_handoff(&session, topic, body)?;
            println!(
                "{}",
                serde_json::to_string_pretty(&h).map_err(|e| e.to_string())?
            );
            Ok(())
        }
        "brief" => {
            let (store, session) = open_store(&flags)?;
            if flags.bump_compaction {
                let _ = store.bump_compaction_count(&session)?;
            }
            print!("{}", render_brief(&store, &session)?);
            Ok(())
        }
        "status" => {
            let (store, session) = open_store(&flags)?;
            let summary = store.session_summary(&session)?;
            println!(
                "{}",
                serde_json::to_string_pretty(&summary).map_err(|e| e.to_string())?
            );
            Ok(())
        }
        other => Err(format!("Unknown command '{other}'. Run with --help for usage.")),
    }
}

fn run_record_file(flags: &CliFlags) -> Result<(), String> {
    let (store, session) = open_store(flags)?;
    let path = flags.path.as_deref().ok_or("Missing --path")?;
    let action = flags.action.as_deref().ok_or("Missing --action")?;
    let range = match (flags.start_line, flags.end_line) {
        (None, None) => None,
        (Some(s), Some(e)) if s >= 1 && e >= s => Some([s, e]),
        (Some(_), Some(_)) => {
            return Err("Line range must satisfy 1 <= --start-line <= --end-line".to_owned());
        }
        _ => return Err("Provide both --start-line and --end-line, or neither".to_owned()),
    };
    let fact = store.record_file(&session, path, action, range)?;
    println!(
        "{}",
        serde_json::to_string_pretty(&fact).map_err(|e| e.to_string())?
    );
    Ok(())
}

fn run_notes(
    store: &mut CompactStore,
    session: &str,
    pos: &[String],
    flags: CliFlags,
) -> Result<(), String> {
    let sub = pos.first().map_or("list", String::as_str);
    match sub {
        "list" => {
            let notes = store.list_notes(session)?;
            println!(
                "{}",
                serde_json::to_string_pretty(&notes).map_err(|e| e.to_string())?
            );
        }
        "append" => {
            let topic = flags.topic.ok_or("Missing --topic")?;
            let body = flags.body.ok_or("Missing --body")?;
            let res = store.patch_notes(session, &[NotePatch::Append { topic, body }])?;
            println!("{}", res.join("\n"));
        }
        "replace" => {
            let note_id = flags.note_id.ok_or("Missing --note-id")?;
            let body = flags.body.ok_or("Missing --body")?;
            let res = store.patch_notes(
                session,
                &[NotePatch::Replace {
                    note_id,
                    topic: flags.topic,
                    body,
                    expected_revision: flags.expected_rev,
                }],
            )?;
            println!("{}", res.join("\n"));
        }
        "delete" => {
            let note_id = flags.note_id.ok_or("Missing --note-id")?;
            let res = store.patch_notes(
                session,
                &[NotePatch::Delete {
                    note_id,
                    expected_revision: flags.expected_rev,
                }],
            )?;
            println!("{}", res.join("\n"));
        }
        other => return Err(format!("Unknown notes subcommand '{other}'")),
    }
    Ok(())
}

fn main() {
    if let Err(err) = run() {
        eprintln!("cinderstar-compact: {err}");
        std::process::exit(1);
    }
}
