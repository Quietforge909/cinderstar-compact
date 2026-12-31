//! Deterministic `[CINDERSTAR_COMPACT_V1]` context renderer and compaction instructions.

use crate::store::{CompactStore, FileFreshness};
use std::fmt::Write as _;

pub const COMPACTION_INSTRUCTIONS: &str = "\
You are performing a zero-drift context compaction checkpoint.
DO NOT rewrite, soften, or summarize pinned Turn-1 rules or atomic notes (N1..Nk).
They are preserved verbatim outside your summary by cinderstar-compact.
Produce ONLY a concise transient handoff (<3 KB) covering:
1. Current active step / immediate next action
2. Any unresolved error or blocker from the last turn
3. Which exact files/commands are still in flight.";

fn format_ranges(ranges: &[[u64; 2]]) -> String {
    if ranges.is_empty() {
        return "-".to_owned();
    }
    ranges
        .iter()
        .map(|r| format!("L{}-{}", r[0], r[1]))
        .collect::<Vec<_>>()
        .join(",")
}

/// Renders the 4-layer anti-drift compaction brief for injection after/during compaction.
pub fn render_brief(store: &CompactStore, session_id: &str) -> Result<String, String> {
    let summary = store.session_summary(session_id)?;
    let rules = store.list_pinned_rules(session_id)?;
    let notes = store.list_notes(session_id)?;
    let files = store.list_file_facts(session_id)?;
    let handoff = store.get_handoff(session_id)?;

    let mut out = String::new();
    let _ = writeln!(
        out,
        "[CINDERSTAR_COMPACT_V1 session={} compactions={}]",
        summary.session_id, summary.compaction_count
    );

    let _ = writeln!(out, "\n[PINNED_TURN1_RULES priority=0 verbatim]");
    if rules.is_empty() {
        let _ = writeln!(out, "(none pinned)");
    } else {
        for r in &rules {
            let short = r.sha256.get(..12).unwrap_or(&r.sha256);
            let _ = writeln!(out, "## {} ({}, sha256={})", r.rule_id, r.label, short);
            let _ = writeln!(out, "{}", r.body);
        }
    }

    let _ = writeln!(out, "\n[ATOMIC_NOTES count={} bytes={}]", notes.len(), summary.active_note_bytes);
    if notes.is_empty() {
        let _ = writeln!(out, "(none)");
    } else {
        for n in &notes {
            let short = n.sha256.get(..10).unwrap_or(&n.sha256);
            let _ = writeln!(
                out,
                "- [{} rev={} topic={} sha256={}] {}",
                n.note_id, n.revision, n.topic, short, n.body
            );
        }
    }

    let _ = writeln!(out, "\n[DETERMINISTIC_FILE_FACTS count={}]", files.len());
    if files.is_empty() {
        let _ = writeln!(out, "(none)");
    } else {
        for f in &files {
            let short = f.observed_sha256.get(..12).unwrap_or(&f.observed_sha256);
            let status = match &f.freshness {
                FileFreshness::Fresh => "FRESH".to_owned(),
                FileFreshness::ModifiedOnDisk { current_sha256 } => {
                    let cur = current_sha256.get(..12).unwrap_or(current_sha256);
                    format!("STALE_ON_DISK(now={cur})")
                }
                FileFreshness::DeletedOnDisk => "MISSING".to_owned(),
                FileFreshness::Unreadable { reason } => format!("UNREADABLE({reason})"),
            };
            let _ = writeln!(
                out,
                "- {} | action={} | ranges={} | edits={} | sha256={} | {}",
                f.rel_path,
                f.last_action,
                format_ranges(&f.read_ranges),
                f.edit_count,
                short,
                status
            );
        }
    }

    let _ = writeln!(out, "\n[TRANSIENT_HANDOFF]");
    if let Some(h) = &handoff {
        let _ = writeln!(out, "topic: {}", h.topic);
        let _ = writeln!(out, "{}", h.body);
    } else {
        let _ = writeln!(out, "(none)");
    }

    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::NotePatch;
    use std::fs;

    #[test]
    fn renders_all_four_layers_deterministically() {
        let dir = tempfile::tempdir().unwrap();
        let ws = dir.path().join("ws");
        fs::create_dir_all(&ws).unwrap();
        fs::write(ws.join("a.rs"), "pub fn ok() {}\n").unwrap();
        let mut store = CompactStore::open(&dir.path().join("state.sqlite"), &ws).unwrap();
        store
            .pin_rule("s1", "turn1", "Goal", "Never touch prod.", false)
            .unwrap();
        store
            .patch_notes(
                "s1",
                &[NotePatch::Append {
                    topic: "db".to_owned(),
                    body: "WAL mode enabled.".to_owned(),
                }],
            )
            .unwrap();
        store
            .record_file("s1", "a.rs", "read", Some([1, 20]))
            .unwrap();
        store
            .set_handoff("s1", "tests", "Run cargo test next.")
            .unwrap();

        let brief = render_brief(&store, "s1").unwrap();
        assert!(brief.contains("[PINNED_TURN1_RULES priority=0 verbatim]"));
        assert!(brief.contains("Never touch prod."));
        assert!(brief.contains("[N1 rev=1 topic=db"));
        assert!(brief.contains("a.rs | action=read | ranges=L1-20 | edits=0"));
        assert!(brief.contains("FRESH"));
        assert!(brief.contains("Run cargo test next."));
    }
}
