# cinderstar-compact

**Stop compaction amnesia in OpenClaw, OpenCode, Codex CLI, Goose, and any MCP client.**

`cinderstar-compact` is a tiny, zero-unsafe Rust binary (MIT license) that keeps your agent's context intact across dozens of compactions by separating state into **4 non-decaying layers** stored in local SQLite WAL *outside* your git workspace:

1. **`[PINNED_TURN1_RULES]`** — Verbatim Turn-1 goal & safety rules (`priority=0`, write-once via hooks/MCP, never summarized).
2. **`[ATOMIC_NOTES]`** — ID-addressed facts (`N1..Nk`: `append` / `replace` / `delete` with CAS revision checks, 24 KB cap, and secret rejection). Unchanged facts stay **byte-for-byte identical** across compactions.
3. **`[DETERMINISTIC_FILE_FACTS]`** — Exact workspace-relative files read/edited, merged line ranges (`L1-80`), edit counts, streaming SHA-256 hashes, and live staleness detection (`FRESH` / `STALE_ON_DISK` / `MISSING`).
4. **`[TRANSIENT_HANDOFF]`** — Bounded `<3 KB` note for only the immediate in-flight step and next action.

---

## Why This Exists

Standard compaction rewrites an entire conversation into prose. After 10–15 compactions, strict opening rules soften into suggestions, exact file ranges vanish, and models waste tokens re-reading files or sending stale patches.

By moving rules, facts, and file hashes out of the LLM summarizer into deterministic SQLite WAL storage:
- **Zero rule drift** across long autonomous runs.
- **Zero cloud / zero vector DB / zero API keys** — single native Rust executable (`#![forbid(unsafe_code)]`).
- **Inline secret protection** — detects OpenAI/Anthropic/GitHub/AWS/Bearer/PEM/env-var secrets, blocks secrets in notes/handoffs, and redacts them inline when pinning Turn-1 prompts.
- **Workspace isolation** — refuses to store its SQLite DB inside your repo (including symlink/traversal checks), and auto-scopes `"default"` sessions per canonical workspace root so separate repos never collide.

---

## Benchmark

### Benchmark: 20 Compaction Cycles (Real Binary vs. Simulated Prose Baseline)

| Metric | Simulated Prose Baseline | `cinderstar-compact` |
|---|---:|---:|
| Exact Turn-1 rules preserved | 0/3 (0%) | **3/3 (100%)** |
| Byte-exact atomic facts preserved | 0/4 (0%) | **4/4 (100%)** |
| Line ranges merged deterministically (`L1-80`) | No | **Yes** |
| External disk edit caught (`STALE_ON_DISK`) | No | **Yes** |
| Brief payload size after 20 compactions | 133 bytes (dropped content) | **867 bytes** |
| Avg `brief --bump-compaction` CLI latency (spawn + WAL write + SHA-256) | N/A | **6.96 ms** |

*(Final brief SHA-256 prefix: `ff717bb24d83`)*

Reproduce locally:
```bash
cargo build --release
python bench/drift_bench.py
```

---

## Quick Start

### Build from source
```bash
cargo build --release
# Binary: target/release/cinderstar-compact (or .exe on Windows)
```

### 1. OpenClaw (Context Engine)
Copy `plugins/openclaw/` into your OpenClaw plugins directory and enable it in your OpenClaw config:
```json
{
  "plugins": {
    "slots": {
      "contextEngine": "cinderstar-compact"
    },
    "entries": {
      "cinderstar-compact": {
        "config": {
          "binaryPath": "cinderstar-compact"
        }
      }
    }
  }
}
```

### 2. OpenCode
Add `plugins/opencode` to `opencode.json`:
```json
{
  "$schema": "https://opencode.ai/config.json",
  "plugins": ["./plugins/opencode"]
}
```

### 3. Codex CLI
Copy `plugins/codex/hooks.json` to `.codex/hooks.json`.

### 4. Goose (Open Plugins)
Load `plugins/goose/` (contains `plugin.json` and `hooks/hooks.json`).

### 5. Any MCP Client (Cursor, Windsurf, Cline, Zed, etc.)
```json
{
  "mcpServers": {
    "cinderstar-compact": {
      "command": "cinderstar-compact",
      "args": ["mcp", "--workspace", "/path/to/your/repo"]
    }
  }
}
```

Exposes 6 MCP tools:
- `compact_pin_rules` — pin verbatim rules (`turn1` is write-once via MCP)
- `compact_notes_patch` — atomic `append` / `replace` / `delete` on `N1..Nk` with optional `expected_revision`
- `compact_record_file` — record a `read` / `edit` / `write` with SHA-256 and line range
- `compact_file_facts` — inspect tracked files & live on-disk staleness
- `compact_set_handoff` — update the `<3 KB` transient handoff
- `compact_render_brief` — render the complete `[CINDERSTAR_COMPACT_V1]` brief

---

## Security Boundary

- Strict workspace confinement for `FILE_FACTS` (blocks `..`, UNC prefixes, Windows ADS, reserved device names, directories, and symlinked intermediate/leaf paths).
- Streaming SHA-256 hashing capped at `32 MB` per file.
- SQLite DB validated to stay strictly outside `workspace_root` (checks symlinked ancestors and dangling leaf symlinks before creating directories).

## License

[MIT](LICENSE)
