#!/usr/bin/env python3
"""Reproducible 20-compaction drift benchmark:
Compares a simulated lossy prose summarizer against the real cinderstar-compact binary.
"""

from __future__ import annotations

import hashlib
import os
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path

COMPACTIONS = 20
TURN1_RULES = [
    "NEVER modify production configs.",
    "ALWAYS run unit tests before committing.",
    "KEEP edits minimal and strictly scoped to src/.",
]
ATOMIC_FACTS = [
    ("arch", "State database uses SQLite WAL outside the git workspace."),
    ("api", "Health endpoint returns JSON {\"ok\": true} on port 8080."),
    ("perf", "Target p99 latency under 20ms for list queries."),
    ("sec", "Reject path traversal and symlink escapes before reading."),
]


def simulate_prose_compaction(text: str, cycle: int) -> str:
    """Simulated lossy prose baseline: drops one middle sentence every 4 cycles
    and softens strict constraint wording every 5 cycles."""
    sentences = [s.strip() for s in re.split(r"(?<=[.!?])\s+", text.strip()) if s.strip()]
    if cycle % 4 == 0 and len(sentences) > 2:
        sentences.pop(len(sentences) // 2)
    if cycle % 5 == 0 and sentences:
        updated = []
        for s in sentences:
            s = re.sub(r"\bNEVER modify\b", "Try not to modify", s)
            s = re.sub(r"\bALWAYS run\b", "Consider running", s)
            s = re.sub(r"\bKEEP edits minimal\b", "Keep edits generally small", s)
            updated.append(s)
        sentences = updated
    return " ".join(sentences)


def run_cmd(bin_path: str, args: list[str], cwd: Path) -> tuple[str, float]:
    t0 = time.perf_counter()
    res = subprocess.run(
        [bin_path] + args,
        cwd=str(cwd),
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=True,
    )
    return res.stdout, (time.perf_counter() - t0) * 1000.0


def main() -> int:
    default_bin = Path(__file__).resolve().parent.parent / "target" / "release" / (
        "cinderstar-compact.exe" if os.name == "nt" else "cinderstar-compact"
    )
    bin_path = sys.argv[1] if len(sys.argv) > 1 else str(default_bin)
    if not Path(bin_path).is_file():
        print(f"Binary not found: {bin_path}", file=sys.stderr)
        return 1

    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        ws = root / "workspace"
        (ws / "src").mkdir(parents=True)
        db = root / "compact.sqlite"
        target_file = ws / "src" / "main.rs"
        target_file.write_text("pub fn handle() -> bool { true }\n", encoding="utf-8")

        # 1. Seed cinderstar-compact with Turn-1 rules, atomic notes, and overlapping file reads
        turn1_text = "\n".join(TURN1_RULES)
        run_cmd(bin_path, ["pin", "--rule-id", "turn1", "--label", "Safety", "--body", turn1_text, "--workspace", str(ws), "--db", str(db), "--session", "bench"], ws)
        for topic, body in ATOMIC_FACTS:
            run_cmd(bin_path, ["notes", "append", "--topic", topic, "--body", body, "--workspace", str(ws), "--db", str(db), "--session", "bench"], ws)
        run_cmd(bin_path, ["record-file", "--path", "src/main.rs", "--action", "read", "--start-line", "1", "--end-line", "40", "--workspace", str(ws), "--db", str(db), "--session", "bench"], ws)
        run_cmd(bin_path, ["record-file", "--path", "src/main.rs", "--action", "read", "--start-line", "30", "--end-line", "80", "--workspace", str(ws), "--db", str(db), "--session", "bench"], ws)

        # 2. Run 20 compaction cycles
        prose_state = (
            turn1_text
            + " "
            + " ".join(b for _, b in ATOMIC_FACTS)
            + " Read src/main.rs L1-40. Read src/main.rs L30-80."
        )
        latencies_ms: list[float] = []
        brief = ""
        for i in range(1, COMPACTIONS + 1):
            prose_state = simulate_prose_compaction(prose_state, i)
            run_cmd(bin_path, ["handoff", "--topic", "step", "--body", f"Iteration {i} verification in progress.", "--workspace", str(ws), "--db", str(db), "--session", "bench"], ws)
            brief, dt_ms = run_cmd(bin_path, ["brief", "--bump-compaction", "--workspace", str(ws), "--db", str(db), "--session", "bench"], ws)
            latencies_ms.append(dt_ms)

        # 3. Mutate file externally to test deterministic staleness detection
        target_file.write_text("pub fn handle() -> bool { false }\n", encoding="utf-8")
        brief_after_edit, _ = run_cmd(bin_path, ["brief", "--workspace", str(ws), "--db", str(db), "--session", "bench"], ws)

        # 4. Score both dynamically
        prose_rules = sum(1 for r in TURN1_RULES if r in prose_state)
        cs_rules = sum(1 for r in TURN1_RULES if r in brief)
        prose_facts = sum(1 for _, b in ATOMIC_FACTS if b in prose_state)
        cs_facts = sum(1 for _, b in ATOMIC_FACTS if b in brief)
        prose_merged = "L1-80" in prose_state
        cs_merged = "ranges=L1-80" in brief
        prose_stale = "STALE_ON_DISK" in prose_state
        cs_stale = "STALE_ON_DISK" in brief_after_edit
        avg_ms = sum(latencies_ms) / len(latencies_ms)
        brief_bytes = len(brief.encode("utf-8"))
        sha = hashlib.sha256(brief.encode("utf-8")).hexdigest()[:12]

        print(f"### Benchmark: {COMPACTIONS} Compaction Cycles (Real Binary vs. Simulated Prose Baseline)")
        print()
        print("| Metric | Simulated Prose Baseline | `cinderstar-compact` |")
        print("|---|---:|---:|")
        print(f"| Exact Turn-1 rules preserved | {prose_rules}/{len(TURN1_RULES)} ({prose_rules*100//len(TURN1_RULES)}%) | **{cs_rules}/{len(TURN1_RULES)} ({cs_rules*100//len(TURN1_RULES)}%)** |")
        print(f"| Byte-exact atomic facts preserved | {prose_facts}/{len(ATOMIC_FACTS)} ({prose_facts*100//len(ATOMIC_FACTS)}%) | **{cs_facts}/{len(ATOMIC_FACTS)} ({cs_facts*100//len(ATOMIC_FACTS)}%)** |")
        print(f"| Line ranges merged deterministically (`L1-80`) | {'Yes' if prose_merged else 'No'} | **{'Yes' if cs_merged else 'No'}** |")
        print(f"| External disk edit caught (`STALE_ON_DISK`) | {'Yes' if prose_stale else 'No'} | **{'Yes' if cs_stale else 'No'}** |")
        print(f"| Brief payload size after {COMPACTIONS} compactions | {len(prose_state.encode('utf-8'))} bytes (dropped content) | **{brief_bytes} bytes** |")
        print(f"| Avg `brief --bump-compaction` CLI latency (spawn + WAL write + SHA-256) | N/A | **{avg_ms:.2f} ms** |")
        print()
        print(f"*(Final brief SHA-256 prefix: `{sha}`)*")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
