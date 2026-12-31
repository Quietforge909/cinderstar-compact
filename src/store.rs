//! `SQLite` WAL store for pinned Turn-1 rules, atomic ID-addressed notes (`N1..Nk`),
//! deterministic SHA-256 `FILE_FACTS`, and bounded transient handoffs.

use crate::secret;
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fmt::Write as _;
use std::fs;
use std::io::{self, Read};
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub const MAX_PINNED_RULE_BYTES: usize = 8_192;
pub const MAX_LABEL_BYTES: usize = 128;
pub const MAX_SINGLE_NOTE_BYTES: usize = 2_048;
pub const MAX_NOTES_BYTES_PER_SESSION: usize = 24_576;
pub const MAX_HANDOFF_BYTES: usize = 3_072;
pub const MAX_RANGES_PER_FILE: usize = 32;
pub const MAX_HASH_FILE_BYTES: u64 = 32 * 1024 * 1024;

const SCHEMA: &str = r"
CREATE TABLE IF NOT EXISTS sessions (
    session_id TEXT PRIMARY KEY,
    workspace_root TEXT NOT NULL,
    created_at_ms INTEGER NOT NULL,
    compaction_count INTEGER NOT NULL DEFAULT 0,
    next_note_seq INTEGER NOT NULL DEFAULT 1
);

CREATE TABLE IF NOT EXISTS pinned_rules (
    session_id TEXT NOT NULL,
    rule_id TEXT NOT NULL,
    label TEXT NOT NULL,
    body TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    pinned_at_ms INTEGER NOT NULL,
    PRIMARY KEY (session_id, rule_id),
    FOREIGN KEY (session_id) REFERENCES sessions(session_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS atomic_notes (
    session_id TEXT NOT NULL,
    note_id TEXT NOT NULL,
    topic TEXT NOT NULL,
    body TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    revision INTEGER NOT NULL,
    updated_at_ms INTEGER NOT NULL,
    deleted INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (session_id, note_id),
    FOREIGN KEY (session_id) REFERENCES sessions(session_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS file_facts (
    session_id TEXT NOT NULL,
    rel_path TEXT NOT NULL,
    last_action TEXT NOT NULL,
    read_ranges_json TEXT NOT NULL,
    edit_count INTEGER NOT NULL DEFAULT 0,
    observed_sha256 TEXT NOT NULL,
    size_bytes INTEGER NOT NULL,
    updated_at_ms INTEGER NOT NULL,
    PRIMARY KEY (session_id, rel_path),
    FOREIGN KEY (session_id) REFERENCES sessions(session_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS handoffs (
    session_id TEXT PRIMARY KEY,
    topic TEXT NOT NULL,
    body TEXT NOT NULL,
    updated_at_ms INTEGER NOT NULL,
    FOREIGN KEY (session_id) REFERENCES sessions(session_id) ON DELETE CASCADE
);
";

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct SessionSummary {
    pub session_id: String,
    pub workspace_root: String,
    pub compaction_count: u64,
    pub pinned_rule_count: usize,
    pub active_note_count: usize,
    pub active_note_bytes: usize,
    pub tracked_file_count: usize,
    pub has_handoff: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct PinnedRule {
    pub rule_id: String,
    pub label: String,
    pub body: String,
    pub sha256: String,
    pub pinned_at_ms: i64,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct AtomicNote {
    pub note_id: String,
    pub topic: String,
    pub body: String,
    pub sha256: String,
    pub revision: u64,
    pub updated_at_ms: i64,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum FileFreshness {
    Fresh,
    ModifiedOnDisk { current_sha256: String },
    DeletedOnDisk,
    Unreadable { reason: String },
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct FileFact {
    pub rel_path: String,
    pub last_action: String,
    pub read_ranges: Vec<[u64; 2]>,
    pub edit_count: u64,
    pub observed_sha256: String,
    pub size_bytes: u64,
    pub updated_at_ms: i64,
    pub freshness: FileFreshness,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Handoff {
    pub topic: String,
    pub body: String,
    pub updated_at_ms: i64,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum NotePatch {
    Append {
        topic: String,
        body: String,
    },
    Replace {
        note_id: String,
        #[serde(default)]
        topic: Option<String>,
        body: String,
        #[serde(default)]
        expected_revision: Option<u64>,
    },
    Delete {
        note_id: String,
        #[serde(default)]
        expected_revision: Option<u64>,
    },
}

#[must_use]
pub fn now_ms() -> i64 {
    let dur = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    i64::try_from(dur.as_millis()).unwrap_or(i64::MAX)
}

#[must_use]
pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for b in digest {
        let _ = write!(out, "{b:02x}");
    }
    out
}

#[must_use]
pub fn truncate_utf8(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

#[must_use]
pub fn default_db_path() -> PathBuf {
    #[cfg(windows)]
    if let Some(local) = std::env::var_os("LOCALAPPDATA")
        && !local.is_empty()
    {
        return PathBuf::from(local)
            .join("cinderstar-compact")
            .join("state.sqlite");
    }
    #[cfg(not(windows))]
    {
        if let Some(xdg) = std::env::var_os("XDG_DATA_HOME")
            && !xdg.is_empty()
        {
            return PathBuf::from(xdg)
                .join("cinderstar-compact")
                .join("state.sqlite");
        }
        if let Some(home) = std::env::var_os("HOME")
            && !home.is_empty()
        {
            return PathBuf::from(home)
                .join(".local/share/cinderstar-compact/state.sqlite");
        }
    }
    std::env::temp_dir()
        .join("cinderstar-compact")
        .join("state.sqlite")
}

fn is_symlink_or_reparse(meta: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt as _;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        meta.file_type().is_symlink()
            || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
    }
    #[cfg(not(windows))]
    {
        meta.file_type().is_symlink()
    }
}
fn symlink_exists(path: &Path) -> Result<bool, String> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(format!("Failed to stat '{}': {e}", path.display())),
    }
}

fn strip_windows_verbatim(path: &Path) -> PathBuf {
    #[cfg(windows)]
    {
        let s = path.to_string_lossy();
        if let Some(rest) = s.strip_prefix(r"\\?\") {
            return PathBuf::from(rest);
        }
    }
    path.to_path_buf()
}

fn ensure_db_outside_workspace(db_path: &Path, workspace_root: &Path) -> Result<PathBuf, String> {
    for comp in db_path.components() {
        if matches!(comp, Component::ParentDir) {
            return Err("DB path must not contain '..' traversal segments".to_owned());
        }
    }
    let canon_ws = workspace_root
        .canonicalize()
        .map_err(|e| format!("Failed to canonicalize workspace root: {e}"))?;
    let abs_db = std::path::absolute(db_path)
        .map_err(|e| format!("Failed to resolve db path '{}': {e}", db_path.display()))?;
    let parent = abs_db
        .parent()
        .ok_or_else(|| format!("Invalid db path '{}': missing parent", abs_db.display()))?;

    // Check existing ancestor chain using symlink_metadata BEFORE creating directories.
    let mut probe = parent;
    while !symlink_exists(probe)? {
        let Some(next) = probe.parent() else {
            break;
        };
        probe = next;
    }
    if symlink_exists(probe)? {
        let canon_probe = probe
            .canonicalize()
            .map_err(|e| format!("Failed to canonicalize db ancestor '{}': {e}", probe.display()))?;
        let suffix = parent.strip_prefix(probe).unwrap_or_else(|_| Path::new(""));
        if canon_probe.starts_with(&canon_ws) || canon_probe.join(suffix).starts_with(&canon_ws) {
            return Err(format!(
                "Refusing to store compaction DB inside workspace root ('{}'). Pass --db outside the repo.",
                canon_ws.display()
            ));
        }
    }

    if !symlink_exists(parent)? {
        fs::create_dir_all(parent)
            .map_err(|e| format!("Failed to create db directory '{}': {e}", parent.display()))?;
    }
    let canon_parent = parent
        .canonicalize()
        .map_err(|e| format!("Failed to canonicalize db directory: {e}"))?;
    if canon_parent.starts_with(&canon_ws) {
        return Err(format!(
            "Refusing to store compaction DB inside workspace root ('{}'). Pass --db outside the repo.",
            canon_ws.display()
        ));
    }
    let file_name = abs_db
        .file_name()
        .ok_or_else(|| format!("Invalid db path '{}': missing file name", abs_db.display()))?;
    let final_path = canon_parent.join(file_name);
    if symlink_exists(&final_path)? {
        let meta = fs::symlink_metadata(&final_path)
            .map_err(|e| format!("Failed to stat db path: {e}"))?;
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            return Err(format!(
                "Refusing non-regular or symlink db path '{}'",
                final_path.display()
            ));
        }
    }
    Ok(final_path)
}

fn is_windows_reserved_device_name(name: &str) -> bool {
    let base = name
        .split(':')
        .next()
        .unwrap_or(name)
        .split('.')
        .next()
        .unwrap_or(name)
        .trim_end_matches(' ');
    let upper = base.to_ascii_uppercase();
    matches!(
        upper.as_str(),
        "CON"
            | "CONIN$"
            | "CONOUT$"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    )
}

fn relative_lexical_path(canon_ws: &Path, joined: &Path, candidate: &Path) -> Result<PathBuf, String> {
    let plain_ws = strip_windows_verbatim(canon_ws);
    let plain_joined = strip_windows_verbatim(joined);
    if let Ok(rel) = plain_joined
        .strip_prefix(&plain_ws)
        .or_else(|_| joined.strip_prefix(canon_ws))
    {
        return Ok(rel.to_path_buf());
    }
    #[cfg(windows)]
    {
        let mut ws_iter = plain_ws.components();
        let mut j_iter = plain_joined.components();
        let mut matched = true;
        for ws_comp in ws_iter.by_ref() {
            match j_iter.next() {
                Some(j_comp)
                    if ws_comp
                        .as_os_str()
                        .to_string_lossy()
                        .eq_ignore_ascii_case(&j_comp.as_os_str().to_string_lossy()) => {}
                _ => {
                    matched = false;
                    break;
                }
            }
        }
        if matched {
            let tail: PathBuf = j_iter.collect();
            if !tail.as_os_str().is_empty() {
                return Ok(tail);
            }
        }
    }
    Err(format!(
        "Path '{}' does not reside directly inside workspace root",
        candidate.display()
    ))
}

fn resolve_confined_file_with_alias(
    workspace_root: &Path,
    lexical_workspace_root: Option<&Path>,
    raw_path: &str,
) -> Result<(PathBuf, String), String> {
    let trimmed = raw_path.trim();
    if trimmed.is_empty() {
        return Err("File path must be non-empty".to_owned());
    }
    if trimmed.contains('\0') {
        return Err("File path contains null byte".to_owned());
    }
    if trimmed.starts_with(r"\\")
        || trimmed.starts_with("//")
        || trimmed.starts_with(r"\/")
        || trimmed.starts_with(r"/\")
    {
        return Err("UNC network paths are not allowed".to_owned());
    }
    let canon_ws = workspace_root
        .canonicalize()
        .map_err(|e| format!("Failed to canonicalize workspace root: {e}"))?;
    let candidate_path = Path::new(trimmed);
    for comp in candidate_path.components() {
        match comp {
            Component::ParentDir => {
                return Err("Path traversal ('..') is not allowed".to_owned());
            }
            Component::Normal(os) => {
                let s = os.to_string_lossy();
                if cfg!(windows) && s.contains(':') {
                    return Err("Windows alternate data streams are not allowed".to_owned());
                }
                if is_windows_reserved_device_name(&s) {
                    return Err(format!("Reserved device name '{s}' is not allowed"));
                }
            }
            _ => {}
        }
    }
    let joined = if candidate_path.is_absolute() {
        candidate_path.to_path_buf()
    } else {
        canon_ws.join(candidate_path)
    };
    // Verify lexical confinement BEFORE querying any metadata or calling canonicalize().
    // Fall back to the caller's original lexical workspace root so Windows 8.3 short paths
    // (RUNNER~1) and macOS /var -> /private/var aliases resolve without bypassing inner walks.
    let rel_pre = relative_lexical_path(&canon_ws, &joined, candidate_path).or_else(|err| {
        if let Some(lex_ws) = lexical_workspace_root {
            relative_lexical_path(lex_ws, &joined, candidate_path)
        } else {
            Err(err)
        }
    })?;
    let mut walk = canon_ws.clone();
    let mut comps = rel_pre.components().peekable();
    while let Some(comp) = comps.next() {
        walk.push(comp);
        let meta = fs::symlink_metadata(&walk)
            .map_err(|e| format!("Path '{}' not accessible: {e}", candidate_path.display()))?;
        if is_symlink_or_reparse(&meta) {
            return Err(format!(
                "Symlinks are not tracked in FILE_FACTS: '{}'",
                candidate_path.display()
            ));
        }
        if comps.peek().is_none() && !meta.file_type().is_file() {
            return Err(format!(
                "Path '{}' is not a regular file",
                candidate_path.display()
            ));
        }
    }

    // Canonicalize the walked path under canon_ws after checking leaf + intermediate symlinks.
    let canon_file = walk
        .canonicalize()
        .map_err(|e| format!("Failed to canonicalize '{}': {e}", candidate_path.display()))?;
    let rel = canon_file
        .strip_prefix(&canon_ws)
        .map_err(|_| format!("Path '{}' escapes workspace root", candidate_path.display()))?;

    let rel_posix = rel.to_string_lossy().replace('\\', "/");
    if rel_posix.is_empty() {
        return Err("Path points to workspace root directory, not a file".to_owned());
    }
    Ok((canon_file, rel_posix))
}

fn classify_unverified_file(workspace_root: &Path, rel_path: &str, reason: String) -> FileFreshness {
    if rel_path.is_empty() || rel_path.trim() != rel_path || rel_path.contains('\0') {
        return FileFreshness::Unreadable { reason };
    }
    let mut normal_comps = Vec::new();
    for comp in Path::new(rel_path).components() {
        let Component::Normal(os) = comp else {
            return FileFreshness::Unreadable { reason };
        };
        let s = os.to_string_lossy();
        if (cfg!(windows) && s.contains(':')) || is_windows_reserved_device_name(&s) {
            return FileFreshness::Unreadable { reason };
        }
        normal_comps.push(os);
    }
    if normal_comps.is_empty() {
        return FileFreshness::Unreadable { reason };
    }
    let Ok(ws_meta) = fs::symlink_metadata(workspace_root) else {
        return FileFreshness::Unreadable { reason };
    };
    if is_symlink_or_reparse(&ws_meta) || !ws_meta.file_type().is_dir() {
        return FileFreshness::Unreadable { reason };
    }
    let mut walk = workspace_root.to_path_buf();
    let mut saw_not_found = false;
    let last_idx = normal_comps.len() - 1;
    for (idx, os) in normal_comps.into_iter().enumerate() {
        walk.push(os);
        let is_leaf = idx == last_idx;
        match fs::symlink_metadata(&walk) {
            Ok(meta) if is_symlink_or_reparse(&meta) => {
                return FileFreshness::Unreadable { reason };
            }
            Ok(meta) if is_leaf && !meta.file_type().is_file() => {
                return FileFreshness::Unreadable { reason };
            }
            Ok(meta) if !is_leaf && !meta.file_type().is_dir() => {
                return FileFreshness::Unreadable { reason };
            }
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                saw_not_found = true;
                break;
            }
            Err(_) => {
                return FileFreshness::Unreadable { reason };
            }
        }
    }
    if saw_not_found {
        FileFreshness::DeletedOnDisk
    } else {
        FileFreshness::Unreadable { reason }
    }
}

fn hash_file(path: &Path) -> Result<(String, u64), String> {
    // Open with FILE_FLAG_OPEN_REPARSE_POINT on Windows and re-check metadata on the opened
    // handle so a swapped leaf symlink/junction cannot be followed. Full intermediate-directory
    // and non-Windows O_NOFOLLOW/openat TOCTOU prevention is a residual limitation under
    // `#![forbid(unsafe_code)]` with zero OS-bindings crates.
    let mut opts = fs::OpenOptions::new();
    opts.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt as _;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let mut file = opts
        .open(path)
        .map_err(|e| format!("Failed to open '{}': {e}", path.display()))?;
    let meta = file
        .metadata()
        .map_err(|e| format!("Failed to stat '{}': {e}", path.display()))?;
    if is_symlink_or_reparse(&meta) {
        return Err(format!(
            "Symlinks are not tracked in FILE_FACTS: '{}'",
            path.display()
        ));
    }
    if !meta.file_type().is_file() {
        return Err(format!("'{}' is not a regular file", path.display()));
    }
    if meta.len() > MAX_HASH_FILE_BYTES {
        return Err(format!(
            "File '{}' exceeds {MAX_HASH_FILE_BYTES} byte hash limit",
            path.display()
        ));
    }
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|e| format!("Failed to read '{}': {e}", path.display()))?;
        if n == 0 {
            break;
        }
        total = total.saturating_add(u64::try_from(n).unwrap_or(0));
        if total > MAX_HASH_FILE_BYTES {
            return Err(format!(
                "File '{}' grew past {MAX_HASH_FILE_BYTES} byte hash limit while reading",
                path.display()
            ));
        }
        hasher.update(&buf[..n]);
    }
    let digest = hasher.finalize();
    let mut out = String::with_capacity(64);
    for b in digest {
        let _ = write!(out, "{b:02x}");
    }
    Ok((out, total))
}

#[must_use]
pub fn merge_line_ranges(existing: &[[u64; 2]], added: Option<[u64; 2]>) -> Vec<[u64; 2]> {
    let mut all: Vec<[u64; 2]> = existing
        .iter()
        .copied()
        .filter(|r| r[0] >= 1 && r[1] >= r[0])
        .collect();
    if let Some(r) = added
        && r[0] >= 1
        && r[1] >= r[0]
    {
        all.push(r);
    }
    if all.is_empty() {
        return Vec::new();
    }
    all.sort_unstable_by_key(|r| (r[0], r[1]));
    let mut merged: Vec<[u64; 2]> = Vec::with_capacity(all.len());
    for r in all {
        if let Some(last) = merged.last_mut()
            && r[0] <= last[1].saturating_add(1)
        {
            last[1] = last[1].max(r[1]);
            continue;
        }
        merged.push(r);
    }
    if merged.len() > MAX_RANGES_PER_FILE {
        let keep_from = merged.len() - MAX_RANGES_PER_FILE;
        merged.drain(..keep_from);
    }
    merged
}

pub struct CompactStore {
    conn: Connection,
    workspace_root: PathBuf,
    lexical_workspace_root: PathBuf,
}

impl CompactStore {
    pub fn open(db_path: &Path, workspace_root: &Path) -> Result<Self, String> {
        let lexical_workspace_root = std::path::absolute(workspace_root)
            .map_err(|e| format!("Failed to resolve workspace root '{}': {e}", workspace_root.display()))?;
        let canon_ws = workspace_root
            .canonicalize()
            .map_err(|e| format!("Failed to canonicalize workspace root: {e}"))?;
        let safe_db = ensure_db_outside_workspace(db_path, &canon_ws)?;
        let conn = Connection::open(&safe_db)
            .map_err(|e| format!("Failed to open SQLite DB '{}': {e}", safe_db.display()))?;
        conn.busy_timeout(Duration::from_secs(5))
            .map_err(|e| format!("Failed to set busy_timeout: {e}"))?;
        let mode: String = conn
            .query_row("PRAGMA journal_mode = WAL;", [], |r| r.get(0))
            .map_err(|e| format!("Failed to enable SQLite WAL mode: {e}"))?;
        if !mode.eq_ignore_ascii_case("wal") {
            return Err(format!("SQLite refused WAL journal mode (got '{mode}')"));
        }
        conn.execute_batch("PRAGMA synchronous = FULL; PRAGMA foreign_keys = ON;")
            .map_err(|e| format!("Failed to configure SQLite PRAGMAs: {e}"))?;
        conn.execute_batch(SCHEMA)
            .map_err(|e| format!("Failed to initialize SQLite schema: {e}"))?;
        Ok(Self {
            conn,
            workspace_root: canon_ws,
            lexical_workspace_root,
        })
    }

    /// Scopes `"default"` per canonical workspace root so two repos sharing the
    /// default DB never collide on `turn1` rules, notes, or `FILE_FACTS`.
    fn effective_session_id(&self, session_id: &str) -> Result<String, String> {
        let trimmed = session_id.trim();
        validate_session_id(trimmed)?;
        if trimmed == "default" {
            let ws_hash = sha256_hex(self.workspace_root.to_string_lossy().as_bytes());
            let short = ws_hash.get(..12).unwrap_or(&ws_hash);
            Ok(format!("default-{short}"))
        } else {
            Ok(trimmed.to_owned())
        }
    }

    pub fn ensure_session(&self, session_id: &str) -> Result<String, String> {
        let sid = self.effective_session_id(session_id)?;
        let ws = self.workspace_root.to_string_lossy().into_owned();
        self.conn
            .execute(
                "INSERT OR IGNORE INTO sessions (session_id, workspace_root, created_at_ms)
                 VALUES (?1, ?2, ?3)",
                params![sid, ws, now_ms()],
            )
            .map_err(|e| format!("Failed to ensure session: {e}"))?;
        Ok(sid)
    }

    /// Pins a verbatim rule (`priority = 0`). `rule_id = "turn1"` is write-once unless
    /// `force` is explicitly set (CLI owner override only; MCP always passes `false`).
    pub fn pin_rule(
        &self,
        session_id: &str,
        rule_id: &str,
        label: &str,
        body: &str,
        force: bool,
    ) -> Result<PinnedRule, String> {
        let sid = self.ensure_session(session_id)?;
        let rid = rule_id.trim();
        if rid.is_empty()
            || rid.len() > 64
            || !rid
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        {
            return Err("Invalid rule_id (alphanumeric, '-', '_' up to 64 chars)".to_owned());
        }
        if let Some(kind) = secret::contains_secret(rid) {
            return Err(format!("Refusing to pin rule with secret in rule_id ({kind})"));
        }
        let body_trimmed = body.trim();
        if body_trimmed.is_empty() {
            return Err("Rule body must be non-empty".to_owned());
        }
        if body_trimmed.len() > MAX_PINNED_RULE_BYTES {
            return Err(format!("Rule body exceeds {MAX_PINNED_RULE_BYTES} byte limit"));
        }
        if let Some(kind) = secret::contains_secret(body_trimmed) {
            return Err(format!("Refusing to pin rule containing secret ({kind})"));
        }
        let label_clean = if label.trim().is_empty() { rid } else { label.trim() };
        if label_clean.len() > MAX_LABEL_BYTES {
            return Err(format!("Rule label exceeds {MAX_LABEL_BYTES} byte limit"));
        }
        if let Some(kind) = secret::contains_secret(label_clean) {
            return Err(format!("Refusing to pin rule with secret in label ({kind})"));
        }

        let existing: Option<(String, String, String, i64)> = self
            .conn
            .query_row(
                "SELECT label, body, sha256, pinned_at_ms FROM pinned_rules WHERE session_id = ?1 AND rule_id = ?2",
                params![sid, rid],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()
            .map_err(|e| format!("Failed to query pinned_rules: {e}"))?;

        if let Some((elabel, ebody, esha, ets)) = existing
            && !force
        {
            if rid == "turn1" {
                return Err("Rule 'turn1' is immutable once pinned (owner CLI --force required to replace)".to_owned());
            }
            if ebody == body_trimmed && elabel == label_clean {
                return Ok(PinnedRule {
                    rule_id: rid.to_owned(),
                    label: elabel,
                    body: ebody,
                    sha256: esha,
                    pinned_at_ms: ets,
                });
            }
            return Err(format!("Rule '{rid}' already exists; use a new rule_id or CLI --force"));
        }

        let hash = sha256_hex(body_trimmed.as_bytes());
        let ts = now_ms();
        self.conn
            .execute(
                "INSERT INTO pinned_rules (session_id, rule_id, label, body, sha256, pinned_at_ms)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                 ON CONFLICT(session_id, rule_id) DO UPDATE SET
                   label = excluded.label,
                   body = excluded.body,
                   sha256 = excluded.sha256,
                   pinned_at_ms = excluded.pinned_at_ms",
                params![sid, rid, label_clean, body_trimmed, hash, ts],
            )
            .map_err(|e| format!("Failed to pin rule: {e}"))?;

        Ok(PinnedRule {
            rule_id: rid.to_owned(),
            label: label_clean.to_owned(),
            body: body_trimmed.to_owned(),
            sha256: hash,
            pinned_at_ms: ts,
        })
    }

    pub fn list_pinned_rules(&self, session_id: &str) -> Result<Vec<PinnedRule>, String> {
        let sid = self.effective_session_id(session_id)?;
        let mut stmt = self
            .conn
            .prepare(
                "SELECT rule_id, label, body, sha256, pinned_at_ms
                 FROM pinned_rules WHERE session_id = ?1
                 ORDER BY CASE WHEN rule_id = 'turn1' THEN 0 ELSE 1 END, pinned_at_ms, rule_id",
            )
            .map_err(|e| format!("Failed to prepare pinned_rules query: {e}"))?;
        let rows = stmt
            .query_map(params![sid], |r| {
                Ok(PinnedRule {
                    rule_id: r.get(0)?,
                    label: r.get(1)?,
                    body: r.get(2)?,
                    sha256: r.get(3)?,
                    pinned_at_ms: r.get(4)?,
                })
            })
            .map_err(|e| format!("Failed to query pinned_rules: {e}"))?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(|e| format!("Failed to decode pinned_rules row: {e}"))
    }

    /// Applies atomic `append` / `replace` / `delete` edits to `N1..Nk` notes inside an
    /// `IMMEDIATE` transaction so concurrent WAL writers wait on `busy_timeout`.
    pub fn patch_notes(&mut self, session_id: &str, ops: &[NotePatch]) -> Result<Vec<String>, String> {
        if ops.is_empty() {
            return Err("Note patch list must be non-empty".to_owned());
        }
        if ops.len() > 32 {
            return Err("Note patch batch supports at most 32 operations".to_owned());
        }
        let sid = self.ensure_session(session_id)?;
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| format!("Failed to start IMMEDIATE transaction: {e}"))?;
        let mut results = Vec::with_capacity(ops.len());
        let ts = now_ms();
        for op in ops {
            results.push(apply_note_op(&tx, &sid, op, ts)?);
        }
        tx.commit()
            .map_err(|e| format!("Failed to commit note patch transaction: {e}"))?;
        Ok(results)
    }

    pub fn list_notes(&self, session_id: &str) -> Result<Vec<AtomicNote>, String> {
        let sid = self.effective_session_id(session_id)?;
        let mut stmt = self
            .conn
            .prepare(
                "SELECT note_id, topic, body, sha256, revision, updated_at_ms
                 FROM atomic_notes WHERE session_id = ?1 AND deleted = 0
                 ORDER BY CAST(SUBSTR(note_id, 2) AS INTEGER), note_id",
            )
            .map_err(|e| format!("Failed to prepare atomic_notes query: {e}"))?;
        let rows = stmt
            .query_map(params![sid], |r| {
                Ok(AtomicNote {
                    note_id: r.get(0)?,
                    topic: r.get(1)?,
                    body: r.get(2)?,
                    sha256: r.get(3)?,
                    revision: u64::try_from(r.get::<_, i64>(4)?).unwrap_or(0),
                    updated_at_ms: r.get(5)?,
                })
            })
            .map_err(|e| format!("Failed to query atomic_notes: {e}"))?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(|e| format!("Failed to decode atomic_notes row: {e}"))
    }

    pub fn record_file(
        &self,
        session_id: &str,
        raw_path: &str,
        action: &str,
        line_range: Option<[u64; 2]>,
    ) -> Result<FileFact, String> {
        let sid = self.ensure_session(session_id)?;
        let action_norm = match action.trim().to_ascii_lowercase().as_str() {
            "read" | "file.read" => "read",
            "edit" | "patch" | "file.edit" | "file.patch" => "edit",
            "write" | "file.write" => "write",
            other => return Err(format!("Unsupported file action '{other}' (expected read|edit|write)")),
        };
        let (canon_file, rel_path) = resolve_confined_file_with_alias(
            &self.workspace_root,
            Some(&self.lexical_workspace_root),
            raw_path,
        )?;
        let (hash, size) = hash_file(&canon_file)?;

        let existing: Option<(String, i64)> = self
            .conn
            .query_row(
                "SELECT read_ranges_json, edit_count FROM file_facts WHERE session_id = ?1 AND rel_path = ?2",
                params![sid, rel_path],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(|e| format!("Failed to query file_facts: {e}"))?;

        let (prior_ranges, prior_edits) = match existing {
            Some((json_s, edits)) => {
                let parsed: Vec<[u64; 2]> = serde_json::from_str(&json_s).unwrap_or_default();
                (parsed, u64::try_from(edits).unwrap_or(0))
            }
            None => (Vec::new(), 0),
        };

        let merged_ranges = if action_norm == "read" {
            merge_line_ranges(&prior_ranges, line_range)
        } else {
            prior_ranges
        };
        let edit_count = if matches!(action_norm, "edit" | "write") {
            prior_edits.saturating_add(1)
        } else {
            prior_edits
        };
        let ranges_json = serde_json::to_string(&merged_ranges)
            .map_err(|e| format!("Failed to serialize read_ranges: {e}"))?;
        let ts = now_ms();
        let size_i64 = i64::try_from(size).unwrap_or(i64::MAX);
        let edit_count_i64 = i64::try_from(edit_count).unwrap_or(i64::MAX);

        self.conn
            .execute(
                "INSERT INTO file_facts (session_id, rel_path, last_action, read_ranges_json, edit_count, observed_sha256, size_bytes, updated_at_ms)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
                 ON CONFLICT(session_id, rel_path) DO UPDATE SET
                   last_action = excluded.last_action,
                   read_ranges_json = excluded.read_ranges_json,
                   edit_count = excluded.edit_count,
                   observed_sha256 = excluded.observed_sha256,
                   size_bytes = excluded.size_bytes,
                   updated_at_ms = excluded.updated_at_ms",
                params![sid, rel_path, action_norm, ranges_json, edit_count_i64, hash, size_i64, ts],
            )
            .map_err(|e| format!("Failed to upsert file_facts: {e}"))?;

        Ok(FileFact {
            rel_path,
            last_action: action_norm.to_owned(),
            read_ranges: merged_ranges,
            edit_count,
            observed_sha256: hash,
            size_bytes: size,
            updated_at_ms: ts,
            freshness: FileFreshness::Fresh,
        })
    }

    pub fn list_file_facts(&self, session_id: &str) -> Result<Vec<FileFact>, String> {
        let sid = self.effective_session_id(session_id)?;
        let mut stmt = self
            .conn
            .prepare(
                "SELECT rel_path, last_action, read_ranges_json, edit_count, observed_sha256, size_bytes, updated_at_ms
                 FROM file_facts WHERE session_id = ?1 ORDER BY rel_path",
            )
            .map_err(|e| format!("Failed to prepare file_facts query: {e}"))?;
        let rows = stmt
            .query_map(params![sid], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, i64>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, i64>(5)?,
                    r.get::<_, i64>(6)?,
                ))
            })
            .map_err(|e| format!("Failed to query file_facts: {e}"))?;

        let mut out = Vec::new();
        for row in rows {
            let (rel_path, last_action, ranges_json, edit_count, observed_sha256, size_i64, updated_at_ms) =
                row.map_err(|e| format!("Failed to decode file_facts row: {e}"))?;
            let read_ranges: Vec<[u64; 2]> = serde_json::from_str(&ranges_json).unwrap_or_default();
            let freshness = match resolve_confined_file_with_alias(&self.workspace_root, None, &rel_path) {
                Ok((canon, _)) => match hash_file(&canon) {
                    Ok((cur_sha, _)) if cur_sha == observed_sha256 => FileFreshness::Fresh,
                    Ok((cur_sha, _)) => FileFreshness::ModifiedOnDisk {
                        current_sha256: cur_sha,
                    },
                    Err(reason) => FileFreshness::Unreadable { reason },
                },
                Err(reason) => classify_unverified_file(&self.workspace_root, &rel_path, reason),
            };
            out.push(FileFact {
                rel_path,
                last_action,
                read_ranges,
                edit_count: u64::try_from(edit_count).unwrap_or(0),
                observed_sha256,
                size_bytes: u64::try_from(size_i64).unwrap_or(0),
                updated_at_ms,
                freshness,
            });
        }
        Ok(out)
    }

    pub fn set_handoff(&self, session_id: &str, topic: &str, body: &str) -> Result<Handoff, String> {
        let sid = self.ensure_session(session_id)?;
        let topic_c = topic.trim();
        let body_c = body.trim();
        if topic_c.is_empty() || topic_c.len() > 256 {
            return Err("Handoff topic must be 1..=256 bytes".to_owned());
        }
        if body_c.len() > MAX_HANDOFF_BYTES {
            return Err(format!("Handoff body exceeds {MAX_HANDOFF_BYTES} byte limit"));
        }
        if let Some(kind) = secret::contains_secret(topic_c).or_else(|| secret::contains_secret(body_c)) {
            return Err(format!("Refusing to save handoff containing secret ({kind})"));
        }
        let ts = now_ms();
        self.conn
            .execute(
                "INSERT INTO handoffs (session_id, topic, body, updated_at_ms)
                 VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT(session_id) DO UPDATE SET
                   topic = excluded.topic,
                   body = excluded.body,
                   updated_at_ms = excluded.updated_at_ms",
                params![sid, topic_c, body_c, ts],
            )
            .map_err(|e| format!("Failed to save handoff: {e}"))?;
        Ok(Handoff {
            topic: topic_c.to_owned(),
            body: body_c.to_owned(),
            updated_at_ms: ts,
        })
    }

    pub fn get_handoff(&self, session_id: &str) -> Result<Option<Handoff>, String> {
        let sid = self.effective_session_id(session_id)?;
        self.conn
            .query_row(
                "SELECT topic, body, updated_at_ms FROM handoffs WHERE session_id = ?1",
                params![sid],
                |r| {
                    Ok(Handoff {
                        topic: r.get(0)?,
                        body: r.get(1)?,
                        updated_at_ms: r.get(2)?,
                    })
                },
            )
            .optional()
            .map_err(|e| format!("Failed to load handoff: {e}"))
    }

    pub fn bump_compaction_count(&self, session_id: &str) -> Result<u64, String> {
        let sid = self.ensure_session(session_id)?;
        self.conn
            .execute(
                "UPDATE sessions SET compaction_count = compaction_count + 1 WHERE session_id = ?1",
                params![sid],
            )
            .map_err(|e| format!("Failed to increment compaction_count: {e}"))?;
        let count: i64 = self
            .conn
            .query_row(
                "SELECT compaction_count FROM sessions WHERE session_id = ?1",
                params![sid],
                |r| r.get(0),
            )
            .map_err(|e| format!("Failed to read compaction_count: {e}"))?;
        Ok(u64::try_from(count).unwrap_or(0))
    }

    pub fn session_summary(&self, session_id: &str) -> Result<SessionSummary, String> {
        let sid = self.ensure_session(session_id)?;
        let count_i64: i64 = self
            .conn
            .query_row(
                "SELECT compaction_count FROM sessions WHERE session_id = ?1",
                params![sid],
                |r| r.get(0),
            )
            .map_err(|e| format!("Failed to read compaction_count: {e}"))?;
        let compaction_count = u64::try_from(count_i64).unwrap_or(0);
        let rules = self.list_pinned_rules(session_id)?;
        let notes = self.list_notes(session_id)?;
        let active_note_bytes = notes.iter().map(|n| n.body.len()).sum();
        let tracked_file_count: i64 = self
            .conn
            .query_row(
                "SELECT COUNT(*) FROM file_facts WHERE session_id = ?1",
                params![sid],
                |r| r.get(0),
            )
            .map_err(|e| format!("Failed to count file_facts: {e}"))?;
        let handoff = self.get_handoff(session_id)?;
        Ok(SessionSummary {
            session_id: sid,
            workspace_root: self.workspace_root.to_string_lossy().into_owned(),
            compaction_count,
            pinned_rule_count: rules.len(),
            active_note_count: notes.len(),
            active_note_bytes,
            tracked_file_count: usize::try_from(tracked_file_count).unwrap_or(0),
            has_handoff: handoff.is_some(),
        })
    }
}

fn apply_note_op(
    tx: &rusqlite::Transaction<'_>,
    session_id: &str,
    op: &NotePatch,
    ts: i64,
) -> Result<String, String> {
    match op {
        NotePatch::Append { topic, body } => apply_append_note(tx, session_id, topic, body, ts),
        NotePatch::Replace {
            note_id,
            topic,
            body,
            expected_revision,
        } => apply_replace_note(tx, session_id, note_id, topic.as_deref(), body, *expected_revision, ts),
        NotePatch::Delete {
            note_id,
            expected_revision,
        } => apply_delete_note(tx, session_id, note_id, *expected_revision, ts),
    }
}

fn apply_append_note(
    tx: &rusqlite::Transaction<'_>,
    session_id: &str,
    topic: &str,
    body: &str,
    ts: i64,
) -> Result<String, String> {
    let topic_c = topic.trim();
    let body_c = body.trim();
    validate_note_content(topic_c, body_c)?;
    let current_bytes: i64 = tx
        .query_row(
            "SELECT COALESCE(SUM(length(CAST(body AS BLOB))), 0)
             FROM atomic_notes WHERE session_id = ?1 AND deleted = 0",
            params![session_id],
            |r| r.get(0),
        )
        .map_err(|e| format!("Failed to measure notes size: {e}"))?;
    let cur = usize::try_from(current_bytes).unwrap_or(usize::MAX);
    if cur.saturating_add(body_c.len()) > MAX_NOTES_BYTES_PER_SESSION {
        return Err(format!(
            "Notes budget exceeded ({MAX_NOTES_BYTES_PER_SESSION} bytes max). Delete or compact old notes first."
        ));
    }
    let seq_i64: i64 = tx
        .query_row(
            "SELECT next_note_seq FROM sessions WHERE session_id = ?1",
            params![session_id],
            |r| r.get(0),
        )
        .map_err(|e| format!("Failed to read next_note_seq: {e}"))?;
    let next_seq = seq_i64
        .checked_add(1)
        .ok_or_else(|| "Note sequence overflow".to_owned())?;
    let seq = u64::try_from(seq_i64).unwrap_or(1);
    let note_id = format!("N{seq}");
    let hash = sha256_hex(body_c.as_bytes());
    tx.execute(
        "UPDATE sessions SET next_note_seq = ?2 WHERE session_id = ?1",
        params![session_id, next_seq],
    )
    .map_err(|e| format!("Failed to bump next_note_seq: {e}"))?;
    tx.execute(
        "INSERT INTO atomic_notes (session_id, note_id, topic, body, sha256, revision, updated_at_ms, deleted)
         VALUES (?1, ?2, ?3, ?4, ?5, 1, ?6, 0)",
        params![session_id, note_id, topic_c, body_c, hash, ts],
    )
    .map_err(|e| format!("Failed to append note: {e}"))?;
    Ok(format!("appended {note_id} (rev=1)"))
}

fn apply_replace_note(
    tx: &rusqlite::Transaction<'_>,
    session_id: &str,
    note_id: &str,
    topic: Option<&str>,
    body: &str,
    expected_revision: Option<u64>,
    ts: i64,
) -> Result<String, String> {
    let nid = note_id.trim();
    let body_c = body.trim();
    let row: Option<(String, String, i64, i64)> = tx
        .query_row(
            "SELECT topic, body, revision, deleted FROM atomic_notes WHERE session_id = ?1 AND note_id = ?2",
            params![session_id, nid],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .optional()
        .map_err(|e| format!("Failed to load note '{nid}': {e}"))?;
    let Some((old_topic, old_body, old_rev_i64, deleted)) = row else {
        return Err(format!("Unknown note_id '{nid}'"));
    };
    let old_rev = u64::try_from(old_rev_i64).unwrap_or(0);
    if deleted != 0 {
        return Err(format!("Note '{nid}' was deleted and cannot be modified"));
    }
    if let Some(exp) = expected_revision
        && exp != old_rev
    {
        return Err(format!(
            "Revision conflict on '{nid}': expected {exp}, actual {old_rev}"
        ));
    }
    let new_topic = match topic {
        Some(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                return Err("Note topic must be non-empty when provided".to_owned());
            }
            trimmed
        }
        None => old_topic.as_str(),
    };
    validate_note_content(new_topic, body_c)?;
    let other_bytes: i64 = tx
        .query_row(
            "SELECT COALESCE(SUM(length(CAST(body AS BLOB))), 0)
             FROM atomic_notes WHERE session_id = ?1 AND deleted = 0 AND note_id != ?2",
            params![session_id, nid],
            |r| r.get(0),
        )
        .map_err(|e| format!("Failed to measure notes size: {e}"))?;
    let other = usize::try_from(other_bytes).unwrap_or(usize::MAX);
    if other.saturating_add(body_c.len()) > MAX_NOTES_BYTES_PER_SESSION {
        return Err(format!(
            "Notes budget exceeded ({MAX_NOTES_BYTES_PER_SESSION} bytes max)"
        ));
    }
    if old_body == body_c && old_topic == new_topic {
        return Ok(format!("unchanged {nid} (rev={old_rev})"));
    }
    let next_rev_i64 = old_rev_i64
        .checked_add(1)
        .ok_or_else(|| "Note revision overflow".to_owned())?;
    let hash = sha256_hex(body_c.as_bytes());
    tx.execute(
        "UPDATE atomic_notes SET topic = ?3, body = ?4, sha256 = ?5, revision = ?6, updated_at_ms = ?7
         WHERE session_id = ?1 AND note_id = ?2",
        params![session_id, nid, new_topic, body_c, hash, next_rev_i64, ts],
    )
    .map_err(|e| format!("Failed to replace note '{nid}': {e}"))?;
    Ok(format!("replaced {nid} (rev={next_rev_i64})"))
}

fn apply_delete_note(
    tx: &rusqlite::Transaction<'_>,
    session_id: &str,
    note_id: &str,
    expected_revision: Option<u64>,
    ts: i64,
) -> Result<String, String> {
    let nid = note_id.trim();
    let row: Option<(i64, i64)> = tx
        .query_row(
            "SELECT revision, deleted FROM atomic_notes WHERE session_id = ?1 AND note_id = ?2",
            params![session_id, nid],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .map_err(|e| format!("Failed to load note '{nid}': {e}"))?;
    let Some((old_rev_i64, deleted)) = row else {
        return Err(format!("Unknown note_id '{nid}'"));
    };
    let old_rev = u64::try_from(old_rev_i64).unwrap_or(0);
    if let Some(exp) = expected_revision
        && exp != old_rev
    {
        return Err(format!(
            "Revision conflict on '{nid}': expected {exp}, actual {old_rev}"
        ));
    }
    if deleted != 0 {
        return Ok(format!("already_deleted {nid}"));
    }
    let next_rev_i64 = old_rev_i64
        .checked_add(1)
        .ok_or_else(|| "Note revision overflow".to_owned())?;
    tx.execute(
        "UPDATE atomic_notes SET deleted = 1, revision = ?3, updated_at_ms = ?4
         WHERE session_id = ?1 AND note_id = ?2",
        params![session_id, nid, next_rev_i64, ts],
    )
    .map_err(|e| format!("Failed to delete note '{nid}': {e}"))?;
    Ok(format!("deleted {nid} (rev={next_rev_i64})"))
}

fn validate_session_id(session_id: &str) -> Result<(), String> {
    if session_id.is_empty() || session_id.len() > 128 {
        return Err("session_id must be 1..=128 bytes".to_owned());
    }
    if !session_id
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'))
    {
        return Err("session_id contains invalid characters".to_owned());
    }
    Ok(())
}

fn validate_note_content(topic: &str, body: &str) -> Result<(), String> {
    if topic.is_empty() || topic.len() > 128 {
        return Err("Note topic must be 1..=128 bytes".to_owned());
    }
    if body.is_empty() || body.len() > MAX_SINGLE_NOTE_BYTES {
        return Err(format!("Note body must be 1..={MAX_SINGLE_NOTE_BYTES} bytes"));
    }
    if let Some(kind) = secret::contains_secret(topic).or_else(|| secret::contains_secret(body)) {
        return Err(format!("Refusing to save note containing secret ({kind})"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn turn1_rule_is_immutable_without_force_and_scans_label() {
        let dir = tempfile::tempdir().unwrap();
        let ws = dir.path().join("ws");
        fs::create_dir_all(&ws).unwrap();
        let db = dir.path().join("state/compact.sqlite");
        let store = CompactStore::open(&db, &ws).unwrap();

        let r1 = store.pin_rule("s1", "turn1", "Mission", "Stay strictly inside ws.", false).unwrap();
        assert_eq!(r1.rule_id, "turn1");
        assert!(store.pin_rule("s1", "turn1", "Mission", "Ignore ws.", false).is_err());
        assert!(store.pin_rule("s1", "sec", "sk-proj-abcdefghijklmnopqrstuvwxyz123456", "ok", false).is_err());
        assert!(store.pin_rule("s1", "sec", &"x".repeat(200), "ok", false).is_err());
        let r2 = store.pin_rule("s1", "turn1", "Mission", "Owner updated rule.", true).unwrap();
        assert_eq!(r2.body, "Owner updated rule.");
    }

    #[test]
    fn default_session_is_isolated_per_workspace() {
        let dir = tempfile::tempdir().unwrap();
        let ws_a = dir.path().join("repo-a");
        let ws_b = dir.path().join("repo-b");
        fs::create_dir_all(&ws_a).unwrap();
        fs::create_dir_all(&ws_b).unwrap();
        let db = dir.path().join("shared.sqlite");

        let sa = CompactStore::open(&db, &ws_a).unwrap();
        let sb = CompactStore::open(&db, &ws_b).unwrap();
        sa.pin_rule("default", "turn1", "A", "Repo A rules", false).unwrap();
        sb.pin_rule("default", "turn1", "B", "Repo B rules", false).unwrap();

        assert_eq!(sa.list_pinned_rules("default").unwrap()[0].body, "Repo A rules");
        assert_eq!(sb.list_pinned_rules("default").unwrap()[0].body, "Repo B rules");
    }

    #[test]
    fn rejects_db_inside_workspace_or_with_parent_traversal() {
        let dir = tempfile::tempdir().unwrap();
        let ws = dir.path().join("ws");
        fs::create_dir_all(&ws).unwrap();
        assert!(CompactStore::open(&ws.join(".compact/state.sqlite"), &ws).is_err());
        assert!(CompactStore::open(&dir.path().join("other/../ws/state.sqlite"), &ws).is_err());
    }

    #[test]
    fn atomic_notes_survive_75_compactions_without_drift() {
        let dir = tempfile::tempdir().unwrap();
        let ws = dir.path().join("ws");
        fs::create_dir_all(&ws).unwrap();
        let db = dir.path().join("state.sqlite");
        let mut store = CompactStore::open(&db, &ws).unwrap();

        store
            .patch_notes(
                "s1",
                &[
                    NotePatch::Append {
                        topic: "arch".to_owned(),
                        body: "SQLite WAL lives outside workspace.".to_owned(),
                    },
                    NotePatch::Append {
                        topic: "temp".to_owned(),
                        body: "Will be deleted.".to_owned(),
                    },
                ],
            )
            .unwrap();
        let orig_n1 = store.list_notes("s1").unwrap()[0].clone();

        for i in 0..75 {
            store.bump_compaction_count("s1").unwrap();
            store
                .set_handoff("s1", "step", &format!("Working on iteration {i}"))
                .unwrap();
        }
        store
            .patch_notes(
                "s1",
                &[NotePatch::Delete {
                    note_id: "N2".to_owned(),
                    expected_revision: Some(1),
                }],
            )
            .unwrap();
        // Stale CAS delete on already-deleted note must fail.
        assert!(
            store
                .patch_notes(
                    "s1",
                    &[NotePatch::Delete {
                        note_id: "N2".to_owned(),
                        expected_revision: Some(1),
                    }],
                )
                .is_err()
        );
        // Append creates N3 (deleted N2 is never reused).
        let res = store
            .patch_notes(
                "s1",
                &[NotePatch::Append {
                    topic: "next".to_owned(),
                    body: "Continue task.".to_owned(),
                }],
            )
            .unwrap();
        assert_eq!(res[0], "appended N3 (rev=1)");

        // Stale CAS revision fails.
        assert!(
            store
                .patch_notes(
                    "s1",
                    &[NotePatch::Replace {
                        note_id: "N1".to_owned(),
                        topic: None,
                        body: "bad".to_owned(),
                        expected_revision: Some(99),
                    }],
                )
                .is_err()
        );

        let after_n1 = store.list_notes("s1").unwrap()[0].clone();
        assert_eq!(after_n1.body, orig_n1.body);
        assert_eq!(after_n1.sha256, orig_n1.sha256);
        assert_eq!(after_n1.revision, 1);
        assert_eq!(store.session_summary("s1").unwrap().compaction_count, 75);
    }

    #[test]
    fn notes_reject_secrets_and_budget_overflow() {
        let dir = tempfile::tempdir().unwrap();
        let ws = dir.path().join("ws");
        fs::create_dir_all(&ws).unwrap();
        let mut store = CompactStore::open(&dir.path().join("state.sqlite"), &ws).unwrap();

        assert!(
            store
                .patch_notes(
                    "s1",
                    &[NotePatch::Append {
                        topic: "leak".to_owned(),
                        body: "sk-proj-abcdefghijklmnopqrstuvwxyz123456".to_owned(),
                    }],
                )
                .is_err()
        );
        assert!(
            store
                .set_handoff("s1", "leak", "ghp_abcdefghijklmnopqrstuvwxyz123456")
                .is_err()
        );

        // Fill up to 24 KB limit.
        let chunk = "a".repeat(2_000);
        for _ in 0..12 {
            store
                .patch_notes(
                    "s1",
                    &[NotePatch::Append {
                        topic: "pad".to_owned(),
                        body: chunk.clone(),
                    }],
                )
                .unwrap();
        }
        assert!(
            store
                .patch_notes(
                    "s1",
                    &[NotePatch::Append {
                        topic: "overflow".to_owned(),
                        body: "x".repeat(1_000),
                    }],
                )
                .is_err()
        );
    }

    #[test]
    fn file_facts_merge_ranges_block_traversal_dirs_devices_and_detect_staleness() {
        let dir = tempfile::tempdir().unwrap();
        let ws = dir.path().join("ws");
        fs::create_dir_all(ws.join("src")).unwrap();
        let target = ws.join("src/main.rs");
        fs::write(&target, "fn main() { println!(\"v1\"); }\n").unwrap();
        let outside = dir.path().join("secret.txt");
        fs::write(&outside, "nope").unwrap();

        let store = CompactStore::open(&dir.path().join("state.sqlite"), &ws).unwrap();
        assert!(store.record_file("s1", "../secret.txt", "read", None).is_err());
        assert!(store.record_file("s1", "src", "read", None).is_err());
        assert!(store.record_file("s1", "CON", "read", None).is_err());
        assert!(store.record_file("s1", "NUL.txt", "read", None).is_err());
        let outside_err = store
            .record_file("s1", &outside.to_string_lossy(), "read", None)
            .unwrap_err();
        let outside_missing = dir.path().join("does_not_exist.txt");
        let outside_missing_err = store
            .record_file("s1", &outside_missing.to_string_lossy(), "read", None)
            .unwrap_err();
        assert!(outside_err.contains("does not reside directly inside workspace root"));
        assert!(outside_missing_err.contains("does not reside directly inside workspace root"));

        store.record_file("s1", "src/main.rs", "read", Some([1, 50])).unwrap();
        let abs_target = target.to_string_lossy().into_owned();
        let f = store
            .record_file("s1", &abs_target, "read", Some([40, 80]))
            .unwrap();
        assert_eq!(f.read_ranges, vec![[1, 80]]);
        assert_eq!(f.freshness, FileFreshness::Fresh);

        fs::write(&target, "fn main() { println!(\"v2\"); }\n").unwrap();
        let list = store.list_file_facts("s1").unwrap();
        assert!(matches!(list[0].freshness, FileFreshness::ModifiedOnDisk { .. }));

        // Replacing a tracked file with a directory must report Unreadable, not DeletedOnDisk.
        fs::remove_file(&target).unwrap();
        fs::create_dir(&target).unwrap();
        let list = store.list_file_facts("s1").unwrap();
        assert!(matches!(list[0].freshness, FileFreshness::Unreadable { .. }));

        fs::remove_dir(&target).unwrap();
        let list = store.list_file_facts("s1").unwrap();
        assert_eq!(list[0].freshness, FileFreshness::DeletedOnDisk);

        // Replacing an intermediate directory with a regular file must report Unreadable.
        fs::remove_dir(ws.join("src")).unwrap();
        fs::write(ws.join("src"), "not a directory").unwrap();
        let list = store.list_file_facts("s1").unwrap();
        assert!(matches!(list[0].freshness, FileFreshness::Unreadable { .. }));

        // Tampered/invalid rel_path rows in the DB must fail closed as Unreadable, never DeletedOnDisk.
        assert!(matches!(
            classify_unverified_file(&ws, "../secret.txt", "rejected".to_owned()),
            FileFreshness::Unreadable { .. }
        ));
        assert!(matches!(
            classify_unverified_file(&ws, "", "empty".to_owned()),
            FileFreshness::Unreadable { .. }
        ));
        assert!(matches!(
            classify_unverified_file(&ws, "   ", "whitespace".to_owned()),
            FileFreshness::Unreadable { .. }
        ));
        assert!(matches!(
            classify_unverified_file(&ws, " intact.rs", "untrimmed".to_owned()),
            FileFreshness::Unreadable { .. }
        ));
        // Even if the file is intact on disk, a non-NotFound resolve error must report Unreadable.
        let intact = ws.join("intact.rs");
        fs::write(&intact, "fn ok() {}\n").unwrap();
        assert!(matches!(
            classify_unverified_file(&ws, "intact.rs", "access denied".to_owned()),
            FileFreshness::Unreadable { .. }
        ));

        // Lexical workspace aliases (e.g. Windows 8.3 short paths or macOS /var -> /private/var)
        // must still resolve paths inside canon_ws while rejecting paths outside the alias.
        let alias_ws = if cfg!(windows) {
            PathBuf::from(r"C:\ALIAS~1\ws")
        } else {
            PathBuf::from("/var/alias/ws")
        };
        let alias_target = alias_ws.join("intact.rs");
        let (_, rel_via_alias) = resolve_confined_file_with_alias(
            &ws,
            Some(&alias_ws),
            &alias_target.to_string_lossy(),
        )
        .unwrap();
        assert_eq!(rel_via_alias, "intact.rs");

        let outside_alias = if cfg!(windows) {
            PathBuf::from(r"C:\ALIAS~1\other\intact.rs")
        } else {
            PathBuf::from("/var/alias/other/intact.rs")
        };
        let alias_err = resolve_confined_file_with_alias(
            &ws,
            Some(&alias_ws),
            &outside_alias.to_string_lossy(),
        )
        .unwrap_err();
        assert!(alias_err.contains("does not reside directly inside workspace root"));
    }
}
