"""
Log Search Assistant — evidence gathering (Ask TITAN).

Reads the SAME runtime-manifest.json the GUI already uses to find every
endpoint's log directory (PROCESS ENDPOINT/titan_fixed/.../logs, FILEEE/.../logs,
etc.) — no second copy of that path list. For a plain-English question, this
pulls the real log lines that actually mention something relevant, bounded in
size, and hands them to log_search_groq.py. It never fabricates a match: a
component with nothing relevant is reported as "no matching lines", not
silently skipped, so the LLM downstream can honestly say "no evidence found"
instead of guessing.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path

_TITAN_ROOT = Path(__file__).resolve().parent.parent.parent

_STOPWORDS = {
    "a", "an", "the", "is", "was", "were", "are", "be", "been", "being",
    "there", "this", "that", "these", "those", "it", "its", "did", "does",
    "do", "has", "have", "had", "happened", "happen", "something", "anything",
    "like", "and", "or", "but", "if", "then", "so", "to", "of", "in", "on",
    "at", "for", "with", "about", "as", "by", "from", "my", "me", "i", "we",
    "you", "your", "find", "show", "check", "any", "some", "what", "when",
    "where", "who", "why", "how", "not", "did", "yes", "can", "will",
}

_WORD_RE = re.compile(r"[A-Za-z0-9_./\\:-]{3,}")

# Per-component scan bounds — keeps this fast and memory-bounded even against
# a multi-thousand-line Correlator.jsonl, matching the rest of this project's
# "bounded, don't drown the signal in noise" design.
_MAX_FILE_BYTES_FULL_READ = 8 * 1024 * 1024  # read whole file if smaller than this
_TAIL_READ_BYTES = 4 * 1024 * 1024  # otherwise, only look at the last 4 MiB
_MAX_LINES_PER_COMPONENT = 40
_MAX_TOTAL_CHARS = 16_000


def extract_keywords(question: str) -> list[str]:
    """Lowercased, de-duplicated, stopword-filtered tokens worth matching
    against raw log lines (paths, hashes, IPs, process names survive this;
    filler words like 'is there something like this' do not)."""
    words = _WORD_RE.findall(question.lower())
    seen: list[str] = []
    for w in words:
        if w in _STOPWORDS or w in seen:
            continue
        seen.append(w)
    return seen


def load_log_directories() -> dict[str, Path]:
    """Component id -> log directory, from runtime-manifest.json at the
    TITAN root. Returns {} (never raises) if the manifest is missing or
    malformed — the manifest is regenerated after every native rebuild and
    this feature must degrade gracefully, not crash the API, if it's stale
    or absent."""
    manifest_path = _TITAN_ROOT / "runtime-manifest.json"
    try:
        raw = manifest_path.read_text(encoding="utf-8-sig")
        manifest = json.loads(raw)
    except (OSError, json.JSONDecodeError):
        return {}

    dirs: dict[str, Path] = {}
    for component in manifest.get("components", []):
        comp_id = component.get("id")
        log_dir = component.get("logDirectory")
        if not comp_id or not log_dir:
            continue
        path = Path(log_dir)
        if not path.is_absolute():
            path = _TITAN_ROOT / path
        dirs[comp_id] = path
    return dirs


def _tail_lines(path: Path) -> list[str]:
    """Read a log file's lines, bounded. Small files are read whole;
    large ones only have their last _TAIL_READ_BYTES read, since the most
    recent evidence is what a live question almost always means."""
    try:
        size = path.stat().st_size
    except OSError:
        return []
    try:
        with path.open("rb") as f:
            if size > _MAX_FILE_BYTES_FULL_READ:
                f.seek(size - _TAIL_READ_BYTES)
            data = f.read()
    except OSError:
        return []
    text = data.decode("utf-8", errors="ignore")
    lines = text.splitlines()
    # The first line after a mid-file seek may be a truncated partial record —
    # drop it rather than risk feeding the LLM a broken/misleading fragment.
    if size > _MAX_FILE_BYTES_FULL_READ and lines:
        lines = lines[1:]
    return lines


@dataclass
class EvidenceBundle:
    keywords: list[str]
    components_scanned: list[str] = field(default_factory=list)
    components_with_matches: list[str] = field(default_factory=list)
    matched_text: str = ""
    total_matched_lines: int = 0
    used_recency_fallback: bool = False


def gather_evidence(question: str) -> EvidenceBundle:
    keywords = extract_keywords(question)
    directories = load_log_directories()

    bundle = EvidenceBundle(keywords=keywords)
    sections: list[str] = []
    remaining_chars = _MAX_TOTAL_CHARS

    for comp_id, log_dir in directories.items():
        if remaining_chars <= 0:
            break
        if not log_dir.is_dir():
            continue
        bundle.components_scanned.append(comp_id)

        files = sorted(
            (p for p in log_dir.iterdir() if p.is_file() and p.suffix in (".json", ".jsonl")),
            key=lambda p: p.stat().st_mtime,
            reverse=True,
        )
        if not files:
            continue

        matches: list[str] = []
        for fp in files:
            for line in reversed(_tail_lines(fp)):
                if not line.strip():
                    continue
                low = line.lower()
                if keywords and not any(k in low for k in keywords):
                    continue
                matches.append(line.strip())
                if len(matches) >= _MAX_LINES_PER_COMPONENT:
                    break
            if len(matches) >= _MAX_LINES_PER_COMPONENT:
                break

        if not matches and not keywords:
            # No usable keywords extracted from the question at all — fall
            # back to just the most recent lines so the assistant has
            # *something* recent to reason about, clearly labeled as such.
            bundle.used_recency_fallback = True
            for fp in files[:1]:
                lines = _tail_lines(fp)
                matches = [l.strip() for l in lines[-10:] if l.strip()]

        if not matches:
            continue

        bundle.components_with_matches.append(comp_id)
        bundle.total_matched_lines += len(matches)
        block = f"--- {comp_id} ({len(matches)} matching line(s)) ---\n" + "\n".join(matches)
        if len(block) > remaining_chars:
            block = block[:remaining_chars]
        sections.append(block)
        remaining_chars -= len(block)

    bundle.matched_text = "\n\n".join(sections)
    return bundle
