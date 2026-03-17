from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Iterable, Iterator, Set
from urllib.parse import urlparse

from bbscanner.config import TargetState

STATIC_EXTENSIONS = {
    ".css",
    ".js",
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".svg",
    ".webp",
    ".woff",
    ".woff2",
    ".ttf",
    ".ico",
    ".map",
    ".pdf",
    ".mp4",
    ".mp3",
    ".avi",
    ".mkv",
    ".zip",
    ".rar",
    ".7z",
}


def ensure_dir(path: Path) -> None:
    path.mkdir(parents=True, exist_ok=True)


def safe_target_name(domain: str) -> str:
    return domain.replace("https://", "").replace("http://", "").strip().rstrip("/")


def read_lines(path: Path) -> Iterator[str]:
    if not path.exists():
        return iter(())
    with path.open("r", encoding="utf-8", errors="ignore") as file_obj:
        for line in file_obj:
            line = line.strip()
            if line:
                yield line


def write_lines(path: Path, lines: Iterable[str], append: bool = False) -> None:
    mode = "a" if append else "w"
    ensure_dir(path.parent)
    with path.open(mode, encoding="utf-8") as file_obj:
        for line in lines:
            value = line.strip()
            if value:
                file_obj.write(value + "\n")


def dedupe_file(input_path: Path, output_path: Path | None = None) -> Path:
    if output_path is None:
        output_path = input_path

    seen: Set[str] = set()
    ordered = []
    for line in read_lines(input_path):
        if line not in seen:
            seen.add(line)
            ordered.append(line)

    write_lines(output_path, ordered, append=False)
    return output_path


def dedupe_jsonl_findings(path: Path) -> Path:
    """Deduplicate a nuclei JSONL findings file by (template-id, matched-at) key.

    Plain line-level dedup fails for nuclei output because each line includes a
    timestamp, making every re-scan of the same target produce unique lines even
    for identical findings. This function keys on the logical identity of a finding
    instead, keeping the first occurrence of each (template-id, matched-at) pair.
    Non-JSON lines are kept as-is to avoid silently dropping partial output.
    """
    seen: Set[tuple] = set()
    kept = []
    for line in read_lines(path):
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            kept.append(line)
            continue
        key = (
            str(obj.get("template-id", "")),
            str(obj.get("matched-at", obj.get("host", ""))),
        )
        if key not in seen:
            seen.add(key)
            kept.append(line)
    write_lines(path, kept, append=False)
    return path


def normalize_domain(domain: str) -> str:
    raw = domain.strip().lower()
    if not raw:
        return ""

    candidate = raw
    if not re.match(r"^[a-z][a-z0-9+.-]*://", raw):
        candidate = f"//{raw}"

    parsed = urlparse(candidate)
    host = (parsed.hostname or "").strip().lower()
    if not host:
        host = raw.split("/")[0].split("?")[0].split("#")[0].strip().lower()

    host = host.strip(". ")
    host = host.replace(":443", "").replace(":80", "")
    if re.fullmatch(r"[a-z0-9.-]+", host) is None:
        return ""
    return host


def is_in_scope_url(url: str, scope_domains: Set[str]) -> bool:
    try:
        parsed = urlparse(url)
    except Exception:
        return False
    hostname = (parsed.hostname or "").lower()
    if not hostname:
        return False
    return any(hostname == domain or hostname.endswith(f".{domain}") for domain in scope_domains)


def is_static_url(url: str) -> bool:
    parsed = urlparse(url)
    path = parsed.path.lower()
    return any(path.endswith(ext) for ext in STATIC_EXTENSIONS)


def save_state(state: TargetState) -> None:
    payload = {
        "domain": state.domain,
        "phase_status": state.phase_status,
        "in_scope_domains": sorted(state.in_scope_domains),
    }
    with state.state_file.open("w", encoding="utf-8") as file_obj:
        json.dump(payload, file_obj, indent=2)


def load_state(state: TargetState) -> TargetState:
    if not state.state_file.exists():
        return state
    with state.state_file.open("r", encoding="utf-8") as file_obj:
        payload = json.load(file_obj)
    state.phase_status = payload.get("phase_status", {})
    state.in_scope_domains = set(payload.get("in_scope_domains", [state.domain]))
    return state
