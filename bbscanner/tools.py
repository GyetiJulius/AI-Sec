from __future__ import annotations

import csv
import json
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable, List, Optional


@dataclass
class CommandResult:
    command: List[str]
    returncode: int
    stdout: str
    stderr: str


class CommandRunner:
    def __init__(self, timeout: int):
        self.timeout = timeout

    def run(
        self,
        command: List[str],
        timeout: Optional[int] = None,
        check: bool = False,
    ) -> CommandResult:
        process = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=timeout or self.timeout,
            check=False,
        )
        result = CommandResult(
            command=command,
            returncode=process.returncode,
            stdout=process.stdout,
            stderr=process.stderr,
        )
        if check and result.returncode != 0:
            joined = " ".join(command)
            raise RuntimeError(f"Command failed ({result.returncode}): {joined}\n{result.stderr}")
        return result


def check_command_exists(command_path: str) -> bool:
    return Path(command_path).exists() or shutil.which(command_path) is not None


def write_text(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as file_obj:
        file_obj.write(content)


def append_lines(path: Path, lines: Iterable[str]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as file_obj:
        for line in lines:
            line = line.strip()
            if line:
                file_obj.write(line + "\n")


def jsonl_to_csv(json_path: Path, csv_path: Path) -> None:
    rows = []
    keys = set()
    if not json_path.exists():
        return

    with json_path.open("r", encoding="utf-8", errors="ignore") as file_obj:
        for line in file_obj:
            line = line.strip()
            if not line:
                continue
            try:
                row = json.loads(line)
                rows.append(row)
                keys.update(row.keys())
            except json.JSONDecodeError:
                continue

    if not rows:
        return

    fieldnames = sorted(keys)
    with csv_path.open("w", encoding="utf-8", newline="") as csv_obj:
        writer = csv.DictWriter(csv_obj, fieldnames=fieldnames)
        writer.writeheader()
        for row in rows:
            writer.writerow(row)
