from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Set


DEFAULT_OUTPUT_DIR = "output"


@dataclass
class ToolPaths:
    subfinder: str = "subfinder"
    assetfinder: str = "assetfinder"
    httpx: str = "httpx"
    waybackurls: str = "waybackurls"
    gau: str = "gau"
    katana: str = "katana"
    dirsearch: str = "dirsearch"
    nuclei: str = "nuclei"
    whatweb: str = "whatweb"
    wafw00f: str = "wafw00f"


@dataclass
class ScannerConfig:
    domains: List[str]
    seed_urls_by_domain: Dict[str, List[str]] = field(default_factory=dict)
    output_dir: Path = Path(DEFAULT_OUTPUT_DIR)
    threads: int = 50
    rate_limit: int = 100
    timeout: int = 180
    resume: bool = False
    crawl_only: bool = False
    skip_subfinder: bool = False
    disable_assetfinder: bool = False
    skip_dirsearch: bool = False
    skip_nuclei: bool = False
    skip_safe_checks: bool = False
    notify_webhook: Optional[str] = None
    autonomous: bool = True
    use_web_intel: bool = True
    llm_provider: str = "auto"
    llm_model: Optional[str] = None
    llm_temperature: float = 0.1
    autonomy_cycles: int = 2
    iterations: int = 0
    min_new_urls: int = 5
    confidence_threshold: float = 0.35
    tools: ToolPaths = field(default_factory=ToolPaths)


@dataclass
class TargetState:
    domain: str
    output_path: Path
    phase_status: Dict[str, bool] = field(default_factory=dict)
    in_scope_domains: Set[str] = field(default_factory=set)

    @property
    def state_file(self) -> Path:
        return self.output_path / "state.json"

    def mark_done(self, phase: str) -> None:
        self.phase_status[phase] = True

    def is_done(self, phase: str) -> bool:
        return self.phase_status.get(phase, False)
