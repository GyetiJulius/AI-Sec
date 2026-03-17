from __future__ import annotations

import json
from collections import Counter
from pathlib import Path
from typing import Dict, List
from urllib.parse import parse_qs, urlparse

from bbscanner.config import TargetState
from bbscanner.io_utils import read_lines


def _classify_url(url: str) -> List[str]:
    parsed = urlparse(url)
    path = (parsed.path or "").lower()
    query = parse_qs(parsed.query or "")

    labels: List[str] = []

    if any(token in path for token in ["/api", "/graphql", "/v1", "/v2"]):
        labels.append("api")
    if any(token in path for token in ["login", "signin", "auth", "oauth", "token", "session"]):
        labels.append("auth")
    if any(token in path for token in ["admin", "dashboard", "manage", "config", "settings"]):
        labels.append("admin")
    if any(token in path for token in ["upload", "import", "file", "attachment", "avatar"]):
        labels.append("upload")
    if any(token in path for token in ["search", "query", "filter"]):
        labels.append("search")
    if any(token in path for token in ["redirect", "callback", "return", "next", "continue", "url="]):
        labels.append("redirect")

    risky_params = {"id", "user", "uid", "token", "redirect", "url", "next", "file", "path", "q", "search"}
    if query:
        labels.append("parameterized")
        if any((key or "").lower() in risky_params for key in query.keys()):
            labels.append("high_risk_param")

    if not labels:
        labels.append("generic")

    return sorted(set(labels))


def build_endpoint_intelligence(target_state: TargetState) -> Dict:
    filtered_urls = list(read_lines(target_state.output_path / "filtered_urls.txt"))
    alive_params = list(read_lines(target_state.output_path / "alive_params.txt"))

    url_labels: Dict[str, List[str]] = {}
    counter: Counter = Counter()

    for url in filtered_urls:
        labels = _classify_url(url)
        url_labels[url] = labels
        counter.update(labels)

    high_value_urls: List[str] = []
    for url in filtered_urls:
        labels = set(url_labels.get(url, []))
        score = 0
        if "api" in labels:
            score += 2
        if "auth" in labels or "admin" in labels:
            score += 2
        if "high_risk_param" in labels:
            score += 2
        if "upload" in labels or "redirect" in labels:
            score += 1
        if "parameterized" in labels:
            score += 1
        if score >= 4:
            high_value_urls.append(url)

    prioritized = sorted(high_value_urls)[:120]

    recommendations: List[str] = []
    if counter.get("auth", 0) > 0:
        recommendations.append("Increase auth/session flow coverage and test token/session handling endpoints")
    if counter.get("admin", 0) > 0:
        recommendations.append("Prioritize access-control and privilege checks for admin-like paths")
    if counter.get("upload", 0) > 0:
        recommendations.append("Run focused upload/file handling checks for file extension and content validation")
    if counter.get("redirect", 0) > 0:
        recommendations.append("Run targeted open-redirect and callback parameter validation checks")
    if len(alive_params) == 0:
        recommendations.append("No alive parameterized endpoints; prioritize deeper crawl and archive sources")

    payload = {
        "target": target_state.domain,
        "summary": {
            "filtered_urls": len(filtered_urls),
            "alive_params": len(alive_params),
            "high_value_candidates": len(high_value_urls),
        },
        "category_counts": dict(counter),
        "high_value_urls": prioritized,
        "recommended_focus": recommendations,
    }

    out_file: Path = target_state.output_path / "endpoint_intel.json"
    out_file.parent.mkdir(parents=True, exist_ok=True)
    with out_file.open("w", encoding="utf-8") as file_obj:
        json.dump(payload, file_obj, indent=2)

    return payload
