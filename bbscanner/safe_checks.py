from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Dict, List
from urllib.parse import parse_qs, urlencode, urlparse, urlunparse
from urllib.request import Request, urlopen

from bbscanner.config import ScannerConfig, TargetState
from bbscanner.io_utils import read_lines, write_lines
from bbscanner.tools import CommandRunner, check_command_exists


def _request(url: str, timeout: int = 8, headers: dict | None = None):
    req = Request(url, headers=headers or {})
    with urlopen(req, timeout=timeout) as response:
        body = response.read(2048)
        return {
            "status": response.status,
            "headers": dict(response.headers.items()),
            "body_preview": body.decode("utf-8", errors="ignore"),
            "url": response.geturl(),
        }


def _check_security_headers(host_url: str) -> dict:
    try:
        result = _request(host_url)
    except Exception as exc:
        return {"type": "headers", "target": host_url, "error": str(exc), "confidence": 0.3}

    headers = {k.lower(): v for k, v in result.get("headers", {}).items()}
    missing = []
    expected = [
        "content-security-policy",
        "x-frame-options",
        "x-content-type-options",
        "strict-transport-security",
        "referrer-policy",
    ]
    for item in expected:
        if item not in headers:
            missing.append(item)

    return {
        "type": "headers",
        "target": host_url,
        "status": result.get("status"),
        "missing": missing,
        "confidence": 0.6 if missing else 0.2,
        "severity": "medium" if missing else "info",
    }


def _check_cors_misconfig(host_url: str) -> dict:
    try:
        result = _request(host_url, headers={"Origin": "https://evil.example"})
    except Exception as exc:
        return {"type": "cors", "target": host_url, "error": str(exc), "confidence": 0.3}

    headers = {k.lower(): v for k, v in result.get("headers", {}).items()}
    acao = headers.get("access-control-allow-origin", "")
    acac = headers.get("access-control-allow-credentials", "")

    # Only flag as high when the server reflects the attacker-controlled origin back
    # AND allows credentials — that is the exploitable case. A wildcard ACAO (*) paired
    # with ACAC: true is browser-rejected and not exploitable, so it is medium at most.
    reflected = acao == "https://evil.example" and str(acac).lower() == "true"
    wildcard_acao = acao == "*"
    severity = "high" if reflected else ("medium" if wildcard_acao else "info")
    confidence = 0.8 if reflected else (0.4 if wildcard_acao else 0.2)
    risk = "origin-reflection-cors-misconfiguration" if reflected else ("wildcard-cors" if wildcard_acao else "none")
    return {
        "type": "cors",
        "target": host_url,
        "allow_origin": acao,
        "allow_credentials": acac,
        "confidence": confidence,
        "severity": severity,
        "risk": risk,
    }


def _mutate_url_param(url: str, key: str, new_value: str) -> str:
    parsed = urlparse(url)
    params = parse_qs(parsed.query, keep_blank_values=True)
    params[key] = [new_value]
    query = urlencode(params, doseq=True)
    return urlunparse((parsed.scheme, parsed.netloc, parsed.path, parsed.params, query, parsed.fragment))


def _check_open_redirect_pattern(url: str) -> dict | None:
    parsed = urlparse(url)
    params = parse_qs(parsed.query, keep_blank_values=True)
    if not params:
        return None

    redirect_keys = {"next", "redirect", "url", "return", "return_url", "callback", "continue"}
    candidates = [key for key in params.keys() if key.lower() in redirect_keys]
    if not candidates:
        return None

    for key in candidates:
        test_url = _mutate_url_param(url, key, "https://example.org/")
        try:
            result = _request(test_url)
        except Exception:
            continue

        final_url = result.get("url", "")
        if "example.org" in final_url:
            return {
                "type": "open_redirect_pattern",
                "target": url,
                "test_url": test_url,
                "final_url": final_url,
                "severity": "medium",
                "confidence": 0.75,
                "risk": "possible-open-redirect",
            }

    return {
        "type": "open_redirect_pattern",
        "target": url,
        "severity": "info",
        "confidence": 0.25,
        "risk": "none-detected",
    }


def _run_external_tooling(
    config: ScannerConfig,
    state: TargetState,
    runner: CommandRunner,
    logger: logging.Logger,
) -> dict:
    hosts = list(read_lines(state.output_path / "alive_subdomains.txt"))
    tech_path = state.output_path / "tech_fingerprint.txt"
    waf_path = state.output_path / "waf_detection.txt"

    tech_lines: List[str] = []
    waf_lines: List[str] = []

    if check_command_exists(config.tools.whatweb):
        for host in hosts:
            result = runner.run([config.tools.whatweb, host], timeout=max(config.timeout, 60))
            line = result.stdout.strip() or result.stderr.strip()
            if line:
                tech_lines.append(f"[{host}] {line}")
    else:
        logger.info("whatweb not found, skipping tech fingerprinting")

    if check_command_exists(config.tools.wafw00f):
        for host in hosts:
            result = runner.run([config.tools.wafw00f, host], timeout=max(config.timeout, 60))
            line = result.stdout.strip() or result.stderr.strip()
            if line:
                waf_lines.append(f"[{host}] {line}")
    else:
        logger.info("wafw00f not found, skipping WAF detection")

    write_lines(tech_path, tech_lines, append=False)
    write_lines(waf_path, waf_lines, append=False)

    return {
        "tech_fingerprint": str(tech_path),
        "waf_detection": str(waf_path),
        "tech_lines": len(tech_lines),
        "waf_lines": len(waf_lines),
    }


def run_safe_checks_and_fingerprinting(
    config: ScannerConfig,
    state: TargetState,
    runner: CommandRunner,
    logger: logging.Logger,
) -> dict:
    if config.skip_safe_checks:
        return {"enabled": False, "count": 0}

    findings = []

    for host in read_lines(state.output_path / "alive_subdomains.txt"):
        findings.append(_check_security_headers(host))
        findings.append(_check_cors_misconfig(host))

    for param_url in read_lines(state.output_path / "alive_params.txt"):
        finding = _check_open_redirect_pattern(param_url)
        if finding:
            findings.append(finding)

    findings_path = state.output_path / "safe_checks.jsonl"
    summary_path = state.output_path / "safe_checks_summary.json"

    findings_path.parent.mkdir(parents=True, exist_ok=True)
    with findings_path.open("w", encoding="utf-8") as file_obj:
        for item in findings:
            file_obj.write(json.dumps(item) + "\n")

    severity = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0, "unknown": 0}
    for item in findings:
        sev = str(item.get("severity", "unknown")).lower()
        severity[sev if sev in severity else "unknown"] += 1

    external = _run_external_tooling(config, state, runner, logger)
    summary = {
        "enabled": True,
        "count": len(findings),
        "severity": severity,
        "files": {
            "safe_checks": str(findings_path),
            "summary": str(summary_path),
            "tech_fingerprint": external["tech_fingerprint"],
            "waf_detection": external["waf_detection"],
        },
    }

    with summary_path.open("w", encoding="utf-8") as file_obj:
        json.dump(summary, file_obj, indent=2)

    return summary
