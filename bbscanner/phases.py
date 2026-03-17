from __future__ import annotations

import concurrent.futures
import json
import logging
from collections import Counter
from pathlib import Path
from typing import Dict, Iterable, List, Set
from urllib.parse import parse_qs, urlparse

from bbscanner.config import ScannerConfig, TargetState
from bbscanner.io_utils import (
    dedupe_file,
    dedupe_jsonl_findings,
    is_in_scope_url,
    is_static_url,
    read_lines,
    save_state,
    write_lines,
)
from bbscanner.tools import CommandRunner, append_lines, check_command_exists, jsonl_to_csv, write_text


def check_dependencies(config: ScannerConfig, logger: logging.Logger) -> None:
    tool_candidates = {
        "subfinder": config.tools.subfinder,
        "assetfinder": config.tools.assetfinder,
        "httpx": config.tools.httpx,
        "waybackurls": config.tools.waybackurls,
        "gau": config.tools.gau,
        "katana": config.tools.katana,
        "dirsearch": config.tools.dirsearch,
        "nuclei": config.tools.nuclei,
        "whatweb": config.tools.whatweb,
        "wafw00f": config.tools.wafw00f,
    }

    required = {"httpx", "waybackurls", "gau", "katana"}
    if not config.skip_subfinder:
        required.add("subfinder")
    if not config.skip_dirsearch:
        required.add("dirsearch")
    if not config.skip_nuclei and not config.crawl_only:
        required.add("nuclei")

    missing_required = []
    missing_optional = []

    for key, binary in tool_candidates.items():
        if check_command_exists(binary):
            continue
        if key in required:
            missing_required.append(f"{key} ({binary})")
        else:
            missing_optional.append(f"{key} ({binary})")

    if missing_optional:
        logger.warning("Optional tools missing: %s", ", ".join(missing_optional))
    if missing_required:
        raise RuntimeError(f"Missing required tools: {', '.join(missing_required)}")


def run_subdomain_enumeration(
    config: ScannerConfig,
    state: TargetState,
    runner: CommandRunner,
    logger: logging.Logger,
) -> Path:
    output = state.output_path / "subdomains.txt"
    if state.is_done("subdomain_enum") and config.resume and output.exists():
        logger.info("Phase subdomain_enum already complete (resume), skipping")
        return output

    logger.info("[Phase 2] Subdomain enumeration: %s", state.domain)
    discovered: Set[str] = {state.domain}

    if not config.skip_subfinder:
        cmd = [config.tools.subfinder, "-silent", "-d", state.domain]
        result = runner.run(cmd)
        discovered.update([line.strip() for line in result.stdout.splitlines() if line.strip()])
        if result.returncode != 0:
            logger.warning("subfinder returned non-zero for %s", state.domain)

    if not config.disable_assetfinder and check_command_exists(config.tools.assetfinder):
        cmd = [config.tools.assetfinder, "--subs-only", state.domain]
        result = runner.run(cmd)
        discovered.update([line.strip() for line in result.stdout.splitlines() if line.strip()])

    write_lines(output, sorted(discovered), append=False)
    dedupe_file(output)

    state.in_scope_domains.update(discovered)
    state.mark_done("subdomain_enum")
    save_state(state)
    return output


def run_live_host_detection(
    config: ScannerConfig,
    state: TargetState,
    runner: CommandRunner,
    logger: logging.Logger,
) -> Path:
    input_file = state.output_path / "subdomains.txt"
    output = state.output_path / "alive_subdomains.txt"
    if state.is_done("alive_hosts") and config.resume and output.exists():
        logger.info("Phase alive_hosts already complete (resume), skipping")
        return output

    logger.info("[Phase 3] Live host detection")
    cmd = [
        config.tools.httpx,
        "-silent",
        "-follow-redirects",
        "-status-code",
        "-threads",
        str(config.threads),
        "-rate-limit",
        str(config.rate_limit),
        "-l",
        str(input_file),
    ]
    result = runner.run(cmd)
    if result.returncode != 0:
        logger.warning("httpx returned non-zero in alive host detection")

    alive = []
    for line in result.stdout.splitlines():
        text = line.strip()
        if not text:
            continue
        host = text.split(" ")[0].strip()
        alive.append(host)

    write_lines(output, alive, append=False)
    dedupe_file(output)

    state.mark_done("alive_hosts")
    save_state(state)
    return output


def _run_url_source(
    source: str,
    command: List[str],
    runner: CommandRunner,
    logger: logging.Logger,
) -> List[str]:
    try:
        result = runner.run(command)
    except Exception as exc:
        logger.warning("%s source failed: %s", source, exc)
        return []
    output_lines = [line.strip() for line in result.stdout.splitlines() if line.strip()]
    if result.returncode != 0 and not output_lines:
        logger.warning("%s returned non-zero", source)
    return output_lines


def _run_gau_for_host(
    host: str,
    config: ScannerConfig,
    runner: CommandRunner,
) -> List[str]:
    try:
        result = runner.run([config.tools.gau, host, "--threads", str(max(10, config.threads // 2))])
    except Exception:
        return []
    if result.returncode != 0:
        return []
    return [line.strip() for line in result.stdout.splitlines() if line.strip()]


def _run_wayback_for_host(
    host: str,
    config: ScannerConfig,
    runner: CommandRunner,
) -> List[str]:
    cmd = ["bash", "-lc", f"printf '%s\\n' '{host}' | {config.tools.waybackurls}"]
    try:
        result = runner.run(cmd)
    except Exception:
        return []
    if result.returncode != 0:
        return []
    return [line.strip() for line in result.stdout.splitlines() if line.strip()]


def run_url_collection(
    config: ScannerConfig,
    state: TargetState,
    runner: CommandRunner,
    logger: logging.Logger,
) -> Path:
    alive_hosts = state.output_path / "alive_subdomains.txt"
    output = state.output_path / "all_urls.txt"
    if state.is_done("url_collection") and config.resume and output.exists():
        logger.info("Phase url_collection already complete (resume), skipping")
        return output

    logger.info("[Phase 4] URL collection")
    hosts = list(read_lines(alive_hosts))
    seed_urls = config.seed_urls_by_domain.get(state.domain, [])
    if not hosts:
        write_lines(output, seed_urls, append=False)
        dedupe_file(output)
        return output

    host_file = state.output_path / "_hosts_tmp.txt"
    write_lines(host_file, hosts, append=False)

    commands = {
        "waybackurls": ["bash", "-lc", f"cat '{host_file}' | {config.tools.waybackurls}"],
        "katana": [
            config.tools.katana,
            "-silent",
            "-list",
            str(host_file),
            "-d",
            "3",
            "-concurrency",
            str(max(10, config.threads // 2)),
            "-rl",
            str(config.rate_limit),
        ],
    }

    all_urls: List[str] = list(seed_urls)
    with concurrent.futures.ThreadPoolExecutor(max_workers=3) as executor:
        futures = []
        futures.append(executor.submit(_run_url_source, "waybackurls", commands["waybackurls"], runner, logger))
        futures.append(executor.submit(_run_url_source, "katana", commands["katana"], runner, logger))

        for future in concurrent.futures.as_completed(futures):
            all_urls.extend(future.result())

    if not all_urls:
        wayback_urls = []
        with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, min(config.threads, 20))) as executor:
            futures = [executor.submit(_run_wayback_for_host, host, config, runner) for host in hosts]
            for future in concurrent.futures.as_completed(futures):
                wayback_urls.extend(future.result())
        all_urls.extend(wayback_urls)

    gau_urls = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, min(config.threads, 20))) as executor:
        futures = [executor.submit(_run_gau_for_host, host, config, runner) for host in hosts]
        for future in concurrent.futures.as_completed(futures):
            gau_urls.extend(future.result())
    all_urls.extend(gau_urls)

    write_lines(output, all_urls, append=False)
    dedupe_file(output)

    try:
        host_file.unlink(missing_ok=True)
    except Exception:
        pass

    state.mark_done("url_collection")
    save_state(state)
    return output


def run_directory_discovery(
    config: ScannerConfig,
    state: TargetState,
    runner: CommandRunner,
    logger: logging.Logger,
) -> Path:
    alive_hosts = state.output_path / "alive_subdomains.txt"
    dir_output = state.output_path / "dirsearch_urls.txt"
    if config.skip_dirsearch:
        write_lines(dir_output, [], append=False)
        state.mark_done("dir_discovery")
        save_state(state)
        return dir_output

    if state.is_done("dir_discovery") and config.resume and dir_output.exists():
        logger.info("Phase dir_discovery already complete (resume), skipping")
        return dir_output

    logger.info("[Phase 5] Directory discovery")

    paths = []

    def worker(host: str) -> List[str]:
        host_dir = state.output_path / "dirsearch"
        host_dir.mkdir(parents=True, exist_ok=True)
        report_file = host_dir / f"{host.replace('://', '_').replace('/', '_')}.txt"
        cmd = [
            config.tools.dirsearch,
            "-u",
            host,
            "--simple-report",
            str(report_file),
            "--timeout",
            "8",
            "-q",
        ]
        runner.run(cmd, timeout=max(300, config.timeout * 3))
        collected = []
        for line in read_lines(report_file):
            parts = line.split()
            for part in parts:
                if part.startswith("http://") or part.startswith("https://"):
                    collected.append(part)
        return collected

    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, min(config.threads, 20))) as executor:
        futures = [executor.submit(worker, host) for host in read_lines(alive_hosts)]
        for future in concurrent.futures.as_completed(futures):
            paths.extend(future.result())

    write_lines(dir_output, paths, append=False)
    dedupe_file(dir_output)

    all_urls = state.output_path / "all_urls.txt"
    append_lines(all_urls, read_lines(dir_output))
    dedupe_file(all_urls)

    state.mark_done("dir_discovery")
    save_state(state)
    return dir_output


def run_url_filtering(
    config: ScannerConfig,
    state: TargetState,
    logger: logging.Logger,
) -> Path:
    input_file = state.output_path / "all_urls.txt"
    output = state.output_path / "filtered_urls.txt"
    if state.is_done("url_filtering") and config.resume and output.exists():
        logger.info("Phase url_filtering already complete (resume), skipping")
        return output

    logger.info("[Phase 6] URL filtering")
    filtered = []
    for url in read_lines(input_file):
        if not is_in_scope_url(url, state.in_scope_domains | {state.domain}):
            continue
        if is_static_url(url):
            continue
        filtered.append(url)

    write_lines(output, filtered, append=False)
    dedupe_file(output)

    state.mark_done("url_filtering")
    save_state(state)
    return output


def run_param_extraction(
    config: ScannerConfig,
    state: TargetState,
    logger: logging.Logger,
) -> Path:
    input_file = state.output_path / "filtered_urls.txt"
    output = state.output_path / "params.txt"
    if state.is_done("param_extraction") and config.resume and output.exists():
        logger.info("Phase param_extraction already complete (resume), skipping")
        return output

    logger.info("[Phase 7] Parameter extraction")
    param_urls = []
    for url in read_lines(input_file):
        parsed = urlparse(url)
        if parsed.query and parse_qs(parsed.query):
            param_urls.append(url)

    write_lines(output, param_urls, append=False)
    dedupe_file(output)

    state.mark_done("param_extraction")
    save_state(state)
    return output


def run_alive_param_verification(
    config: ScannerConfig,
    state: TargetState,
    runner: CommandRunner,
    logger: logging.Logger,
) -> Path:
    input_file = state.output_path / "params.txt"
    output = state.output_path / "alive_params.txt"
    if state.is_done("alive_params") and config.resume and output.exists():
        logger.info("Phase alive_params already complete (resume), skipping")
        return output

    logger.info("[Phase 8] Alive parameter URL verification")
    cmd = [
        config.tools.httpx,
        "-silent",
        "-follow-redirects",
        "-threads",
        str(config.threads),
        "-rate-limit",
        str(config.rate_limit),
        "-l",
        str(input_file),
    ]
    result = runner.run(cmd)

    write_lines(output, [line.strip() for line in result.stdout.splitlines() if line.strip()], append=False)
    dedupe_file(output)

    state.mark_done("alive_params")
    save_state(state)
    return output


def run_nuclei_scan(
    config: ScannerConfig,
    state: TargetState,
    runner: CommandRunner,
    logger: logging.Logger,
    run_vuln_scan: bool = True,
    severity_filter: str = "low,medium,high,critical",
    input_file_override: Path | None = None,
    output_prefix: str = "findings",
    mark_phase_done: bool = True,
) -> dict:
    input_file = input_file_override or (state.output_path / "alive_params.txt")
    output_json = state.output_path / f"{output_prefix}.json"
    output_txt = state.output_path / f"{output_prefix}.txt"
    output_csv = state.output_path / f"{output_prefix}.csv"
    output_scored = state.output_path / f"{output_prefix}_scored.json"
    output_ranked = state.output_path / f"{output_prefix}_ranked.csv"

    if config.crawl_only or config.skip_nuclei or not run_vuln_scan:
        logger.info("Nuclei phase skipped by flags")
        return {
            "json": str(output_json),
            "txt": str(output_txt),
            "csv": str(output_csv),
            "scored_json": str(output_scored),
            "ranked_csv": str(output_ranked),
            "count": 0,
        }

    targets = list(read_lines(input_file))
    if not targets:
        logger.info("Nuclei phase skipped: no alive parameter URLs to scan")
        write_lines(output_json, [], append=False)
        write_lines(output_txt, [], append=False)
        write_lines(output_csv, [], append=False)
        write_lines(output_scored, [], append=False)
        write_lines(output_ranked, [], append=False)
        return {
            "json": str(output_json),
            "txt": str(output_txt),
            "csv": str(output_csv),
            "scored_json": str(output_scored),
            "ranked_csv": str(output_ranked),
            "count": 0,
            "severity": {},
            "confidence": {"avg": 0.0, "max": 0.0, "high_confidence": 0},
        }

    if mark_phase_done and state.is_done("nuclei_scan") and config.resume and output_json.exists():
        logger.info("Phase nuclei_scan already complete (resume), skipping")
        summary = summarize_findings(output_json)
        confidence_summary = score_findings(
            output_json,
            output_scored,
            output_ranked,
            high_confidence_threshold=config.confidence_threshold,
        )
        return {
            "json": str(output_json),
            "txt": str(output_txt),
            "csv": str(output_csv),
            "scored_json": str(output_scored),
            "ranked_csv": str(output_ranked),
            "count": summary["total"],
            "severity": summary["severity"],
            "confidence": confidence_summary,
        }

    logger.info("[Phase 9] Nuclei vulnerability scanning")
    cmd = [
        config.tools.nuclei,
        "-l",
        str(input_file),
        "-severity",
        severity_filter,
        "-c",
        str(max(5, min(100, config.threads))),
        "-rl",
        str(config.rate_limit),
        "-jsonl",
        "-o",
        str(output_json),
    ]
    result = runner.run(cmd, timeout=max(config.timeout * 10, 1200))
    if result.returncode != 0:
        logger.warning("nuclei returned non-zero; partial results may still be present")

    output_txt_content = result.stdout.strip()
    write_text(output_txt, output_txt_content)
    jsonl_to_csv(output_json, output_csv)

    summary = summarize_findings(output_json)
    confidence_summary = score_findings(
        output_json,
        output_scored,
        output_ranked,
        high_confidence_threshold=config.confidence_threshold,
    )

    if mark_phase_done:
        state.mark_done("nuclei_scan")
        save_state(state)
    return {
        "json": str(output_json),
        "txt": str(output_txt),
        "csv": str(output_csv),
        "scored_json": str(output_scored),
        "ranked_csv": str(output_ranked),
        "count": summary["total"],
        "severity": summary["severity"],
        "confidence": confidence_summary,
    }


def summarize_findings(json_path: Path) -> dict:
    severity_counter = Counter()
    total = 0
    if not json_path.exists():
        return {"total": 0, "severity": {}}

    with json_path.open("r", encoding="utf-8", errors="ignore") as file_obj:
        for line in file_obj:
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                continue
            total += 1
            info = obj.get("info", {})
            severity = (info.get("severity") or "unknown").lower()
            severity_counter[severity] += 1

    return {"total": total, "severity": dict(severity_counter)}


def score_findings(
    input_json: Path,
    scored_json: Path,
    ranked_csv: Path,
    high_confidence_threshold: float = 0.75,
) -> Dict[str, float | int]:
    if not input_json.exists():
        write_lines(scored_json, [], append=False)
        write_lines(ranked_csv, [], append=False)
        return {"avg": 0.0, "max": 0.0, "high_confidence": 0}

    scored_rows = []
    with input_json.open("r", encoding="utf-8", errors="ignore") as file_obj:
        for line in file_obj:
            line = line.strip()
            if not line:
                continue
            try:
                finding = json.loads(line)
            except json.JSONDecodeError:
                continue

            info = finding.get("info", {}) if isinstance(finding, dict) else {}
            severity = (info.get("severity") or "unknown").lower()
            tags = info.get("tags") or ""
            if isinstance(tags, list):
                tag_blob = ",".join(str(tag) for tag in tags)
            else:
                tag_blob = str(tags)

            base = {
                "critical": 0.95,
                "high": 0.85,
                "medium": 0.7,
                "low": 0.5,
                "info": 0.35,
            }.get(severity, 0.3)

            bonus = 0.0
            penalty = 0.0

            if finding.get("matcher-status") is True:
                bonus += 0.1
            if finding.get("extracted-results"):
                bonus += 0.08
            if "rce" in tag_blob or "sqli" in tag_blob or "xss" in tag_blob:
                bonus += 0.07
            if "tech" in tag_blob or "fingerprint" in tag_blob:
                penalty += 0.07

            confidence = max(0.0, min(1.0, base + bonus - penalty))
            finding["confidence"] = round(confidence, 3)
            scored_rows.append(finding)

    scored_rows.sort(key=lambda row: row.get("confidence", 0.0), reverse=True)

    scored_json.parent.mkdir(parents=True, exist_ok=True)
    with scored_json.open("w", encoding="utf-8") as out_json:
        for row in scored_rows:
            out_json.write(json.dumps(row) + "\n")

    ranked_csv.parent.mkdir(parents=True, exist_ok=True)
    with ranked_csv.open("w", encoding="utf-8") as out_csv:
        out_csv.write("confidence,severity,template-id,matched-at,name\n")
        for row in scored_rows:
            info = row.get("info", {}) if isinstance(row, dict) else {}
            values = [
                str(row.get("confidence", 0.0)),
                str(info.get("severity", "")),
                str(row.get("template-id", "")),
                str(row.get("matched-at", row.get("host", ""))),
                str(info.get("name", "")).replace(",", " "),
            ]
            out_csv.write(",".join(values) + "\n")

    if not scored_rows:
        return {"avg": 0.0, "max": 0.0, "high_confidence": 0}

    scores = [float(row.get("confidence", 0.0)) for row in scored_rows]
    high_confidence = sum(1 for value in scores if value >= high_confidence_threshold)
    return {
        "avg": round(sum(scores) / len(scores), 3),
        "max": round(max(scores), 3),
        "high_confidence": high_confidence,
    }


def _extract_params_from_urls(urls: Iterable[str]) -> List[str]:
    result = []
    for url in urls:
        parsed = urlparse(url)
        if parsed.query and parse_qs(parsed.query):
            result.append(url)
    return result


def _verify_alive_urls(
    config: ScannerConfig,
    runner: CommandRunner,
    urls: List[str],
    input_path: Path,
    output_path: Path,
) -> List[str]:
    write_lines(input_path, urls, append=False)
    if not urls:
        write_lines(output_path, [], append=False)
        return []

    cmd = [
        config.tools.httpx,
        "-silent",
        "-follow-redirects",
        "-threads",
        str(config.threads),
        "-rate-limit",
        str(config.rate_limit),
        "-l",
        str(input_path),
    ]
    result = runner.run(cmd)
    alive = [line.strip() for line in result.stdout.splitlines() if line.strip()]
    write_lines(output_path, alive, append=False)
    dedupe_file(output_path)
    return alive


def run_iterative_rescans(
    config: ScannerConfig,
    state: TargetState,
    runner: CommandRunner,
    logger: logging.Logger,
    severity_filter: str,
) -> Dict[str, int]:
    if config.iterations <= 0:
        return {"iterations_run": 0, "new_urls": 0, "new_params": 0, "new_findings": 0}

    prev_filtered = set(read_lines(state.output_path / "filtered_urls.txt"))
    prev_findings_count = summarize_findings(state.output_path / "findings.json").get("total", 0)
    total_new_urls = 0
    total_new_params = 0
    original_resume = config.resume
    config.resume = False

    try:
        for index in range(1, config.iterations + 1):
            logger.info("[Iterative] Cycle %s/%s", index, config.iterations)

            run_url_collection(config, state, runner, logger)
            run_directory_discovery(config, state, runner, logger)
            run_url_filtering(config, state, logger)

            filtered_now = set(read_lines(state.output_path / "filtered_urls.txt"))
            new_urls = sorted(filtered_now - prev_filtered)
            cycle_new_urls_file = state.output_path / f"new_urls_cycle_{index}.txt"
            write_lines(cycle_new_urls_file, new_urls, append=False)
            total_new_urls += len(new_urls)

            if len(new_urls) < config.min_new_urls:
                logger.info("[Iterative] Cycle %s skipped (new URLs below threshold: %s)", index, len(new_urls))
                prev_filtered = filtered_now
                continue

            existing_params = set(read_lines(state.output_path / "alive_params.txt"))
            new_params = sorted(set(_extract_params_from_urls(new_urls)) - existing_params)
            total_new_params += len(new_params)

            new_params_file = state.output_path / f"new_params_cycle_{index}.txt"
            new_alive_params_file = state.output_path / f"new_alive_params_cycle_{index}.txt"
            alive_new_params = _verify_alive_urls(config, runner, new_params, new_params_file, new_alive_params_file)

            if not alive_new_params:
                logger.info("[Iterative] Cycle %s found no new alive parameter URLs", index)
                prev_filtered = filtered_now
                continue

            cycle_prefix = f"findings_cycle_{index}"
            cycle_findings = run_nuclei_scan(
                config,
                state,
                runner,
                logger,
                run_vuln_scan=True,
                severity_filter=severity_filter,
                input_file_override=new_alive_params_file,
                output_prefix=cycle_prefix,
                mark_phase_done=False,
            )

            append_lines(state.output_path / "alive_params.txt", alive_new_params)
            dedupe_file(state.output_path / "alive_params.txt")

            if (state.output_path / f"{cycle_prefix}.json").exists():
                append_lines(state.output_path / "findings.json", read_lines(state.output_path / f"{cycle_prefix}.json"))
                dedupe_jsonl_findings(state.output_path / "findings.json")
                jsonl_to_csv(state.output_path / "findings.json", state.output_path / "findings.csv")
                score_findings(
                    state.output_path / "findings.json",
                    state.output_path / "findings_scored.json",
                    state.output_path / "findings_ranked.csv",
                    high_confidence_threshold=config.confidence_threshold,
                )

            logger.info(
                "[Iterative] Cycle %s complete | new_urls=%s | new_alive_params=%s | new_findings=%s",
                index,
                len(new_urls),
                len(alive_new_params),
                cycle_findings.get("count", 0),
            )
            prev_filtered = filtered_now
    finally:
        config.resume = original_resume

    final_count = summarize_findings(state.output_path / "findings.json").get("total", 0)
    return {
        "iterations_run": config.iterations,
        "new_urls": total_new_urls,
        "new_params": total_new_params,
        "new_findings": max(0, final_count - prev_findings_count),
    }


def send_notification(webhook_url: str, payload: dict, logger: logging.Logger) -> None:
    if not webhook_url:
        return

    try:
        from urllib import request

        body = json.dumps(payload).encode("utf-8")
        req = request.Request(
            webhook_url,
            data=body,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with request.urlopen(req, timeout=10) as response:
            logger.info("Notification sent (status=%s)", response.status)
    except Exception as exc:
        logger.warning("Failed to send notification: %s", exc)
