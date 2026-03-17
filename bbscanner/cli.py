from __future__ import annotations

import argparse
import json
import os
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Set
from urllib.parse import urlparse

from dotenv import load_dotenv

from bbscanner.config import ScannerConfig, TargetState, ToolPaths
from bbscanner.graph import build_scan_graph
from bbscanner.io_utils import ensure_dir, load_state, normalize_domain, read_lines, safe_target_name
from bbscanner.logging_utils import setup_logger
from bbscanner.phases import check_dependencies, send_notification
from bbscanner.tools import CommandRunner


def parse_args() -> argparse.Namespace:
    load_dotenv()

    parser = argparse.ArgumentParser(
        prog="scanner.py",
        description="High-performance bug bounty recon and vulnerability scanner",
    )
    parser.add_argument("domain", nargs="?", help="Single target domain")
    parser.add_argument("-l", "--list", help="File containing target domains")
    parser.add_argument("-o", "--output", default=os.getenv("DEFAULT_OUTPUT_DIR", "output"), help="Output directory")
    parser.add_argument("--threads", type=int, default=int(os.getenv("DEFAULT_THREADS", "50")), help="Thread count")
    parser.add_argument("--rate-limit", type=int, default=int(os.getenv("DEFAULT_RATE_LIMIT", "100")), help="Rate limit for supported tools")
    parser.add_argument("--timeout", type=int, default=180, help="Command timeout in seconds")
    parser.add_argument("--resume", action="store_true", help="Resume from previous state")
    parser.add_argument("--skip-subfinder", action="store_true", help="Skip subfinder enumeration")
    parser.add_argument("--disable-assetfinder", action="store_true", help="Disable assetfinder usage")
    parser.add_argument("--skip-dirsearch", action="store_true", help="Skip directory discovery")
    parser.add_argument("--skip-nuclei", action="store_true", help="Skip nuclei vulnerability scanning")
    parser.add_argument("--skip-safe-checks", action="store_true", help="Skip safe active checks and external fingerprint tooling")
    parser.add_argument("--crawl-only", action="store_true", help="Run only recon + crawl + filtering stages")
    parser.add_argument("--notify-webhook", help="Optional webhook URL for completion notifications")
    parser.add_argument("--workers", type=int, default=int(os.getenv("DEFAULT_WORKERS", "4")), help="Parallel domains to process at once")
    parser.add_argument("--verbose", action="store_true", help="Enable debug logging")
    parser.add_argument("--disable-autonomy", action="store_true", help="Disable autonomous AI strategy planning")
    parser.add_argument("--disable-web-intel", action="store_true", help="Disable Tavily web search intelligence")
    parser.add_argument(
        "--llm-provider",
        default="auto",
        choices=["auto", "groq", "cerebras"],
        help="LLM provider for autonomous planning",
    )
    parser.add_argument("--llm-model", default=None, help="Override default model name for selected provider")
    parser.add_argument("--llm-temperature", type=float, default=0.1, help="LLM temperature for planning")
    parser.add_argument("--autonomy-cycles", type=int, default=2, help="Max autonomous re-planning cycles")
    parser.add_argument("--iterations", type=int, default=int(os.getenv("DEFAULT_ITERATIONS", "0")), help="Autonomous iterative differential rescan cycles")
    parser.add_argument("--min-new-urls", type=int, default=5, help="Minimum newly discovered URLs to trigger a cycle")
    parser.add_argument("--confidence-threshold", type=float, default=float(os.getenv("DEFAULT_CONFIDENCE_THRESHOLD", "0.35")), help="Confidence threshold used for ranking context")

    parser.add_argument("--subfinder-path", default="subfinder", help="Path to subfinder binary")
    parser.add_argument("--assetfinder-path", default="assetfinder", help="Path to assetfinder binary")
    parser.add_argument("--httpx-path", default="httpx", help="Path to httpx binary")
    parser.add_argument("--waybackurls-path", default="waybackurls", help="Path to waybackurls binary")
    parser.add_argument("--gau-path", default="gau", help="Path to gau binary")
    parser.add_argument("--katana-path", default="katana", help="Path to katana binary")
    parser.add_argument("--dirsearch-path", default="dirsearch", help="Path to dirsearch binary")
    parser.add_argument("--nuclei-path", default="nuclei", help="Path to nuclei binary")
    parser.add_argument("--whatweb-path", default="whatweb", help="Path to whatweb binary")
    parser.add_argument("--wafw00f-path", default="wafw00f", help="Path to wafw00f binary")

    return parser.parse_args()


def resolve_domains(single: str | None, list_file: str | None) -> List[str]:
    if not single and not list_file:
        raise ValueError("Provide a domain or use -l/--list")

    domains: Set[str] = set()
    if single:
        normalized = normalize_domain(single)
        if normalized:
            domains.add(normalized)

    if list_file:
        path = Path(list_file)
        if not path.exists():
            raise ValueError(f"Domain file not found: {list_file}")
        for line in read_lines(path):
            normalized = normalize_domain(line)
            if normalized:
                domains.add(normalized)

    return sorted(domains)


def _extract_domain_and_seed(raw: str) -> tuple[str, str | None]:
    text = raw.strip()
    normalized = normalize_domain(text)
    if not normalized:
        return "", None

    if text.startswith("http://") or text.startswith("https://"):
        parsed = urlparse(text)
        path = parsed.path or ""
        query = f"?{parsed.query}" if parsed.query else ""
        fragment = f"#{parsed.fragment}" if parsed.fragment else ""
        if path and path != "/" or query or fragment:
            scheme = parsed.scheme or "https"
            return normalized, f"{scheme}://{normalized}{path}{query}{fragment}"
        return normalized, None

    if "/" in text:
        path_part = text.split("/", 1)[1].strip()
        if path_part:
            return normalized, f"https://{normalized}/{path_part}"

    return normalized, None


def resolve_domains_with_logging(single: str | None, list_file: str | None, logger) -> tuple[List[str], Dict[str, List[str]]]:
    candidates = []
    if single:
        candidates.append(single)
    if list_file:
        path = Path(list_file)
        if not path.exists():
            raise ValueError(f"Domain file not found: {list_file}")
        candidates.extend(list(read_lines(path)))

    if not candidates:
        raise ValueError("Provide a domain or use -l/--list")

    domains: Set[str] = set()
    seed_urls_by_domain: Dict[str, Set[str]] = {}
    for raw in candidates:
        normalized, seed_url = _extract_domain_and_seed(raw)
        if not normalized:
            logger.warning("Skipping invalid target input: %s", raw)
            continue
        if raw.strip().lower() != normalized:
            logger.info("Normalized target '%s' -> '%s'", raw.strip(), normalized)
        domains.add(normalized)
        if seed_url:
            logger.info("Using focused seed URL for target '%s': %s", normalized, seed_url)
            seed_urls_by_domain.setdefault(normalized, set()).add(seed_url)

    return sorted(domains), {domain: sorted(urls) for domain, urls in seed_urls_by_domain.items()}


def build_config(args: argparse.Namespace, domains: List[str], seed_urls_by_domain: Dict[str, List[str]]) -> ScannerConfig:
    tools = ToolPaths(
        subfinder=args.subfinder_path,
        assetfinder=args.assetfinder_path,
        httpx=args.httpx_path,
        waybackurls=args.waybackurls_path,
        gau=args.gau_path,
        katana=args.katana_path,
        dirsearch=args.dirsearch_path,
        nuclei=args.nuclei_path,
        whatweb=args.whatweb_path,
        wafw00f=args.wafw00f_path,
    )

    return ScannerConfig(
        domains=domains,
        seed_urls_by_domain=seed_urls_by_domain,
        output_dir=Path(args.output),
        threads=max(1, args.threads),
        rate_limit=max(1, args.rate_limit),
        timeout=max(30, args.timeout),
        resume=args.resume,
        crawl_only=args.crawl_only,
        skip_subfinder=args.skip_subfinder,
        disable_assetfinder=args.disable_assetfinder,
        skip_dirsearch=args.skip_dirsearch,
        skip_nuclei=args.skip_nuclei,
        skip_safe_checks=args.skip_safe_checks,
        notify_webhook=args.notify_webhook,
        autonomous=not args.disable_autonomy,
        use_web_intel=not args.disable_web_intel,
        llm_provider=args.llm_provider,
        llm_model=args.llm_model,
        llm_temperature=max(0.0, min(1.5, args.llm_temperature)),
        autonomy_cycles=max(0, args.autonomy_cycles),
        iterations=max(0, args.iterations),
        min_new_urls=max(1, args.min_new_urls),
        confidence_threshold=max(0.0, min(1.0, args.confidence_threshold)),
        tools=tools,
    )


def run_target(domain: str, config: ScannerConfig, logger):
    target_dir = config.output_dir / safe_target_name(domain)
    ensure_dir(target_dir)

    target_state = TargetState(domain=domain, output_path=target_dir, in_scope_domains={domain})
    if config.resume:
        target_state = load_state(target_state)

    runner = CommandRunner(timeout=config.timeout)
    graph = build_scan_graph()

    graph_state = {
        "config": config,
        "target_state": target_state,
        "runner": runner,
        "logger": logger,
    }

    try:
        result = graph.invoke(graph_state)
        findings = result.get("findings", {})
        payload = {
            "target": domain,
            "output": str(target_dir),
            "findings": findings,
            "status": "completed",
        }
    except Exception as exc:
        error_text = str(exc)
        failure_payload = {
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "target": domain,
            "status": "failed",
            "error": error_text,
            "findings": {},
        }
        report_json = target_dir / "final_report.json"
        report_md = target_dir / "final_report.md"
        with report_json.open("w", encoding="utf-8") as file_obj:
            json.dump(failure_payload, file_obj, indent=2)
        with report_md.open("w", encoding="utf-8") as file_obj:
            file_obj.write(
                f"# Final Security Report - {domain}\n\n"
                f"Generated: {failure_payload['generated_at']}\n\n"
                "## Status\n\n"
                "- failed\n\n"
                "## Error\n\n"
                f"- {error_text}\n"
            )

        payload = {
            "target": domain,
            "output": str(target_dir),
            "findings": {},
            "status": "failed",
            "error": error_text,
        }

    if config.notify_webhook:
        send_notification(config.notify_webhook, payload, logger)

    return payload


def main() -> None:
    args = parse_args()
    logger = setup_logger(verbose=args.verbose)

    try:
        domains, seed_urls_by_domain = resolve_domains_with_logging(args.domain, args.list, logger)
    except ValueError as exc:
        logger.error(str(exc))
        return

    if not domains:
        logger.error("No valid domains after normalization")
        return

    config = build_config(args, domains, seed_urls_by_domain)
    ensure_dir(config.output_dir)

    try:
        check_dependencies(config, logger)
    except RuntimeError as exc:
        logger.error(str(exc))
        return

    logger.info("Starting scan for %s target(s)", len(domains))

    results = []
    with ThreadPoolExecutor(max_workers=max(1, min(args.workers, len(domains)))) as executor:
        future_map = {
            executor.submit(run_target, domain, config, logger.getChild(safe_target_name(domain))): domain
            for domain in domains
        }
        for future in as_completed(future_map):
            domain = future_map[future]
            try:
                result = future.result()
                results.append(result)
                logger.info("Completed target: %s (status=%s)", domain, result.get("status", "completed"))
            except Exception as exc:
                logger.error("Target %s failed: %s", domain, exc)

    logger.info("Scan completed. Targets processed: %s", len(results))
    for item in results:
        finding_count = item.get("findings", {}).get("count", 0)
        logger.info("- %s | findings=%s | output=%s", item["target"], finding_count, item["output"])
