from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Dict, List

from bbscanner.ai_agents import DeepAgentsOrchestrator
from bbscanner.config import ScannerConfig, TargetState


def _compute_coverage_score(metrics: Dict[str, int]) -> float:
    alive_hosts = max(1, int(metrics.get("alive_hosts_count", 0)))
    filtered_urls = int(metrics.get("filtered_urls_count", 0))
    params = int(metrics.get("params_count", 0))
    alive_params = int(metrics.get("alive_params_count", 0))
    findings = int(metrics.get("findings_count", 0))

    host_depth = min(1.0, filtered_urls / (alive_hosts * 80.0))
    param_depth = min(1.0, params / max(20.0, filtered_urls * 0.2))
    alive_param_quality = min(1.0, alive_params / max(10.0, params * 0.35))
    signal = 1.0 if findings > 0 else 0.0

    score = 0.35 * host_depth + 0.35 * param_depth + 0.2 * alive_param_quality + 0.1 * signal
    return round(max(0.0, min(1.0, score)), 3)


def _derive_gaps(metrics: Dict[str, int]) -> List[str]:
    gaps: List[str] = []
    if int(metrics.get("alive_hosts_count", 0)) == 0:
        gaps.append("No alive hosts detected")
    if int(metrics.get("filtered_urls_count", 0)) < 30:
        gaps.append("Low endpoint coverage; crawling depth likely insufficient")
    if int(metrics.get("params_count", 0)) == 0:
        gaps.append("No parameterized URLs extracted")
    if int(metrics.get("alive_params_count", 0)) == 0:
        gaps.append("No alive parameterized endpoints available for dynamic checks")
    if int(metrics.get("findings_count", 0)) == 0:
        gaps.append("No validated findings yet")
    if int(metrics.get("high_value_candidates_count", 0)) == 0:
        gaps.append("No high-value endpoint candidates identified for targeted testing")
    return gaps


def _recommend_action(
    metrics: Dict[str, int],
    completed_steps: List[str],
    loop_count: int,
    max_loops: int,
) -> str:
    completed = set(completed_steps)
    findings = int(metrics.get("findings_count", 0))
    filtered_urls = int(metrics.get("filtered_urls_count", 0))
    params = int(metrics.get("params_count", 0))
    alive_params = int(metrics.get("alive_params_count", 0))
    high_value = int(metrics.get("high_value_candidates_count", 0))

    if "recon" not in completed:
        return "recon"
    if "crawl" not in completed:
        return "crawl"
    if "filter" not in completed:
        return "filter"
    if "vuln" not in completed:
        return "vuln"

    if findings > 0:
        return "report"

    if loop_count < max_loops:
        if high_value > 0 and alive_params > 0:
            return "vuln"
        if filtered_urls < 50:
            return "reloop"
        if params == 0 or alive_params == 0:
            return "reloop"

    return "report"


def run_coverage_critic(
    config: ScannerConfig,
    target_state: TargetState,
    metrics: Dict[str, int],
    completed_steps: List[str],
    loop_count: int,
    logger: logging.Logger,
) -> Dict:
    coverage_score = _compute_coverage_score(metrics)
    heuristic_gaps = _derive_gaps(metrics)
    heuristic_action = _recommend_action(metrics, completed_steps, loop_count, max(0, config.autonomy_cycles))

    orchestrator = DeepAgentsOrchestrator(config, logger)
    llm_critic = orchestrator.critique_coverage(
        target=target_state.domain,
        metrics=metrics,
        completed_steps=completed_steps,
        loop_count=loop_count,
    )

    llm_action = str(llm_critic.get("recommended_action", "")).strip().lower() if llm_critic else ""
    llm_confidence = float(llm_critic.get("confidence", 0.0) or 0.0) if llm_critic else 0.0
    confidence_gate = max(0.0, min(1.0, config.confidence_threshold))

    use_llm_action = bool(llm_action) and llm_confidence >= confidence_gate
    recommended_action = llm_action if use_llm_action else heuristic_action
    gaps = llm_critic.get("gaps", heuristic_gaps) if llm_critic else heuristic_gaps

    if llm_critic and not use_llm_action:
        logger.info(
            "LLM critic below confidence gate (%.2f < %.2f), using heuristic action=%s",
            llm_confidence,
            confidence_gate,
            heuristic_action,
        )

    report = {
        "target": target_state.domain,
        "coverage_score": coverage_score,
        "gaps": gaps,
        "recommended_action": recommended_action,
        "recommended_action_source": "llm" if use_llm_action else "heuristic",
        "loop_count": loop_count,
        "max_autonomy_cycles": max(0, config.autonomy_cycles),
        "metrics_snapshot": metrics,
        "heuristic": {
            "recommended_action": heuristic_action,
            "gaps": heuristic_gaps,
        },
        "llm": llm_critic or {},
        "confidence_gate": confidence_gate,
    }

    out_file: Path = target_state.output_path / "coverage_critic.json"
    out_file.parent.mkdir(parents=True, exist_ok=True)
    with out_file.open("w", encoding="utf-8") as file_obj:
        json.dump(report, file_obj, indent=2)

    return report
