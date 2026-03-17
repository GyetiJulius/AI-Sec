from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Dict, TypedDict

from langgraph.graph import END, START, StateGraph

from bbscanner.ai_agents import DeepAgentsOrchestrator, TavilyIntel
from bbscanner.config import ScannerConfig, TargetState
from bbscanner.critic import run_coverage_critic
from bbscanner.io_utils import read_lines
from bbscanner.phases import (
    run_alive_param_verification,
    run_directory_discovery,
    run_iterative_rescans,
    run_live_host_detection,
    run_nuclei_scan,
    run_param_extraction,
    run_subdomain_enumeration,
    run_url_collection,
    run_url_filtering,
)
from bbscanner.safe_checks import run_safe_checks_and_fingerprinting
from bbscanner.signal import build_endpoint_intelligence
from bbscanner.tools import CommandRunner


class ScanGraphState(TypedDict, total=False):
    config: ScannerConfig
    target_state: TargetState
    runner: CommandRunner
    logger: object
    findings: Dict
    autonomous_plan: Dict
    safe_checks: Dict
    metrics: Dict
    completed_steps: list[str]
    loop_count: int
    next_action: str
    critic_report: Dict
    signal_intel: Dict


def _collect_metrics(state: ScanGraphState) -> Dict:
    target = state["target_state"]
    signal_intel = state.get("signal_intel") or {}
    summary = signal_intel.get("summary") if isinstance(signal_intel, dict) else {}
    metrics = {
        "subdomains_count": len(list(read_lines(target.output_path / "subdomains.txt"))),
        "alive_hosts_count": len(list(read_lines(target.output_path / "alive_subdomains.txt"))),
        "all_urls_count": len(list(read_lines(target.output_path / "all_urls.txt"))),
        "filtered_urls_count": len(list(read_lines(target.output_path / "filtered_urls.txt"))),
        "params_count": len(list(read_lines(target.output_path / "params.txt"))),
        "alive_params_count": len(list(read_lines(target.output_path / "alive_params.txt"))),
        "findings_count": int((state.get("findings") or {}).get("count", 0)),
        "high_value_candidates_count": int((summary or {}).get("high_value_candidates", 0)),
    }
    return metrics


def _build_no_findings_guidance(metrics: Dict, critic_report: Dict, signal_intel: Dict) -> Dict:
    if int(metrics.get("findings_count", 0)) > 0:
        return {
            "status": "findings_present",
            "summary": "Validated findings exist; prioritize triage and reporting.",
            "next_actions": [
                "Review high-confidence findings in findings_ranked.csv",
                "Validate exploitability manually before submission",
            ],
        }

    category_counts = (signal_intel or {}).get("category_counts", {})
    focus = list((signal_intel or {}).get("recommended_focus", []))
    gaps = list((critic_report or {}).get("gaps", []))

    next_actions = [
        "Run manual authenticated flow testing if in-scope",
        "Expand crawling depth and include JS endpoint extraction",
        "Prioritize API/auth/admin endpoints with manual parameter tampering",
    ]

    if int(category_counts.get("upload", 0)) > 0:
        next_actions.append("Test upload endpoints for content-type and extension bypasses")
    if int(category_counts.get("redirect", 0)) > 0:
        next_actions.append("Run focused open-redirect checks on callback/next/url parameters")

    next_actions.extend(focus)

    return {
        "status": "no_validated_findings",
        "summary": "Automated checks completed without validated vulnerabilities; additional targeted manual verification is recommended.",
        "gaps": gaps,
        "next_actions": list(dict.fromkeys(next_actions))[:12],
    }


class PlannerAgent:
    @staticmethod
    def execute(state: ScanGraphState) -> ScanGraphState:
        config = state["config"]
        target = state["target_state"]
        logger = state["logger"]

        orchestrator = DeepAgentsOrchestrator(config, logger)
        plan = orchestrator.build_plan(config, target)
        orchestrator.save_plan(target, plan)

        search_queries = list(plan.get("search_queries") or [])
        if search_queries and config.use_web_intel:
            logger.info("Executing %s planner search queries via Tavily", len(search_queries))
            intel_results = TavilyIntel.run_queries(search_queries, logger)
            if intel_results:
                intel_path = target.output_path / "search_intel.json"
                intel_path.parent.mkdir(parents=True, exist_ok=True)
                with intel_path.open("w", encoding="utf-8") as f:
                    json.dump(intel_results, f, indent=2)
                logger.info("Search intel saved to %s", intel_path)
                state["signal_intel"] = {**(state.get("signal_intel") or {}), "search_queries": intel_results}

        state["autonomous_plan"] = plan
        state["completed_steps"] = []
        state["loop_count"] = 0
        state["metrics"] = _collect_metrics(state)
        logger.info("Autonomous plan: %s", plan)
        return state


class DecisionAgent:
    @staticmethod
    def execute(state: ScanGraphState) -> ScanGraphState:
        config = state["config"]
        logger = state["logger"]
        orchestrator = DeepAgentsOrchestrator(config, logger)

        metrics = _collect_metrics(state)
        state["metrics"] = metrics

        critic_report = run_coverage_critic(
            config=config,
            target_state=state["target_state"],
            metrics=metrics,
            completed_steps=list(state.get("completed_steps", [])),
            loop_count=int(state.get("loop_count", 0)),
            logger=logger,
        )
        state["critic_report"] = critic_report

        next_action = orchestrator.decide_next_action(
            plan=state.get("autonomous_plan", {}),
            metrics=metrics,
            completed_steps=state.get("completed_steps", []),
            loop_count=int(state.get("loop_count", 0)),
        )

        critic_action = str(critic_report.get("recommended_action", "")).strip().lower()
        if critic_action in {"recon", "crawl", "filter", "vuln", "reloop", "report"} and critic_action != next_action:
            logger.info("Critic overrides next action: %s -> %s", next_action, critic_action)
            next_action = critic_action

        max_cycles = max(0, int(config.autonomy_cycles))
        current_cycles = int(state.get("loop_count", 0))
        if next_action == "reloop" and current_cycles >= max_cycles:
            logger.info("Reloop blocked by autonomy cycle cap (%s)", max_cycles)
            next_action = "report"

        if next_action == "reloop":
            updated_plan = orchestrator.refine_plan_for_reloop(
                state.get("autonomous_plan", {}),
                metrics,
                current_cycles,
            )
            state["autonomous_plan"] = updated_plan
            state["completed_steps"] = [step for step in state.get("completed_steps", []) if step not in {"recon", "crawl", "filter", "vuln"}]
            state["loop_count"] = current_cycles + 1
            next_action = "crawl"
            logger.info("Autonomous reloop triggered (cycle=%s), updated plan=%s", state["loop_count"], updated_plan)

        state["next_action"] = next_action
        logger.info("Decision agent selected next action: %s", next_action)
        return state


class ReconAgent:
    @staticmethod
    def execute(state: ScanGraphState) -> ScanGraphState:
        config = state["config"]
        target = state["target_state"]
        runner = state["runner"]
        logger = state["logger"]
        plan = state.get("autonomous_plan", {})

        loop_count = int(state.get("loop_count", 0))
        if loop_count > 0:
            # On reloop iterations, skip expensive subdomain re-enumeration but re-probe
            # live hosts — infrastructure may have changed (new services, failovers, etc.).
            logger.info("[Recon] Reloop iteration %s: skipping subdomain enum, re-probing live hosts", loop_count)
        elif plan.get("run_subdomain_enum", True):
            run_subdomain_enumeration(config, target, runner, logger)
        else:
            logger.info("Planner disabled subdomain enumeration for %s", target.domain)
        run_live_host_detection(config, target, runner, logger)

        completed = list(state.get("completed_steps", []))
        if "recon" not in completed:
            completed.append("recon")
        state["completed_steps"] = completed
        return state


class CrawlAgent:
    @staticmethod
    def execute(state: ScanGraphState) -> ScanGraphState:
        config = state["config"]
        target = state["target_state"]
        runner = state["runner"]
        logger = state["logger"]
        plan = state.get("autonomous_plan", {})

        run_url_collection(config, target, runner, logger)
        if plan.get("run_dirsearch", True):
            run_directory_discovery(config, target, runner, logger)
        else:
            logger.info("Planner disabled dirsearch for %s", target.domain)

        completed = list(state.get("completed_steps", []))
        if "crawl" not in completed:
            completed.append("crawl")
        state["completed_steps"] = completed
        return state


class FilterAgent:
    @staticmethod
    def execute(state: ScanGraphState) -> ScanGraphState:
        config = state["config"]
        target = state["target_state"]
        runner = state["runner"]
        logger = state["logger"]

        run_url_filtering(config, target, logger)
        run_param_extraction(config, target, logger)
        run_alive_param_verification(config, target, runner, logger)
        state["signal_intel"] = build_endpoint_intelligence(target)

        completed = list(state.get("completed_steps", []))
        if "filter" not in completed:
            completed.append("filter")
        state["completed_steps"] = completed
        return state


class VulnAgent:
    @staticmethod
    def execute(state: ScanGraphState) -> ScanGraphState:
        config = state["config"]
        target = state["target_state"]
        runner = state["runner"]
        logger = state["logger"]
        plan = state.get("autonomous_plan", {})

        findings = run_nuclei_scan(
            config,
            target,
            runner,
            logger,
            run_vuln_scan=bool(plan.get("run_vuln_scan", True)),
            severity_filter=str(plan.get("nuclei_severity", "low,medium,high,critical")),
        )
        safe_checks = run_safe_checks_and_fingerprinting(config, target, runner, logger)
        iterative_stats = run_iterative_rescans(
            config,
            target,
            runner,
            logger,
            severity_filter=str(plan.get("nuclei_severity", "low,medium,high,critical")),
        )
        findings["iterative"] = iterative_stats
        findings["safe_checks"] = safe_checks
        state["findings"] = findings

        completed = list(state.get("completed_steps", []))
        if "vuln" not in completed:
            completed.append("vuln")
        state["completed_steps"] = completed
        return state


class FinalReportAgent:
    @staticmethod
    def execute(state: ScanGraphState) -> ScanGraphState:
        target = state["target_state"]
        findings = state.get("findings", {})
        metrics = _collect_metrics(state)
        plan = state.get("autonomous_plan", {})
        critic_report = state.get("critic_report", {})
        signal_intel = state.get("signal_intel", {})

        payload = {
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "target": target.domain,
            "metrics": metrics,
            "plan": plan,
            "endpoint_intelligence": signal_intel,
            "critic": critic_report,
            "findings": findings,
            "analysis": _build_no_findings_guidance(metrics, critic_report, signal_intel),
            "completed_steps": state.get("completed_steps", []),
            "autonomy_loops": int(state.get("loop_count", 0)),
        }

        report_json = target.output_path / "final_report.json"
        report_md = target.output_path / "final_report.md"

        with report_json.open("w", encoding="utf-8") as file_obj:
            json.dump(payload, file_obj, indent=2)

        md = [
            f"# Final Security Report - {target.domain}",
            "",
            f"Generated: {payload['generated_at']}",
            "",
            "## Metrics",
            "",
        ]
        for key, value in metrics.items():
            md.append(f"- {key}: {value}")

        md.extend([
            "",
            "## Findings",
            "",
            f"- total findings: {findings.get('count', 0)}",
            f"- severity: {findings.get('severity', {})}",
            f"- confidence: {findings.get('confidence', {})}",
            f"- safe checks: {findings.get('safe_checks', {})}",
            f"- iterative: {findings.get('iterative', {})}",
            f"- critic: {critic_report}",
            f"- endpoint intelligence summary: {(signal_intel or {}).get('summary', {})}",
            "",
            "## Analyst Guidance",
            "",
            f"- status: {payload.get('analysis', {}).get('status', '')}",
            f"- summary: {payload.get('analysis', {}).get('summary', '')}",
            f"- gaps: {payload.get('analysis', {}).get('gaps', [])}",
            "- next actions:",
            *[f"  - {item}" for item in payload.get("analysis", {}).get("next_actions", [])],
            "",
            "## Autonomous Plan",
            "",
            f"```json\n{json.dumps(plan, indent=2)}\n```",
        ])

        with report_md.open("w", encoding="utf-8") as file_obj:
            file_obj.write("\n".join(md) + "\n")

        state["metrics"] = metrics
        return state


def _route_next_action(state: ScanGraphState) -> str:
    action = state.get("next_action", "report")
    if action in {"recon", "crawl", "filter", "vuln", "report"}:
        return action
    return "report"


def build_scan_graph():
    graph = StateGraph(ScanGraphState)

    graph.add_node("planner", PlannerAgent.execute)
    graph.add_node("decision", DecisionAgent.execute)
    graph.add_node("recon", ReconAgent.execute)
    graph.add_node("crawl", CrawlAgent.execute)
    graph.add_node("filter", FilterAgent.execute)
    graph.add_node("vuln", VulnAgent.execute)
    graph.add_node("report", FinalReportAgent.execute)

    graph.add_edge(START, "planner")
    graph.add_edge("planner", "decision")

    graph.add_conditional_edges(
        "decision",
        _route_next_action,
        {
            "recon": "recon",
            "crawl": "crawl",
            "filter": "filter",
            "vuln": "vuln",
            "report": "report",
        },
    )

    graph.add_edge("recon", "decision")
    graph.add_edge("crawl", "decision")
    graph.add_edge("filter", "decision")
    graph.add_edge("vuln", "decision")
    graph.add_edge("report", END)

    return graph.compile()
