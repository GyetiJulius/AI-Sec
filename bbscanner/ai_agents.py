from __future__ import annotations

import json
import importlib
import logging
import os
import re
import concurrent.futures
from typing import Any, Dict, Optional

from bbscanner.config import ScannerConfig, TargetState


def _extract_json_block(text: str) -> Dict[str, Any]:
    text = text.strip()
    if not text:
        return {}
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        pass

    match = re.search(r"\{[\s\S]*\}", text)
    if not match:
        return {}

    raw = match.group(0)
    try:
        return json.loads(raw)
    except json.JSONDecodeError:
        return {}


def _default_plan(config: ScannerConfig) -> Dict[str, Any]:
    return {
        "run_subdomain_enum": not config.skip_subfinder,
        "run_dirsearch": not config.skip_dirsearch,
        "run_vuln_scan": not (config.skip_nuclei or config.crawl_only),
        "nuclei_severity": "low,medium,high,critical",
        "search_queries": [],
        "notes": ["Heuristic fallback plan (no LLM or API key available)."],
    }


class LLMProviderFactory:
    @staticmethod
    def create(config: ScannerConfig, logger: logging.Logger):
        provider = (config.llm_provider or "auto").lower().strip()

        if provider in {"auto", "groq"}:
            api_key = os.getenv("GROQ_API_KEY")
            if api_key:
                try:
                    module = importlib.import_module("langchain_groq")
                    ChatGroq = getattr(module, "ChatGroq")

                    model = config.llm_model or "openai/gpt-oss-120b"
                    logger.info("Using Groq model: %s", model)
                    return ChatGroq(model=model, temperature=config.llm_temperature)
                except Exception as exc:
                    logger.warning("Groq provider unavailable: %s", exc)
            elif provider == "groq":
                logger.warning("GROQ_API_KEY not found; falling back")

        if provider in {"auto", "cerebras"}:
            api_key = os.getenv("CEREBRAS_API_KEY")
            if api_key:
                try:
                    module = importlib.import_module("langchain_cerebras")
                    ChatCerebras = getattr(module, "ChatCerebras")

                    model = config.llm_model or "llama-3.3-70b"
                    logger.info("Using Cerebras model: %s", model)
                    return ChatCerebras(model=model, temperature=config.llm_temperature)
                except Exception as exc:
                    logger.warning("Cerebras provider unavailable: %s", exc)
            elif provider == "cerebras":
                logger.warning("CEREBRAS_API_KEY not found; falling back")

        return None

    @staticmethod
    def resolve_model_string(config: ScannerConfig) -> str:
        if config.llm_model:
            if ":" in config.llm_model:
                return config.llm_model
            provider = (config.llm_provider or "auto").lower().strip()
            if provider in {"groq", "cerebras"}:
                return f"{provider}:{config.llm_model}"
            return config.llm_model

        provider = (config.llm_provider or "auto").lower().strip()
        if provider == "groq":
            return "groq:llama-3.3-70b-versatile"
        if provider == "cerebras":
            return "cerebras:llama-3.3-70b"

        if os.getenv("GROQ_API_KEY"):
            return "groq:llama-3.3-70b-versatile"
        if os.getenv("CEREBRAS_API_KEY"):
            return "cerebras:llama-3.3-70b"

        return "anthropic:claude-sonnet-4-6"


class TavilyIntel:
    @staticmethod
    def _search_with_timeout(client, query: str, timeout_seconds: int = 12):
        def _do_search():
            return client.search(query, max_results=5, topic="general", include_raw_content=False)

        with concurrent.futures.ThreadPoolExecutor(max_workers=1) as executor:
            future = executor.submit(_do_search)
            return future.result(timeout=timeout_seconds)

    @staticmethod
    def create_tool(logger: logging.Logger):
        if not os.getenv("TAVILY_API_KEY"):
            return None
        try:
            module = importlib.import_module("tavily")
            TavilyClient = getattr(module, "TavilyClient")
            client = TavilyClient(api_key=os.environ["TAVILY_API_KEY"])

            def internet_search(
                query: str,
                max_results: int = 5,
                topic: str = "general",
                include_raw_content: bool = False,
            ):
                """Run a Tavily web search."""
                with concurrent.futures.ThreadPoolExecutor(max_workers=1) as executor:
                    future = executor.submit(
                        client.search,
                        query,
                        max_results=max_results,
                        include_raw_content=include_raw_content,
                        topic=topic,
                    )
                    return future.result(timeout=12)

            return internet_search
        except Exception as exc:
            logger.warning("Failed to initialize Tavily tool: %s", exc)
            return None

    @staticmethod
    def collect(target: str, enabled: bool, logger: logging.Logger) -> str:
        if not enabled:
            return ""

        if not os.getenv("TAVILY_API_KEY"):
            logger.info("Tavily API key not found; web intelligence disabled for this target")
            return ""

        try:
            module = importlib.import_module("tavily")
            TavilyClient = getattr(module, "TavilyClient")
            client = TavilyClient(api_key=os.environ["TAVILY_API_KEY"])

            queries = [
                f"{target} technology stack",
                f"{target} bug bounty program disclosure",
                f"common vulnerabilities in tech stack used by {target}",
            ]
            lines = []
            for query in queries:
                try:
                    result = TavilyIntel._search_with_timeout(client, query, timeout_seconds=12)
                except Exception as exc:
                    logger.warning("Tavily query timed out or failed (%s): %s", query, exc)
                    continue
                lines.append(f"Query: {query}")
                if isinstance(result, list):
                    for item in result[:5]:
                        title = item.get("title") if isinstance(item, dict) else ""
                        url = item.get("url") if isinstance(item, dict) else ""
                        content = item.get("content") if isinstance(item, dict) else str(item)
                        lines.append(f"- {title} | {url} | {content[:240]}")
                elif isinstance(result, dict):
                    for item in result.get("results", [])[:5]:
                        if not isinstance(item, dict):
                            lines.append(str(item)[:240])
                            continue
                        title = item.get("title", "")
                        url = item.get("url", "")
                        content = item.get("content", "")
                        lines.append(f"- {title} | {url} | {str(content)[:240]}")
                else:
                    lines.append(str(result)[:600])
            return "\n".join(lines)
        except Exception as exc:
            logger.warning("Tavily lookup failed: %s", exc)
            return ""

    @staticmethod
    def run_queries(queries: list, logger: logging.Logger) -> list:
        """Execute a list of LLM-generated search queries via Tavily and return structured results.

        Capped at 5 queries to control API cost. Each result is a dict with
        ``query`` and ``results`` keys. Queries that fail are skipped silently.
        """
        if not os.getenv("TAVILY_API_KEY") or not queries:
            return []
        try:
            module = importlib.import_module("tavily")
            TavilyClient = getattr(module, "TavilyClient")
            client = TavilyClient(api_key=os.environ["TAVILY_API_KEY"])
            results = []
            for query in list(queries)[:5]:
                try:
                    raw = TavilyIntel._search_with_timeout(client, str(query))
                    results.append({"query": query, "results": raw})
                except Exception as exc:
                    logger.warning("Search query failed (%s): %s", query, exc)
            return results
        except Exception as exc:
            logger.warning("Tavily run_queries failed: %s", exc)
            return []


class DeepAgentsOrchestrator:
    """
    Autonomous decision layer using provider LLMs (Groq/Cerebras).
    Uses Tavily intelligence when available and can optionally integrate
    a deep-agent package if installed.
    """

    def __init__(self, config: ScannerConfig, logger: logging.Logger):
        self.config = config
        self.logger = logger
        self.llm = LLMProviderFactory.create(config, logger)

    def _try_deep_agent(self) -> Optional[Any]:
        for module_name in ["deepagents"]:
            try:
                module = importlib.import_module(module_name)
                builder = getattr(module, "create_deep_agent")
                return builder
            except Exception:
                continue
        return None

    def _should_use_deep_agents(self, config: ScannerConfig) -> bool:
        # Block only the specific model paths known to fail DeepAgents tool-calling
        # (gpt-oss routes and openai/-prefixed Groq models).
        # Regular Groq/Cerebras llama models are allowed through.
        model = (config.llm_model or "").lower()
        resolved_model = LLMProviderFactory.resolve_model_string(config).lower()
        if "gpt-oss" in model or model.startswith("openai/"):
            return False
        if "gpt-oss" in resolved_model or "openai/" in resolved_model:
            return False
        return True

    def build_plan(self, config: ScannerConfig, target_state: TargetState) -> Dict[str, Any]:
        baseline = _default_plan(config)

        if not config.autonomous:
            return baseline

        web_intel = TavilyIntel.collect(target_state.domain, config.use_web_intel, self.logger)

        deep_builder = self._try_deep_agent()
        if deep_builder and self._should_use_deep_agents(config):
            self.logger.info("Deep Agents SDK detected; using deep-agent strategy planner")
            try:
                tools = []
                if config.use_web_intel:
                    tavily_tool = TavilyIntel.create_tool(self.logger)
                    if tavily_tool:
                        tools.append(tavily_tool)

                model_spec = LLMProviderFactory.resolve_model_string(config)
                deep_agent = deep_builder(
                    model=model_spec,
                    tools=tools,
                    system_prompt=(
                        "You are an autonomous bug bounty strategy agent. "
                        "Use available tools like internet_search to gather intelligence when needed. "
                        "Return strict JSON only with keys: run_subdomain_enum, run_dirsearch, "
                        "run_vuln_scan, nuclei_severity, search_queries, notes."
                    ),
                )
                prompt = self._build_prompt(target_state.domain, web_intel, bool(tools))
                response = deep_agent.invoke(
                    {
                        "messages": [
                            {
                                "role": "user",
                                "content": prompt,
                            }
                        ]
                    }
                )

                content = ""
                if isinstance(response, dict) and "messages" in response and response["messages"]:
                    last = response["messages"][-1]
                    content = getattr(last, "content", str(last))
                else:
                    content = str(response)

                proposed = _extract_json_block(content)
                return self._merge_plan(baseline, proposed, config)
            except Exception as exc:
                self.logger.warning("Deep-agent orchestration failed; falling back to direct LLM: %s", exc)
        elif deep_builder:
            self.logger.info("Deep Agents available but disabled for current provider/model; using direct LLM planner")

        if not self.llm:
            return baseline

        prompt = self._build_prompt(target_state.domain, web_intel, False)
        try:
            response = self.llm.invoke(prompt)
            content = getattr(response, "content", str(response))
            proposed = _extract_json_block(content)
            plan = self._merge_plan(baseline, proposed, config)
            return plan
        except Exception as exc:
            self.logger.warning("LLM planner failed; using heuristic fallback: %s", exc)
            return baseline

    def _build_prompt(self, domain: str, web_intel: str, has_search_tool: bool) -> str:
        return (
            "Design an autonomous bug bounty scan strategy for this target.\n"
            f"Target domain: {domain}\n"
            "Goal: maximize signal while controlling noise and scan cost.\n"
            f"Search tool available: {'yes' if has_search_tool else 'no'}.\n"
            "Output strict JSON only.\n"
            "Schema:\n"
            "{\n"
            "  \"run_subdomain_enum\": true|false,\n"
            "  \"run_dirsearch\": true|false,\n"
            "  \"run_vuln_scan\": true|false,\n"
            "  \"nuclei_severity\": \"low,medium,high,critical\" or subset,\n"
            "  \"search_queries\": [\"...\"],\n"
            "  \"notes\": [\"...\"]\n"
            "}\n"
            "Constraints: prioritize parameterized endpoints and in-scope assets.\n"
            f"Web intelligence (may be empty):\n{web_intel}\n"
        )

    def _merge_plan(self, baseline: Dict[str, Any], proposed: Dict[str, Any], config: ScannerConfig) -> Dict[str, Any]:
        merged = dict(baseline)
        if not isinstance(proposed, dict):
            return merged

        for key in ["run_subdomain_enum", "run_dirsearch", "run_vuln_scan", "search_queries", "notes"]:
            if key in proposed:
                merged[key] = proposed[key]

        if isinstance(proposed.get("nuclei_severity"), str) and proposed["nuclei_severity"].strip():
            merged["nuclei_severity"] = proposed["nuclei_severity"].strip()

        if config.skip_subfinder:
            merged["run_subdomain_enum"] = False
        if config.skip_dirsearch:
            merged["run_dirsearch"] = False
        if config.skip_nuclei or config.crawl_only:
            merged["run_vuln_scan"] = False

        return merged

    def decide_next_action(
        self,
        plan: Dict[str, Any],
        metrics: Dict[str, Any],
        completed_steps: list[str],
        loop_count: int,
    ) -> str:
        completed = set(completed_steps)

        if "recon" not in completed:
            return "recon"
        if "crawl" not in completed:
            return "crawl"
        if "filter" not in completed:
            return "filter"
        if "vuln" not in completed:
            return "vuln"

        findings_count = int(metrics.get("findings_count", 0))
        alive_params = int(metrics.get("alive_params_count", 0))
        if findings_count == 0 and alive_params > 0 and loop_count < max(0, self.config.autonomy_cycles):
            return "reloop"

        return "report"

    def refine_plan_for_reloop(self, plan: Dict[str, Any], metrics: Dict[str, Any], loop_count: int) -> Dict[str, Any]:
        updated = dict(plan)
        if int(metrics.get("findings_count", 0)) == 0:
            updated["run_dirsearch"] = True
            updated["run_vuln_scan"] = True

            if loop_count == 0:
                updated["nuclei_severity"] = "info,low,medium,high,critical"
            else:
                updated["nuclei_severity"] = "low,medium,high,critical"

            notes = list(updated.get("notes", []))
            notes.append("Autonomous refinement: broadened severity scope and forced deeper endpoint discovery due to zero findings.")
            updated["notes"] = notes

        return updated

    def critique_coverage(
        self,
        target: str,
        metrics: Dict[str, Any],
        completed_steps: list[str],
        loop_count: int,
    ) -> Dict[str, Any]:
        if not self.llm:
            return {}

        prompt = (
            "You are a bug bounty scan critic agent.\n"
            f"Target: {target}\n"
            f"Loop count: {loop_count}\n"
            f"Completed steps: {completed_steps}\n"
            f"Metrics: {json.dumps(metrics)}\n"
            "Pick the single best next action from: recon, crawl, filter, vuln, reloop, report.\n"
            "Return strict JSON only with this schema:\n"
            "{\n"
            "  \"recommended_action\": \"recon|crawl|filter|vuln|reloop|report\",\n"
            "  \"confidence\": 0.0-1.0,\n"
            "  \"rationale\": \"short reason\",\n"
            "  \"gaps\": [\"gap\", \"gap\"]\n"
            "}\n"
            "Prefer reloop only if additional coverage is likely to materially improve results."
        )

        try:
            response = self.llm.invoke(prompt)
            content = getattr(response, "content", str(response))
            parsed = _extract_json_block(content)
            if not isinstance(parsed, dict):
                return {}

            action = str(parsed.get("recommended_action", "")).strip().lower()
            if action not in {"recon", "crawl", "filter", "vuln", "reloop", "report"}:
                return {}

            confidence_raw = parsed.get("confidence", 0.0)
            try:
                confidence = float(confidence_raw)
            except (TypeError, ValueError):
                confidence = 0.0

            gaps = parsed.get("gaps", [])
            if not isinstance(gaps, list):
                gaps = []

            rationale = str(parsed.get("rationale", "")).strip()
            return {
                "recommended_action": action,
                "confidence": max(0.0, min(1.0, confidence)),
                "rationale": rationale,
                "gaps": [str(item) for item in gaps[:12]],
                "raw": parsed,
            }
        except Exception as exc:
            self.logger.warning("LLM critic failed; using heuristic critic fallback: %s", exc)
            return {}

    @staticmethod
    def save_plan(target_state: TargetState, plan: Dict[str, Any]) -> None:
        out_file = target_state.output_path / "autonomy_plan.json"
        out_file.parent.mkdir(parents=True, exist_ok=True)
        with out_file.open("w", encoding="utf-8") as file_obj:
            json.dump(plan, file_obj, indent=2)
