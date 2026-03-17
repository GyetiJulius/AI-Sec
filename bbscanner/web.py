from __future__ import annotations

import json
import os
import re
import signal
import subprocess
import threading
import time
import uuid
from dataclasses import dataclass
from dataclasses import field
from pathlib import Path
from typing import Dict, List

from dotenv import load_dotenv
from flask import Flask, jsonify, redirect, render_template_string, request, url_for

from bbscanner.io_utils import normalize_domain, read_lines, safe_target_name

load_dotenv()

APP_HOST = os.getenv("APP_HOST", "0.0.0.0")
APP_PORT = int(os.getenv("APP_PORT", "8080"))
DEFAULT_OUTPUT_DIR = Path(os.getenv("DEFAULT_OUTPUT_DIR", "output"))
DEFAULT_THREADS = int(os.getenv("DEFAULT_THREADS", "50"))
DEFAULT_RATE_LIMIT = int(os.getenv("DEFAULT_RATE_LIMIT", "100"))
DEFAULT_WORKERS = int(os.getenv("DEFAULT_WORKERS", "2"))
DEFAULT_ITERATIONS = int(os.getenv("DEFAULT_ITERATIONS", "1"))
DEFAULT_CONFIDENCE_THRESHOLD = float(os.getenv("DEFAULT_CONFIDENCE_THRESHOLD", "0.35"))


@dataclass
class Job:
    job_id: str
    command: List[str]
    domains: List[str]
    output_dir: Path
    status: str = "queued"
    return_code: int | None = None
    stdout: str = ""
    stderr: str = ""
    progress: int = 0
    phase: str = "queued"
    started_at: float | None = None
    ended_at: float | None = None
    stop_requested: bool = False
    agent_events: List[Dict] = field(default_factory=list)
    domains_file: Path | None = None
    log_file: Path | None = None


app = Flask(__name__)
JOBS: Dict[str, Job] = {}
JOB_PROCESSES: Dict[str, subprocess.Popen] = {}
JOBS_LOCK = threading.Lock()
JOBS_FILE = DEFAULT_OUTPUT_DIR / "jobs.json"

PHASE_PROGRESS = {
    1: 5,
    2: 15,
    3: 25,
    4: 40,
    5: 55,
    6: 65,
    7: 72,
    8: 80,
    9: 92,
    10: 99,
}


def _save_jobs() -> None:
    """Persist job metadata to disk so history survives Flask restarts."""
    JOBS_FILE.parent.mkdir(parents=True, exist_ok=True)
    payload: Dict[str, dict] = {}
    with JOBS_LOCK:
        for jid, job in JOBS.items():
            payload[jid] = {
                "job_id": jid,
                "domains": job.domains,
                "status": job.status,
                "return_code": job.return_code,
                "progress": job.progress,
                "phase": job.phase,
                "started_at": job.started_at,
                "ended_at": job.ended_at,
                "agent_events": job.agent_events[-50:],
                "log_file": str(job.log_file) if job.log_file else None,
            }
    try:
        JOBS_FILE.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    except OSError:
        pass


def _load_jobs() -> None:
    """Restore previously persisted job metadata on startup."""
    if not JOBS_FILE.exists():
        return
    try:
        payload = json.loads(JOBS_FILE.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return
    for jid, data in payload.items():
        log_path = Path(data["log_file"]) if data.get("log_file") else None
        job = Job(
            job_id=jid,
            command=[],
            domains=data.get("domains", []),
            output_dir=DEFAULT_OUTPUT_DIR,
            status=data.get("status", "unknown"),
            return_code=data.get("return_code"),
            progress=data.get("progress", 0),
            phase=data.get("phase", ""),
            started_at=data.get("started_at"),
            ended_at=data.get("ended_at"),
            agent_events=data.get("agent_events", []),
            log_file=log_path,
        )
        JOBS[jid] = job


_load_jobs()


HTML_TEMPLATE = """
<!doctype html>
<html>
  <head>
    <meta charset="utf-8" />
    <title>AI-Sec Scanner</title>
    <style>
      body { font-family: Inter, Arial, sans-serif; max-width: 1250px; margin: 24px auto; background: #0d1117; color: #e6edf3; }
      .card { background: #161b22; border: 1px solid #30363d; border-radius: 12px; padding: 14px; margin-bottom: 12px; }
      input, textarea, button, select { width: 100%; margin: 6px 0; padding: 10px; border: 1px solid #30363d; border-radius: 8px; background: #0d1117; color: #e6edf3; }
      button { cursor: pointer; background: #238636; border-color: #238636; }
      button.secondary { background: #30363d; border-color: #30363d; }
      .grid { display: grid; grid-template-columns: repeat(3, 1fr); gap: 12px; }
      .grid2 { display: grid; grid-template-columns: 1fr 1fr; gap: 12px; }
      .small { color: #8b949e; font-size: 12px; }
      .bar { width: 100%; background: #21262d; border-radius: 8px; overflow: hidden; height: 12px; }
      .fill { height: 12px; background: #2ea043; }
      table { width: 100%; border-collapse: collapse; font-size: 13px; }
      th, td { border: 1px solid #30363d; padding: 8px; text-align: left; }
      .stats { display: grid; grid-template-columns: repeat(4, 1fr); gap: 12px; }
      .stat { background: #0d1117; border: 1px solid #30363d; border-radius: 10px; padding: 10px; }
      .right { text-align: right; }
      .mono { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12px; }
    </style>
  </head>
  <body>
    <h1>AI-Sec Scanner Control Center</h1>

    <div class="card stats">
      <div class="stat"><div class="small">Total Jobs</div><div id="statTotal">0</div></div>
      <div class="stat"><div class="small">Running</div><div id="statRunning">0</div></div>
      <div class="stat"><div class="small">Done</div><div id="statDone">0</div></div>
      <div class="stat"><div class="small">Failed</div><div id="statFailed">0</div></div>
    </div>

    <form method="post" action="/scan" class="card">
      <div class="grid2">
        <div>
          <label>Single domain</label>
          <input name="domain" placeholder="example.com" />
        </div>
        <div>
          <label>Multiple domains (one per line)</label>
          <textarea name="domains_blob" rows="4" placeholder="example.com\napi.example.com"></textarea>
        </div>
      </div>

      <div class="grid">
        <div><label>Threads</label><input type="number" name="threads" value="{{defaults.threads}}" /></div>
        <div><label>Rate limit</label><input type="number" name="rate_limit" value="{{defaults.rate_limit}}" /></div>
        <div><label>Workers</label><input type="number" name="workers" value="{{defaults.workers}}" /></div>
        <div><label>Iterations</label><input type="number" name="iterations" value="{{defaults.iterations}}" /></div>
        <div><label>Confidence threshold</label><input type="number" step="0.01" name="confidence_threshold" value="{{defaults.confidence_threshold}}" /></div>
        <div><label>LLM Provider</label>
          <select name="llm_provider">
            <option value="auto">auto</option>
            <option value="groq">groq</option>
            <option value="cerebras">cerebras</option>
          </select>
        </div>
      </div>

      <div class="grid2">
        <label><input type="checkbox" name="resume" checked /> Resume</label>
        <label><input type="checkbox" name="autonomous" checked /> Autonomous</label>
        <label><input type="checkbox" name="web_intel" checked /> Web Intel (Tavily)</label>
      </div>

      <button type="submit">Start Scan</button>
      <p class="small">Uses .env defaults and launches scanner as background jobs with live updates.</p>
    </form>

    <div class="card">
      <div class="right small">Auto-refresh <input id="autoRefresh" type="checkbox" checked style="width:auto;vertical-align:middle;" /> every <input id="refreshMs" type="number" value="2000" style="width:90px;display:inline;" /> ms</div>
      <h2>Jobs</h2>
      <table id="jobsTable">
        <tr><th>Job</th><th>Status</th><th>Progress</th><th>Phase</th><th>Domains</th><th>Return</th><th>Actions</th></tr>
      </table>
    </div>

    <script>
      function statusBadge(status) {
        if (status === "running") return "🟢 running";
        if (status === "done") return "✅ done";
        if (status === "failed") return "❌ failed";
        if (status === "stopped") return "🛑 stopped";
        return status || "unknown";
      }

      async function stopJob(jobId) {
        await fetch(`/api/job/${jobId}/stop`, { method: "POST" });
        await refreshJobs();
      }

      function renderStats(rows) {
        document.getElementById("statTotal").textContent = rows.length;
        document.getElementById("statRunning").textContent = rows.filter(r => r.status === "running").length;
        document.getElementById("statDone").textContent = rows.filter(r => r.status === "done").length;
        document.getElementById("statFailed").textContent = rows.filter(r => r.status === "failed" || r.status === "stopped").length;
      }

      async function refreshJobs() {
        const res = await fetch("/api/jobs");
        if (!res.ok) return;
        const data = await res.json();
        const rows = Object.entries(data).map(([jobId, row]) => ({ jobId, ...row }));
        rows.sort((a, b) => (b.started_at || 0) - (a.started_at || 0));

        renderStats(rows);
        const table = document.getElementById("jobsTable");
        table.innerHTML = "<tr><th>Job</th><th>Status</th><th>Progress</th><th>Phase</th><th>Domains</th><th>Return</th><th>Actions</th></tr>";
        rows.forEach((row) => {
          const tr = document.createElement("tr");
          const stopBtn = row.status === "running"
            ? `<button class='secondary' style='width:auto' onclick='stopJob("${row.jobId}")'>Stop</button>`
            : "";
          tr.innerHTML = `
            <td class='mono'>${row.jobId}</td>
            <td>${statusBadge(row.status)}</td>
            <td><div class='bar'><div class='fill' style='width:${row.progress || 0}%'></div></div>${row.progress || 0}%</td>
            <td>${row.phase || ""}</td>
            <td>${(row.domains || []).join(", ")}</td>
            <td>${row.return_code ?? ""}</td>
            <td><a href='/job/${row.jobId}'>Open</a> ${stopBtn}</td>
          `;
          table.appendChild(tr);
        });
      }

      async function loop() {
        const auto = document.getElementById("autoRefresh").checked;
        if (auto) await refreshJobs();
        const delay = Math.max(500, parseInt(document.getElementById("refreshMs").value || "2000", 10));
        setTimeout(loop, delay);
      }

      refreshJobs();
      loop();
    </script>
  </body>
</html>
"""


JOB_TEMPLATE = """
<!doctype html>
<html>
  <head>
    <meta charset="utf-8" />
    <title>Job {{job.job_id}}</title>
    <style>
      body { font-family: Inter, Arial, sans-serif; max-width: 1300px; margin: 24px auto; background: #0d1117; color: #e6edf3; }
      .card { background: #161b22; border: 1px solid #30363d; border-radius: 12px; padding: 14px; margin-bottom: 12px; }
      .bar { width: 100%; background: #21262d; border-radius: 8px; overflow: hidden; height: 14px; }
      .fill { height: 14px; background: #2ea043; width: 0%; transition: width 0.35s ease; }
      .grid { display: grid; grid-template-columns: 1fr 1fr; gap: 12px; }
      .grid3 { display: grid; grid-template-columns: repeat(3, 1fr); gap: 12px; }
      pre { background: #0d1117; border: 1px solid #30363d; color: #e6edf3; padding: 10px; overflow: auto; max-height: 420px; }
      table { width: 100%; border-collapse: collapse; font-size: 13px; }
      th, td { border: 1px solid #30363d; padding: 7px; text-align: left; }
      input, select, button { background: #0d1117; color: #e6edf3; border: 1px solid #30363d; border-radius: 8px; padding: 8px; }
      button { cursor: pointer; }
      .small { color: #8b949e; font-size: 12px; }
    </style>
  </head>
  <body>
    <p><a href="/">Back</a></p>

    <div class="card">
      <h2>Job <span class="small">{{job.job_id}}</span></h2>
      <p>Status: <span id="status">{{job.status}}</span> | Return code: <span id="rcode">{{job.return_code}}</span> | Phase: <span id="phase">{{job.phase}}</span></p>
      <div class="bar"><div id="progressFill" class="fill"></div></div>
      <p><strong id="progressText">{{job.progress}}%</strong></p>
      <p class="small">Command: {{" ".join(job.command)}}</p>
      <div>
        <button id="stopBtn" onclick="stopJob()">Stop Job</button>
      </div>
    </div>

    <div class="card grid3">
      <div><label>Auto refresh</label> <input id="autoRefresh" type="checkbox" checked /></div>
      <div><label>Refresh ms</label> <input id="refreshMs" type="number" value="1500" /></div>
      <div><label>Severity filter</label>
        <select id="sevFilter">
          <option value="all">all</option>
          <option value="critical">critical</option>
          <option value="high">high</option>
          <option value="medium">medium</option>
          <option value="low">low</option>
        </select>
      </div>
    </div>

    <div class="grid">
      <div class="card">
        <h3>Severity</h3>
        <pre id="severityBox">{}</pre>
      </div>
      <div class="card">
        <h3>Confidence</h3>
        <pre id="confidenceBox">{}</pre>
      </div>
    </div>

    <div class="card">
      <h3>Top Findings</h3>
      <table id="topTable">
        <tr><th>Domain</th><th>Confidence</th><th>Severity</th><th>Template</th><th>Matched</th></tr>
      </table>
    </div>

    <div class="card">
      <h3>Agent Decisions</h3>
      <label class="small"><input id="autoscrollAgent" type="checkbox" checked /> autoscroll</label>
      <pre id="agentBox"></pre>
    </div>

    <div class="grid">
      <div class="card">
        <h3>Live STDOUT</h3>
        <label class="small"><input id="autoscrollOut" type="checkbox" checked /> autoscroll</label>
        <pre id="stdoutBox"></pre>
      </div>
      <div class="card">
        <h3>Live STDERR</h3>
        <label class="small"><input id="autoscrollErr" type="checkbox" checked /> autoscroll</label>
        <pre id="stderrBox"></pre>
      </div>
    </div>

    <script>
      const jobId = "{{job.job_id}}";

      async function stopJob() {
        await fetch(`/api/job/${jobId}/stop`, { method: "POST" });
      }

      function renderTopFindings(rows) {
        const filter = document.getElementById("sevFilter").value;
        const table = document.getElementById("topTable");
        table.innerHTML = "<tr><th>Domain</th><th>Confidence</th><th>Severity</th><th>Template</th><th>Matched</th></tr>";
        rows
          .filter((row) => filter === "all" || (row.severity || "") === filter)
          .forEach((row) => {
            const tr = document.createElement("tr");
            const confidence = (row.confidence !== undefined && row.confidence !== null) ? row.confidence : "";
            tr.innerHTML = `<td>${row.domain || ""}</td><td>${confidence}</td><td>${row.severity || ""}</td><td>${row.template || ""}</td><td>${row.matched || ""}</td>`;
            table.appendChild(tr);
          });
      }

      function updateLog(id, text, autoscrollId) {
        const el = document.getElementById(id);
        el.textContent = text || "";
        if (document.getElementById(autoscrollId).checked) {
          el.scrollTop = el.scrollHeight;
        }
      }

      function renderAgentEvents(events) {
        const text = (events || []).map((ev) => {
          const t = ev.ts ? new Date(ev.ts * 1000).toLocaleTimeString() : "--:--:--";
          return `[${t}] [${ev.type || "agent"}] ${ev.message || ""}`;
        }).join("\n");
        updateLog("agentBox", text, "autoscrollAgent");
      }

      async function refresh() {
        try {
          const res = await fetch(`/api/job/${jobId}`);
          if (!res.ok) {
            updateLog("stderrBox", `Failed to load job data (HTTP ${res.status})`, "autoscrollErr");
            return;
          }
          const data = await res.json();

          document.getElementById("status").textContent = data.job.status;
          document.getElementById("rcode").textContent = data.job.return_code;
          document.getElementById("phase").textContent = data.job.phase;
          document.getElementById("progressText").textContent = `${data.job.progress}%`;
          document.getElementById("progressFill").style.width = `${data.job.progress}%`;

          const stopBtn = document.getElementById("stopBtn");
          stopBtn.disabled = data.job.status !== "running";

          document.getElementById("severityBox").textContent = JSON.stringify(data.dashboard.severity, null, 2);
          document.getElementById("confidenceBox").textContent = JSON.stringify(data.dashboard.confidence, null, 2);
          renderTopFindings(data.dashboard.top_findings || []);
          renderAgentEvents(data.job.agent_events || []);

          updateLog("stdoutBox", data.job.stdout || "", "autoscrollOut");
          updateLog("stderrBox", data.job.stderr || "", "autoscrollErr");
        } catch (err) {
          updateLog("stderrBox", `Job refresh error: ${String(err)}`, "autoscrollErr");
        }
      }

      async function loop() {
        if (document.getElementById("autoRefresh").checked) {
          await refresh();
        }
        const delay = Math.max(500, parseInt(document.getElementById("refreshMs").value || "1500", 10));
        setTimeout(loop, delay);
      }

      document.getElementById("sevFilter").addEventListener("change", refresh);
      refresh();
      loop();
    </script>
  </body>
</html>
"""


def _append_limited(current: str, text: str, limit: int = 200000) -> str:
    merged = current + text
    if len(merged) > limit:
        return merged[-limit:]
    return merged


def _update_progress(job: Job, line: str) -> None:
    phase_match = re.search(r"\[Phase\s+(\d+)\]", line)
    if phase_match:
        phase_num = int(phase_match.group(1))
        job.phase = line.strip()
        job.progress = max(job.progress, PHASE_PROGRESS.get(phase_num, job.progress))
        return

    iter_match = re.search(r"\[Iterative\]\s+Cycle\s+(\d+)/(\d+)", line)
    if iter_match:
        idx = int(iter_match.group(1))
        total = max(1, int(iter_match.group(2)))
        job.phase = f"Iterative cycle {idx}/{total}"
        iter_progress = 92 + int((idx / total) * 7)
        job.progress = max(job.progress, min(99, iter_progress))
        return

    if "Scan completed" in line:
        job.phase = "Complete"
        job.progress = 100


def _capture_agent_event(job: Job, line: str) -> None:
    text = line.strip()
    if not text:
        return

    event_type = ""
    if "Deep Agents SDK detected" in text:
        event_type = "planner_engine"
    elif "Deep Agents available but disabled for current provider/model" in text:
        event_type = "planner_engine"
    elif "Autonomous plan:" in text:
        event_type = "planner"
    elif "Critic overrides next action:" in text:
        event_type = "critic_override"
    elif "LLM critic below confidence gate" in text:
        event_type = "critic_gate"
    elif "Decision agent selected next action:" in text:
        event_type = "decision"
    elif "Autonomous reloop triggered" in text:
        event_type = "reloop"
    elif "Reloop blocked by autonomy cycle cap" in text:
        event_type = "guardrail"

    if not event_type:
        return

    event = {
        "ts": time.time(),
        "type": event_type,
        "message": text,
    }
    job.agent_events.append(event)
    if len(job.agent_events) > 250:
        job.agent_events = job.agent_events[-250:]


def _stream_reader(job: Job, pipe, stream_name: str) -> None:
    try:
        for line in iter(pipe.readline, ""):
            if not line:
                break
            with JOBS_LOCK:
                if stream_name == "stdout":
                    job.stdout = _append_limited(job.stdout, line)
                    _update_progress(job, line)
                    _capture_agent_event(job, line)
                else:
                    job.stderr = _append_limited(job.stderr, line)
                _capture_agent_event(job, line)
            if job.log_file:
                try:
                    with job.log_file.open("a", encoding="utf-8", errors="ignore") as lf:
                        lf.write(line)
                except OSError:
                    pass
    finally:
        pipe.close()


def _run_job(job: Job) -> None:
    with JOBS_LOCK:
        job.status = "running"
        job.phase = "starting"
        job.progress = max(job.progress, 1)
        job.started_at = time.time()
        job.log_file = DEFAULT_OUTPUT_DIR / f"job_{job.job_id}.log"

    DEFAULT_OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

    process = subprocess.Popen(
        job.command,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        bufsize=1,
        preexec_fn=os.setsid,
    )

    with JOBS_LOCK:
        JOB_PROCESSES[job.job_id] = process

    stdout_thread = threading.Thread(target=_stream_reader, args=(job, process.stdout, "stdout"), daemon=True)
    stderr_thread = threading.Thread(target=_stream_reader, args=(job, process.stderr, "stderr"), daemon=True)
    stdout_thread.start()
    stderr_thread.start()

    return_code = process.wait()
    stdout_thread.join(timeout=3)
    stderr_thread.join(timeout=3)

    with JOBS_LOCK:
        job.return_code = return_code
        if job.stop_requested:
            job.status = "stopped"
            job.phase = "Stopped by user"
        else:
            job.status = "done" if return_code == 0 else "failed"
            job.phase = "Complete" if return_code == 0 else "Failed"
        job.progress = 100 if return_code == 0 else max(job.progress, 95)
        job.ended_at = time.time()
        JOB_PROCESSES.pop(job.job_id, None)

    if job.domains_file and job.domains_file.exists():
        try:
            job.domains_file.unlink()
        except OSError:
            pass

    _save_jobs()


def _build_dashboard(job: Job) -> dict:
    severity_total: Dict[str, int] = {}
    confidence_total = {"high": 0, "medium": 0, "low": 0}
    top_findings = []
    target_breakdown = []

    for domain in job.domains:
        target_dir = job.output_dir / safe_target_name(domain)
        scored_path = target_dir / "findings_scored.json"
        per_target_total = 0

        for line in read_lines(scored_path):
            try:
                finding = json.loads(line)
            except json.JSONDecodeError:
                continue

            per_target_total += 1
            info = finding.get("info") or {}
            severity = str(info.get("severity", "unknown")).lower()
            severity_total[severity] = severity_total.get(severity, 0) + 1

            confidence = float(finding.get("confidence", 0.0))
            if confidence >= 0.75:
                confidence_total["high"] += 1
            elif confidence >= 0.5:
                confidence_total["medium"] += 1
            else:
                confidence_total["low"] += 1

            top_findings.append(
                {
                    "domain": domain,
                    "confidence": round(confidence, 3),
                    "severity": severity,
                    "template": finding.get("template-id", ""),
                    "matched": finding.get("matched-at", finding.get("host", "")),
                }
            )

        target_breakdown.append(
            {
                "domain": domain,
                "total_findings": per_target_total,
                "output_path": str(target_dir),
            }
        )

    top_findings.sort(key=lambda item: item.get("confidence", 0), reverse=True)

    return {
        "severity": severity_total,
        "confidence": confidence_total,
        "top_findings": top_findings[:50],
        "targets": target_breakdown,
    }


@app.get("/")
def home():
    with JOBS_LOCK:
        jobs = list(JOBS.values())[::-1]
    defaults = {
        "threads": DEFAULT_THREADS,
        "rate_limit": DEFAULT_RATE_LIMIT,
        "workers": DEFAULT_WORKERS,
        "iterations": DEFAULT_ITERATIONS,
        "confidence_threshold": DEFAULT_CONFIDENCE_THRESHOLD,
    }
    return render_template_string(HTML_TEMPLATE, jobs=jobs, defaults=defaults)


@app.post("/scan")
def start_scan():
    domain = (request.form.get("domain") or "").strip()
    blob = request.form.get("domains_blob") or ""
    threads = int(request.form.get("threads", str(DEFAULT_THREADS)))
    rate_limit = int(request.form.get("rate_limit", str(DEFAULT_RATE_LIMIT)))
    iterations = int(request.form.get("iterations", str(DEFAULT_ITERATIONS)))
    workers = int(request.form.get("workers", str(DEFAULT_WORKERS)))
    confidence_threshold = float(request.form.get("confidence_threshold", str(DEFAULT_CONFIDENCE_THRESHOLD)))
    llm_provider = (request.form.get("llm_provider") or "auto").strip()

    domains = []
    if domain:
        normalized = normalize_domain(domain)
        if normalized:
            domains.append(normalized)

    for line in blob.splitlines():
        normalized = normalize_domain(line)
        if normalized and normalized not in domains:
            domains.append(normalized)

    if not domains:
        return jsonify({"error": "No valid domains"}), 400

    output_dir = DEFAULT_OUTPUT_DIR
    output_dir.mkdir(parents=True, exist_ok=True)
    domains_file = output_dir / f"ui_domains_{uuid.uuid4().hex}.txt"
    domains_file.write_text("\n".join(domains) + "\n", encoding="utf-8")

    command = [
        "python3",
        "scanner.py",
        "-l",
        str(domains_file),
        "--threads",
        str(max(1, threads)),
        "--rate-limit",
        str(max(1, rate_limit)),
        "--workers",
        str(max(1, workers)),
        "--iterations",
        str(max(0, iterations)),
        "--confidence-threshold",
        str(max(0.0, min(1.0, confidence_threshold))),
        "--llm-provider",
        llm_provider if llm_provider in {"auto", "groq", "cerebras"} else "auto",
        "--resume",
    ]

    if "autonomous" not in request.form:
        command.append("--disable-autonomy")
    if "web_intel" not in request.form:
        command.append("--disable-web-intel")
    if "resume" not in request.form:
        command = [arg for arg in command if arg != "--resume"]

    job_id = uuid.uuid4().hex[:12]
    job = Job(job_id=job_id, command=command, domains=domains, output_dir=output_dir)
    job.domains_file = domains_file
    with JOBS_LOCK:
        JOBS[job_id] = job

    _save_jobs()
    thread = threading.Thread(target=_run_job, args=(job,), daemon=True)
    thread.start()

    return redirect(url_for("job_detail", job_id=job_id))


@app.get("/job/<job_id>")
def job_detail(job_id: str):
    with JOBS_LOCK:
        job = JOBS.get(job_id)
    if not job:
        return jsonify({"error": "job not found"}), 404

    return render_template_string(JOB_TEMPLATE, job=job)


@app.get("/api/jobs")
def api_jobs():
    with JOBS_LOCK:
        payload = {
            job_id: {
                "status": job.status,
                "return_code": job.return_code,
                "domains": job.domains,
                "progress": job.progress,
                "phase": job.phase,
                "started_at": job.started_at,
                "ended_at": job.ended_at,
            }
            for job_id, job in JOBS.items()
        }
    return jsonify(payload)


@app.get("/api/job/<job_id>")
def api_job(job_id: str):
    with JOBS_LOCK:
        job = JOBS.get(job_id)
    if not job:
        return jsonify({"error": "job not found"}), 404

    stdout = job.stdout
    stderr = job.stderr
    if not stdout and job.log_file and job.log_file.exists():
        try:
            stdout = job.log_file.read_text(encoding="utf-8", errors="ignore")[-200000:]
        except OSError:
            pass

    payload = {
        "job": {
            "job_id": job.job_id,
            "status": job.status,
            "return_code": job.return_code,
            "domains": job.domains,
            "progress": job.progress,
            "phase": job.phase,
            "stdout": stdout,
            "stderr": stderr,
            "started_at": job.started_at,
            "ended_at": job.ended_at,
            "stop_requested": job.stop_requested,
            "agent_events": job.agent_events,
        },
        "dashboard": _build_dashboard(job),
    }
    return jsonify(payload)


@app.post("/api/job/<job_id>/stop")
def api_stop_job(job_id: str):
    with JOBS_LOCK:
        job = JOBS.get(job_id)
        process = JOB_PROCESSES.get(job_id)
    if not job:
        return jsonify({"error": "job not found"}), 404
    if not process or process.poll() is not None:
        return jsonify({"status": "not-running"})

    try:
        os.killpg(os.getpgid(process.pid), signal.SIGTERM)
        with JOBS_LOCK:
            job.stop_requested = True
            job.phase = "Stopping..."
        return jsonify({"status": "stopping"})
    except Exception as exc:
        return jsonify({"status": "error", "error": str(exc)}), 500


def main() -> None:
    app.run(host=APP_HOST, port=APP_PORT, debug=False)
