# Final Security Report - www.kulobalhealth.com

Generated: 2026-03-16T15:30:25.097399+00:00

## Metrics

- subdomains_count: 1
- alive_hosts_count: 1
- all_urls_count: 201
- filtered_urls_count: 90
- params_count: 66
- alive_params_count: 66
- findings_count: 0
- high_value_candidates_count: 66

## Findings

- total findings: 0
- severity: {}
- confidence: {'avg': 0.0, 'max': 0.0, 'high_confidence': 0}
- safe checks: {'enabled': True, 'count': 68, 'severity': {'critical': 0, 'high': 0, 'medium': 1, 'low': 0, 'info': 67, 'unknown': 0}, 'files': {'safe_checks': 'output/www.kulobalhealth.com/safe_checks.jsonl', 'summary': 'output/www.kulobalhealth.com/safe_checks_summary.json', 'tech_fingerprint': 'output/www.kulobalhealth.com/tech_fingerprint.txt', 'waf_detection': 'output/www.kulobalhealth.com/waf_detection.txt'}}
- iterative: {'iterations_run': 1, 'new_urls': 0, 'new_params': 0, 'new_findings': 0}
- critic: {'target': 'www.kulobalhealth.com', 'coverage_score': 0.9, 'gaps': ['limited payload depth in vulnerability testing', 'absence of authenticated session scanning'], 'recommended_action': 'reloop', 'recommended_action_source': 'llm', 'loop_count': 2, 'max_autonomy_cycles': 2, 'metrics_snapshot': {'subdomains_count': 1, 'alive_hosts_count': 1, 'all_urls_count': 201, 'filtered_urls_count': 90, 'params_count': 66, 'alive_params_count': 66, 'findings_count': 0, 'high_value_candidates_count': 66}, 'heuristic': {'recommended_action': 'report', 'gaps': ['No validated findings yet']}, 'llm': {'recommended_action': 'reloop', 'confidence': 0.66, 'rationale': 'No findings despite 66 high‑value parameters; additional crawling may uncover hidden endpoints or new parameters that current coverage missed.', 'gaps': ['limited payload depth in vulnerability testing', 'absence of authenticated session scanning'], 'raw': {'recommended_action': 'reloop', 'confidence': 0.66, 'rationale': 'No findings despite 66 high‑value parameters; additional crawling may uncover hidden endpoints or new parameters that current coverage missed.', 'gaps': ['limited payload depth in vulnerability testing', 'absence of authenticated session scanning']}}, 'confidence_gate': 0.35}
- endpoint intelligence summary: {'filtered_urls': 90, 'alive_params': 66, 'high_value_candidates': 66}

## Analyst Guidance

- status: no_validated_findings
- summary: Automated checks completed without validated vulnerabilities; additional targeted manual verification is recommended.
- gaps: ['limited payload depth in vulnerability testing', 'absence of authenticated session scanning']
- next actions:
  - Run manual authenticated flow testing if in-scope
  - Expand crawling depth and include JS endpoint extraction
  - Prioritize API/auth/admin endpoints with manual parameter tampering
  - Run focused open-redirect checks on callback/next/url parameters
  - Run targeted open-redirect and callback parameter validation checks

## Autonomous Plan

```json
{
  "run_subdomain_enum": true,
  "run_dirsearch": true,
  "run_vuln_scan": true,
  "nuclei_severity": "low,medium,high,critical",
  "search_queries": [
    "site:kulobalhealth.com intitle:login",
    "site:kulobalhealth.com inurl:admin",
    "site:kulobalhealth.com inurl:dashboard",
    "site:kulobalhealth.com inurl:api",
    "site:kulobalhealth.com filetype:php inurl:id=",
    "site:kulobalhealth.com filetype:aspx inurl:id=",
    "site:kulobalhealth.com inurl:.well-known",
    "site:kulobalhealth.com inurl:sitemap.xml",
    "site:kulobalhealth.com inurl:robots.txt",
    "kulobalhealth.com tech stack",
    "kulobalhealth.com wordpress",
    "kulobalhealth.com \"Powered by\"",
    "kulobalhealth.com \"ASP.NET\"",
    "kulobalhealth.com \"PHP\"",
    "kulobalhealth.com \"login\" \"reset\"",
    "kulobalhealth.com \"api/v1\"",
    "kulobalhealth.com \"swagger\"",
    "kulobalhealth.com \"openapi\""
  ],
  "notes": [
    "Start with passive subdomain enumeration (crt.sh, DNSDumpster, public CT logs) to keep noise low.",
    "Run dirsearch with a focused wordlist (common admin, api, health, patient, portal, static, assets) and limit depth to 2 to reduce scan cost.",
    "Prioritize scanning parameterized endpoints discovered via search queries and sitemap/robots parsing.",
    "Use Nuclei with templates limited to medium, high, and critical severity to avoid low\u2011severity false positives.",
    "Throttle requests (e.g., 2\u20115 rps) and respect robots.txt to stay within responsible disclosure guidelines.",
    "Log all discovered URLs and parameters for manual validation before reporting.",
    "If a bug bounty program is not publicly listed, treat the target as out\u2011of\u2011scope for public disclosure; only perform testing if explicit permission is obtained.",
    "Autonomous refinement: broadened severity scope and forced deeper endpoint discovery due to zero findings.",
    "Autonomous refinement: broadened severity scope and forced deeper endpoint discovery due to zero findings."
  ]
}
```
