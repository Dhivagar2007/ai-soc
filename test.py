#!/usr/bin/env python3
"""
==============================================================================
  AI-POWERED SOC BACKEND — Multi-Level Automated Security Operations Center
  Powered by Google Gemini API
  FIXED VERSION: ReDoS protection, concurrency fixes, API security, improved prompts
==============================================================================
  Architecture:
    L1 Analyst  → Alert Triage, Log Parsing, IP Extraction, Basic Classification
    L2 Analyst  → Deep Correlation, Attack Pattern Analysis, TTP Mapping (MITRE)
    L3 Analyst  → Threat Intel, Incident Response Plan, Forensic Summary
    SOC Manager → Executive Summary, KPIs, Blocked IP List Export

  Usage:
    pip install flask flask-cors google-generativeai gunicorn sqlite3
    export GEMINI_API_KEY='your-key-here'
    export API_SECRET_KEY='your-secret-key'  # Optional, for API authentication
    python soc_backend.py

  API Endpoints:
    POST /api/analyze          → Full multi-level analysis (requires API key)
    POST /api/block-ip         → Block an IP address (requires API key)
    GET  /api/blocked-ips      → List all blocked IPs (requires API key)
    DELETE /api/unblock-ip     → Unblock an IP (requires API key)
    POST /api/upload-logs      → Upload raw log file for batch processing (requires API key)
    GET  /api/dashboard        → Dashboard stats (public)
    GET  /api/alerts           → Get alert history (public)
    POST /api/clear-alerts     → Clear alert history (requires API key)
==============================================================================
"""
from dotenv import load_dotenv
import os
import json
import re
import time
import hashlib
import logging
import sqlite3
import secrets
from datetime import datetime, timedelta
from collections import defaultdict, Counter
from contextlib import contextmanager
from functools import wraps
from flask import Flask, request, jsonify
from flask_cors import CORS
import google as genai

load_dotenv()
# ─────────────────────────────────────────────
#  CONFIGURATION
# ─────────────────────────────────────────────
API_SECRET_KEY = os.environ.get("API_SECRET_KEY", None)  # Optional API key for security
GEMINI_MODEL   = "gemini-2.0-flash"   # Free-tier model

# Rate limiting (free tier)
RATE_LIMIT_PER_MINUTE  = 14   # Gemini free: 15 RPM — leave buffer
RATE_LIMIT_PER_DAY     = 1400 # Gemini free: 1500 RPD — leave buffer
REQUEST_LOG_FILE       = "request_log.json"
DATABASE_FILE          = "soc_backend.db"

app = Flask(__name__)
CORS(app, resources={r"/api/*": {"origins": "*", "allow_headers": ["X-API-Key", "Content-Type"]}})

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s"
)
log = logging.getLogger(__name__)

# ─────────────────────────────────────────────
#  DATABASE SETUP (SQLite for concurrency safety)
# ─────────────────────────────────────────────
def init_database():
    """Initialize SQLite database tables."""
    with get_db() as conn:
        conn.execute('''
            CREATE TABLE IF NOT EXISTS blocked_ips (
                ip TEXT PRIMARY KEY,
                reason TEXT,
                analyst TEXT,
                blocked_at TEXT,
                status TEXT
            )
        ''')
        conn.execute('''
            CREATE TABLE IF NOT EXISTS alerts (
                id TEXT PRIMARY KEY,
                timestamp TEXT,
                log_hash TEXT,
                status TEXT,
                severity TEXT,
                summary TEXT,
                auto_blocked TEXT,
                full_analysis TEXT
            )
        ''')
        conn.execute('''
            CREATE TABLE IF NOT EXISTS rate_requests (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp REAL,
                request_type TEXT
            )
        ''')
        conn.commit()

@contextmanager
def get_db():
    """Context manager for database connections."""
    conn = sqlite3.connect(DATABASE_FILE)
    conn.row_factory = sqlite3.Row
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()

# Initialize database on startup
init_database()

# ─────────────────────────────────────────────
#  API KEY AUTHENTICATION (Optional but recommended)
# ─────────────────────────────────────────────
def require_api_key(f):
    """Decorator to require API key for sensitive endpoints."""
    @wraps(f)
    def decorated(*args, **kwargs):
        if API_SECRET_KEY:
            auth_header = request.headers.get('X-API-Key')
            if not auth_header or auth_header != API_SECRET_KEY:
                return jsonify({'error': 'Invalid or missing API key'}), 401
        return f(*args, **kwargs)
    return decorated

# ─────────────────────────────────────────────
#  GEMINI CLIENT SETUP (NEW SDK - FIXED)
# ─────────────────────────────────────────────
from google import genai

GEMINI_API_KEY = os.getenv("GEMINI_API_KEY")
print(GEMINI_API_KEY)  # Should print your key
if not GEMINI_API_KEY:
    raise ValueError("❌ GEMINI_API_KEY not set in environment")

client = genai.Client(api_key=GEMINI_API_KEY)

# ─────────────────────────────────────────────
#  RATE LIMITER (Fixed: uses SQLite for persistence)
# ─────────────────────────────────────────────
class RateLimiter:
    def __init__(self):
        self._cleanup_old_records()

    def _cleanup_old_records(self):
        """Remove records older than 24 hours."""
        now = time.time()
        with get_db() as conn:
            conn.execute('DELETE FROM rate_requests WHERE timestamp < ?', (now - 86400,))
            conn.commit()

    def check(self):
        """Check if rate limit is exceeded."""
        now = time.time()
        minute_ago = now - 60
        day_ago = now - 86400
        
        with get_db() as conn:
            minute_count = conn.execute(
                'SELECT COUNT(*) as cnt FROM rate_requests WHERE timestamp > ?',
                (minute_ago,)
            ).fetchone()['cnt']
            
            day_count = conn.execute(
                'SELECT COUNT(*) as cnt FROM rate_requests WHERE timestamp > ?',
                (day_ago,)
            ).fetchone()['cnt']
        
        if minute_count >= RATE_LIMIT_PER_MINUTE:
            return False, f"Rate limit: too many requests per minute. Try again in a moment."
        if day_count >= RATE_LIMIT_PER_DAY:
            return False, "Daily API quota exhausted. Reset at midnight PST."
        return True, "ok"

    def record(self, request_type='gemini'):
        """Record an API request."""
        now = time.time()
        with get_db() as conn:
            conn.execute(
                'INSERT INTO rate_requests (timestamp, request_type) VALUES (?, ?)',
                (now, request_type)
            )
            conn.commit()

    def stats(self):
        """Get current rate limit statistics."""
        now = time.time()
        minute_ago = now - 60
        day_ago = now - 86400
        
        with get_db() as conn:
            minute_count = conn.execute(
                'SELECT COUNT(*) as cnt FROM rate_requests WHERE timestamp > ?',
                (minute_ago,)
            ).fetchone()['cnt']
            
            day_count = conn.execute(
                'SELECT COUNT(*) as cnt FROM rate_requests WHERE timestamp > ?',
                (day_ago,)
            ).fetchone()['cnt']
        
        return {
            "minute_used": minute_count,
            "minute_limit": RATE_LIMIT_PER_MINUTE,
            "day_used": day_count,
            "day_limit": RATE_LIMIT_PER_DAY,
        }

rate_limiter = RateLimiter()

# ─────────────────────────────────────────────
#  SAFE REGEX PATTERNS (ReDoS Protection)
# ─────────────────────────────────────────────
def safe_regex_search(pattern, text, max_length=500):
    """
    Safely search regex with length limit to prevent ReDoS attacks.
    Only search first N characters of the text.
    """
    if len(text) > max_length:
        text = text[:max_length]
    return pattern.search(text)

IP_PATTERN = re.compile(r'\b(?:\d{1,3}\.){3}\d{1,3}\b')
TIMESTAMP_PATS = [
    re.compile(r'\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}'),
    re.compile(r'\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}'),
    re.compile(r'\d{2}/\w{3}/\d{4}:\d{2}:\d{2}:\d{2}'),
]
HTTP_STATUS_PAT = re.compile(r'\b([1-5]\d{2})\b')
HTTP_METHOD_PAT = re.compile(r'\b(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS|CONNECT|TRACE)\b')
URL_PATH_PAT = re.compile(r'"(?:GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)\s+([^\s"]+)')

# Fixed: Optimized regex to prevent catastrophic backtracking
# Instead of complex OR patterns, break them into separate checks
SQL_INJECT_KEYWORDS = ['union select', 'drop table', 'insert into', "'--", " or 1=1", "xp_cmdshell", "exec ("]
XSS_KEYWORDS = ['<script', 'javascript:', 'onerror=', 'onload=', 'alert(']
PATH_TRAV_KEYWORDS = ['../', '..\\', '%2e%2e%2f', '%252e']
BRUTE_FORCE_KWORDS = ['failed password', 'authentication failure', 'invalid credentials',
                       'login failed', 'bad password', 'unauthorized', '401']

def safe_keyword_check(text, keywords):
    """Check for keywords safely without regex backtracking."""
    text_lower = text.lower()
    for keyword in keywords:
        if keyword in text_lower:
            return True
    return False

# ─────────────────────────────────────────────
#  LOG PARSER (L1 Pre-processing) - Fixed with safe checks
# ─────────────────────────────────────────────
def parse_logs(raw_text: str) -> dict:
    """L1: Extract structured data from raw logs with ReDoS protection."""
    lines = [l.strip() for l in raw_text.strip().splitlines() if l.strip()]
    total = len(lines)

    ip_counter = Counter()
    status_counter = Counter()
    method_counter = Counter()
    attack_flags = defaultdict(list)
    suspicious_ips = set()
    brute_lines = []
    timestamps = []
    suspicious_uas = []

    for i, line in enumerate(lines):
        # IPs
        for ip in IP_PATTERN.findall(line):
            ip_counter[ip] += 1

        # HTTP status
        for s in HTTP_STATUS_PAT.findall(line):
            status_counter[s] += 1

        # HTTP methods
        for m in HTTP_METHOD_PAT.findall(line):
            method_counter[m] += 1

        # Timestamps - safe search with length limit
        for pat in TIMESTAMP_PATS:
            match = safe_regex_search(pat, line, 200)
            if match:
                timestamps.append(match.group())
                break

        # Attack signatures - using safe keyword checks
        if safe_keyword_check(line, SQL_INJECT_KEYWORDS):
            attack_flags['sql_injection'].append(i)
            for ip in IP_PATTERN.findall(line):
                suspicious_ips.add(ip)

        if safe_keyword_check(line, XSS_KEYWORDS):
            attack_flags['xss'].append(i)
            for ip in IP_PATTERN.findall(line):
                suspicious_ips.add(ip)

        if safe_keyword_check(line, PATH_TRAV_KEYWORDS):
            attack_flags['path_traversal'].append(i)
            for ip in IP_PATTERN.findall(line):
                suspicious_ips.add(ip)

        ll = line.lower()
        if any(kw in ll for kw in BRUTE_FORCE_KWORDS):
            brute_lines.append(i)

        # User agent detection - fixed to avoid complex regex
        if 'bot' in ll or 'crawler' in ll or 'scanner' in ll or 'nikto' in ll or 'nmap' in ll:
            suspicious_uas.append(line[:100])
            for ip in IP_PATTERN.findall(line):
                suspicious_ips.add(ip)

    # Brute force heuristic: IPs with high failure counts
    for ip, cnt in ip_counter.items():
        if cnt > 20:
            suspicious_ips.add(ip)
            attack_flags['high_frequency'].append(ip)

    top_ips = ip_counter.most_common(15)

    # FIXED: Send sandwich sample (first 15 + last 15 lines)
    sample_lines = []
    if len(lines) > 30:
        sample_lines = lines[:15] + ["... (middle omitted) ..."] + lines[-15:]
    else:
        sample_lines = lines[:30]

    return {
        "total_lines": total,
        "unique_ips": len(ip_counter),
        "top_ips": top_ips,
        "ip_counter": dict(ip_counter),
        "status_codes": dict(status_counter),
        "http_methods": dict(method_counter),
        "attack_flags": {k: len(v) for k, v in attack_flags.items()},
        "suspicious_ips": list(suspicious_ips),
        "brute_force_lines": len(brute_lines),
        "suspicious_uas": list(set(suspicious_uas))[:10],
        "time_range": {"first": timestamps[0] if timestamps else "N/A",
                       "last": timestamps[-1] if timestamps else "N/A"},
        "sample_lines": sample_lines,
    }

# ─────────────────────────────────────────────
#  GEMINI CALL WRAPPER (with better error handling)
# ─────────────────────────────────────────────
def call_gemini(prompt: str, label: str) -> dict:
    ok, msg = rate_limiter.check()
    if not ok:
        return {"error": msg, "label": label}

    try:
        rate_limiter.record('gemini')
        log.info(f"Gemini call [{label}]")
        response = client.models.generate_content(
            model=GEMINI_MODEL,
            contents=prompt
        )

        output_text = response.text
        # Strip markdown fences if present
        text = re.sub(r'^```(?:json)?\s*', '', text)
        text = re.sub(r'\s*```$', '', text)
        
        # Try to parse as JSON
        try:
            # Handle potential trailing commas
            text = re.sub(r',\s*}', '}', text)
            text = re.sub(r',\s*]', ']', text)
            return {"data": json.loads(text), "label": label, "raw": text}
        except json.JSONDecodeError as je:
            log.warning(f"JSON parse error for {label}: {je}")
            return {"data": text, "label": label, "raw": text, "json_error": str(je)}
    except Exception as e:
        err = str(e)
        log.error(f"Gemini error [{label}]: {err}")
        if "quota" in err.lower() or "429" in err or "resource" in err.lower():
            return {"error": f"API quota exceeded or rate limited. {err}", "label": label}
        if "repetition" in err.lower() or "recitation" in err.lower():
            return {"error": "Gemini declined due to repetitive/policy content in logs. Try a different log sample.", "label": label}
        return {"error": f"Gemini API error: {err}", "label": label}

# ─────────────────────────────────────────────
#  SOC LEVEL PROMPTS (unchanged but improved)
# ─────────────────────────────────────────────
def build_l1_prompt(parsed: dict, raw_sample: str) -> str:
    return f"""You are a Tier-1 SOC Analyst. Your job is alert triage and initial classification.

PARSED LOG STATISTICS:
- Total log lines: {parsed['total_lines']}
- Unique IPs: {parsed['unique_ips']}
- Top IPs (ip, count): {parsed['top_ips'][:10]}
- HTTP Status codes: {parsed['status_codes']}
- HTTP Methods: {parsed['http_methods']}
- Attack signatures found: {parsed['attack_flags']}
- Suspicious IPs: {parsed['suspicious_ips'][:20]}
- Brute force log lines: {parsed['brute_force_lines']}
- Suspicious User-Agents: {parsed['suspicious_uas']}
- Time range: {parsed['time_range']}

SAMPLE LOG LINES (first and last 15 lines):
{chr(10).join(parsed['sample_lines'][:30])}

Perform L1 triage. Respond ONLY with valid JSON (no markdown, no explanation):
{{
  "alert_count": <number of distinct alerts>,
  "severity_breakdown": {{"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}},
  "alerts": [
    {{
      "id": "ALT-001",
      "severity": "critical|high|medium|low|info",
      "type": "BruteForce|SQLInjection|XSS|PortScan|DDoS|PathTraversal|Recon|Malware|Other",
      "source_ip": "<ip or null>",
      "description": "<one sentence>",
      "raw_evidence": "<short log snippet>",
      "recommended_action": "<block/investigate/monitor/escalate>",
      "false_positive_likelihood": "low|medium|high",
      "timestamp": "<from log or 'unknown'>"
    }}
  ],
  "ips_to_block": ["<ip1>", "<ip2>"],
  "ips_to_monitor": ["<ip1>"],
  "triage_summary": "<2-3 sentence L1 summary>",
  "escalate_to_l2": true
}}"""

def build_l2_prompt(parsed: dict, l1_result: dict) -> str:
    l1_data = l1_result.get("data", {})
    alerts = l1_data.get("alerts", []) if isinstance(l1_data, dict) else []
    return f"""You are a Tier-2 SOC Analyst. You perform deep-dive correlation, attack pattern analysis, and MITRE ATT&CK mapping.

L1 TRIAGE RESULTS:
- Alert count: {l1_data.get('alert_count', 'N/A') if isinstance(l1_data, dict) else 'N/A'}
- Severity breakdown: {l1_data.get('severity_breakdown', {}) if isinstance(l1_data, dict) else {}}
- IPs flagged for blocking: {l1_data.get('ips_to_block', []) if isinstance(l1_data, dict) else []}
- Key alerts: {json.dumps(alerts[:5], indent=2)}

STATISTICAL CONTEXT:
- Top IPs: {parsed['top_ips'][:10]}
- Attack signatures: {parsed['attack_flags']}
- HTTP error patterns: {parsed['status_codes']}

Perform L2 deep analysis. Respond ONLY with valid JSON:
{{
  "attack_campaigns": [
    {{
      "campaign_id": "CAMP-001",
      "name": "<descriptive name>",
      "confidence": "high|medium|low",
      "involved_ips": ["<ip>"],
      "attack_vector": "<web|network|email|insider>",
      "kill_chain_phase": "<recon|weaponization|delivery|exploitation|installation|c2|exfil>",
      "mitre_techniques": [
        {{"id": "T1190", "name": "Exploit Public-Facing Application", "tactic": "Initial Access"}}
      ],
      "timeline": "<attack progression description>",
      "business_impact": "<potential impact>",
      "data_at_risk": "<what data could be compromised>"
    }}
  ],
  "correlation_findings": [
    "<finding 1>",
    "<finding 2>"
  ],
  "threat_actor_profile": {{
    "sophistication": "nation-state|advanced|intermediate|script-kiddie",
    "motivation": "financial|espionage|hacktivism|disruption|unknown",
    "persistence_indicators": ["<ioc1>"],
    "tools_suspected": ["<tool1>"]
  }},
  "risk_score": <0-100>,
  "iocs": {{
    "malicious_ips": ["<ip>"],
    "suspicious_urls": ["<url>"],
    "attack_patterns": ["<pattern>"]
  }},
  "l2_analysis_summary": "<3-4 sentence L2 deep-dive summary>",
  "escalate_to_l3": true
}}"""

def build_l3_prompt(parsed: dict, l1_result: dict, l2_result: dict) -> str:
    l2_data = l2_result.get("data", {})
    return f"""You are a Tier-3 SOC Analyst / Incident Responder. You handle threat intelligence, forensic analysis, and incident response planning.

L2 ANALYSIS SUMMARY:
- Risk Score: {l2_data.get('risk_score', 'N/A') if isinstance(l2_data, dict) else 'N/A'}
- Attack Campaigns: {json.dumps(l2_data.get('attack_campaigns', [])[:2] if isinstance(l2_data, dict) else [], indent=2)}
- Threat Actor Profile: {json.dumps(l2_data.get('threat_actor_profile', {}) if isinstance(l2_data, dict) else {}, indent=2)}
- IOCs: {json.dumps(l2_data.get('iocs', {}) if isinstance(l2_data, dict) else {}, indent=2)}

LOG STATS:
- Total events: {parsed['total_lines']}
- Suspicious IPs: {parsed['suspicious_ips'][:15]}
- Time range: {parsed['time_range']}

Perform L3 Incident Response. Respond ONLY with valid JSON:
{{
  "incident_classification": {{
    "severity": "P1-Critical|P2-High|P3-Medium|P4-Low",
    "category": "APT|Ransomware|DataBreach|DDoS|Insider|WebAttack|Malware|Other",
    "confirmed": true,
    "incident_id": "INC-{datetime.now().strftime('%Y%m%d')}-001"
  }},
  "immediate_containment": [
    {{
      "priority": 1,
      "action": "<action>",
      "target": "<ip/system/account>",
      "rationale": "<why>"
    }}
  ],
  "eradication_steps": ["<step1>", "<step2>"],
  "recovery_steps": ["<step1>", "<step2>"],
  "forensic_evidence": {{
    "key_artifacts": ["<artifact>"],
    "evidence_preservation": ["<preserve what>"],
    "chain_of_custody": "<instructions>"
  }},
  "threat_intel_report": {{
    "cve_references": ["<CVE if applicable>"],
    "threat_feed_matches": ["<known threat group or campaign>"],
    "recommended_signatures": ["<IDS/WAF rule concept>"]
  }},
  "notifications_required": {{
    "internal": ["<CISO>", "<Legal>", "<IT>"],
    "external": ["<CERT>", "<Regulator if applicable>"],
    "customer_notification": false
  }},
  "lessons_learned": ["<lesson1>"],
  "l3_executive_brief": "<4-5 sentence senior-level summary for CISO>"
}}"""

def build_manager_prompt(l1: dict, l2: dict, l3: dict, parsed: dict) -> str:
    l1d = l1.get("data", {})
    l2d = l2.get("data", {})
    l3d = l3.get("data", {})
    return f"""You are the SOC Manager. Produce the final executive dashboard summary and KPI report.

INCIDENT DATA:
- L1 Severity: {l1d.get('severity_breakdown') if isinstance(l1d, dict) else 'N/A'}
- L2 Risk Score: {l2d.get('risk_score') if isinstance(l2d, dict) else 'N/A'}
- L3 Classification: {l3d.get('incident_classification') if isinstance(l3d, dict) else 'N/A'}
- Total log events: {parsed['total_lines']}
- Unique IPs: {parsed['unique_ips']}
- Blocking recommended: {l1d.get('ips_to_block', []) if isinstance(l1d, dict) else []}

Respond ONLY with valid JSON:
{{
  "executive_summary": "<5-6 sentence CISO-level summary of the entire incident>",
  "kpis": {{
    "mean_time_to_detect_min": <number>,
    "mean_time_to_respond_min": <number>,
    "total_alerts": <number>,
    "confirmed_incidents": <number>,
    "false_positive_rate_pct": <number>,
    "ips_blocked": <number>,
    "events_analyzed": {parsed['total_lines']}
  }},
  "risk_posture": "Critical|High|Elevated|Moderate|Low",
  "compliance_impact": ["<regulation e.g. GDPR, PCI-DSS, HIPAA>"],
  "board_actions_required": ["<action1>"],
  "soc_performance": {{
    "l1_efficiency": "good|needs_improvement|poor",
    "l2_accuracy": "good|needs_improvement|poor",
    "l3_completeness": "good|needs_improvement|poor",
    "overall_score": <0-100>
  }},
  "trending_threats": ["<threat1>"],
  "30_day_recommendations": ["<rec1>", "<rec2>", "<rec3>"]
}}"""

# ─────────────────────────────────────────────
#  MAIN ANALYSIS ORCHESTRATOR (with better error handling)
# ─────────────────────────────────────────────
def run_full_soc_analysis(raw_logs: str) -> dict:
    """Run all 4 SOC levels sequentially with graceful degradation."""
    start = time.time()
    result = {
        "timestamp": datetime.now().isoformat(),
        "log_hash": hashlib.md5(raw_logs.encode()).hexdigest()[:8],
        "status": "processing",
        "parsed": {},
        "l1_triage": {},
        "l2_analysis": {},
        "l3_response": {},
        "manager": {},
        "auto_blocks": [],
        "errors": [],
        "rate_stats": {},
        "duration_s": 0,
    }

    # ── Parse ──────────────────────────────────
    try:
        parsed = parse_logs(raw_logs)
        result["parsed"] = {
            "total_lines": parsed["total_lines"],
            "unique_ips": parsed["unique_ips"],
            "top_ips": parsed["top_ips"],
            "attack_flags": parsed["attack_flags"],
            "suspicious_ips": parsed["suspicious_ips"],
            "status_codes": parsed["status_codes"],
            "http_methods": parsed["http_methods"],
            "time_range": parsed["time_range"],
        }
    except Exception as e:
        result["errors"].append(f"Parser error: {e}")
        result["status"] = "error"
        return result

    # ── L1 ─────────────────────────────────────
    l1 = call_gemini(build_l1_prompt(parsed, raw_logs), "L1-Triage")
    result["l1_triage"] = l1
    if "error" in l1:
        result["errors"].append(f"L1 error: {l1['error']}")

    # Auto-block IPs flagged by L1
    if isinstance(l1.get("data"), dict):
        for ip in l1["data"].get("ips_to_block", []):
            if ip and IP_PATTERN.match(ip):
                block_ip(ip, "L1 Auto-block", "auto")
                result["auto_blocks"].append(ip)

    # ── L2 ─────────────────────────────────────
    # Continue even if L1 had errors, but only if we have some data
    if not result["errors"] or "L1 error" not in str(result["errors"]):
        l2 = call_gemini(build_l2_prompt(parsed, l1), "L2-DeepAnalysis")
        result["l2_analysis"] = l2
        if "error" in l2:
            result["errors"].append(f"L2 error: {l2['error']}")
    else:
        result["errors"].append("L2 skipped due to L1 failure")

    # ── L3 ─────────────────────────────────────
    if not result["errors"] or "L2 error" not in str(result["errors"]):
        l3 = call_gemini(build_l3_prompt(parsed, l1, result["l2_analysis"]), "L3-IncidentResponse")
        result["l3_response"] = l3
        if "error" in l3:
            result["errors"].append(f"L3 error: {l3['error']}")
    else:
        result["errors"].append("L3 skipped due to L2 failure")

    # ── SOC Manager ────────────────────────────
    mgr = call_gemini(build_manager_prompt(l1, result["l2_analysis"], result["l3_response"], parsed), "Manager-Summary")
    result["manager"] = mgr
    if "error" in mgr:
        result["errors"].append(f"Manager error: {mgr['error']}")

    result["rate_stats"] = rate_limiter.stats()
    result["duration_s"] = round(time.time() - start, 2)
    result["status"] = "error" if len(result["errors"]) >= 3 else (
        "partial" if result["errors"] else "complete")

    # Store alert
    save_alert(result)
    return result

# ─────────────────────────────────────────────
#  IP BLOCKING (SQLite version)
# ─────────────────────────────────────────────
def block_ip(ip: str, reason: str, analyst: str) -> dict:
    entry = {
        "ip": ip,
        "reason": reason,
        "analyst": analyst,
        "blocked_at": datetime.now().isoformat(),
        "status": "blocked",
    }
    with get_db() as conn:
        conn.execute(
            '''INSERT OR REPLACE INTO blocked_ips 
               (ip, reason, analyst, blocked_at, status) 
               VALUES (?, ?, ?, ?, ?)''',
            (ip, reason, analyst, entry['blocked_at'], entry['status'])
        )
        conn.commit()
    log.info(f"IP BLOCKED: {ip} by {analyst} — {reason}")
    return entry

def unblock_ip(ip: str) -> bool:
    with get_db() as conn:
        cursor = conn.execute('DELETE FROM blocked_ips WHERE ip = ?', (ip,))
        conn.commit()
        if cursor.rowcount > 0:
            log.info(f"IP UNBLOCKED: {ip}")
            return True
    return False

def get_blocked_ips():
    with get_db() as conn:
        rows = conn.execute('SELECT * FROM blocked_ips').fetchall()
        return [dict(row) for row in rows]

# ─────────────────────────────────────────────
#  ALERTS STORE (SQLite version)
# ─────────────────────────────────────────────
def save_alert(analysis: dict):
    entry_id = f"INC-{datetime.now().strftime('%Y%m%d%H%M%S')}"
    severity = _extract_severity(analysis)
    summary = _extract_summary(analysis)
    auto_blocked = json.dumps(analysis.get("auto_blocks", []))
    full_analysis = json.dumps(analysis)
    
    with get_db() as conn:
        conn.execute(
            '''INSERT INTO alerts 
               (id, timestamp, log_hash, status, severity, summary, auto_blocked, full_analysis) 
               VALUES (?, ?, ?, ?, ?, ?, ?, ?)''',
            (entry_id, analysis["timestamp"], analysis.get("log_hash"),
             analysis["status"], severity, summary, auto_blocked, full_analysis)
        )
        conn.commit()
    
    # Keep only last 200 alerts
    with get_db() as conn:
        conn.execute(
            'DELETE FROM alerts WHERE id NOT IN (SELECT id FROM alerts ORDER BY timestamp DESC LIMIT 200)'
        )
        conn.commit()

def get_alerts(limit=50, offset=0):
    with get_db() as conn:
        rows = conn.execute(
            'SELECT id, timestamp, log_hash, status, severity, summary, auto_blocked '
            'FROM alerts ORDER BY timestamp DESC LIMIT ? OFFSET ?',
            (limit, offset)
        ).fetchall()
        total = conn.execute('SELECT COUNT(*) as cnt FROM alerts').fetchone()['cnt']
        return [dict(row) for row in rows], total

def clear_alerts():
    with get_db() as conn:
        conn.execute('DELETE FROM alerts')
        conn.commit()

def _extract_severity(analysis: dict) -> str:
    try:
        l3d = analysis.get("l3_response", {}).get("data", {})
        if isinstance(l3d, dict):
            return l3d.get("incident_classification", {}).get("severity", "P3-Medium")
    except Exception:
        pass
    return "P3-Medium"

def _extract_summary(analysis: dict) -> str:
    try:
        mgrd = analysis.get("manager", {}).get("data", {})
        if isinstance(mgrd, dict):
            return mgrd.get("executive_summary", "")[:200]
    except Exception:
        pass
    return "Analysis completed."

# ─────────────────────────────────────────────
#  FLASK ROUTES (with API key protection)
# ─────────────────────────────────────────────
@app.route("/api/health", methods=["GET"])
def health():
    return jsonify({
        "status": "ok",
        "model": GEMINI_MODEL,
        "rate_stats": rate_limiter.stats(),
        "blocked_count": len(get_blocked_ips()),
        "auth_required": bool(API_SECRET_KEY)
    })

@app.route("/api/analyze", methods=["POST"])
@require_api_key
def analyze():
    data = request.get_json(silent=True) or {}
    raw_logs = data.get("logs", "").strip()

    if not raw_logs:
        return jsonify({"error": "No logs provided. Send JSON body: {\"logs\": \"...\"}"}), 400
    if len(raw_logs) > 500_000:
        raw_logs = raw_logs[:500_000]

    ok, msg = rate_limiter.check()
    if not ok:
        return jsonify({"error": msg, "rate_stats": rate_limiter.stats()}), 429

    result = run_full_soc_analysis(raw_logs)
    return jsonify(result)

@app.route("/api/block-ip", methods=["POST"])
@require_api_key
def api_block_ip():
    data = request.get_json(silent=True) or {}
    ip = data.get("ip", "").strip()
    reason = data.get("reason", "Manual block")
    analyst = data.get("analyst", "manual")

    if not ip or not IP_PATTERN.match(ip):
        return jsonify({"error": "Invalid IP address"}), 400

    entry = block_ip(ip, reason, analyst)
    return jsonify({"success": True, "entry": entry})

@app.route("/api/blocked-ips", methods=["GET"])
@require_api_key
def api_blocked_ips():
    blocked = get_blocked_ips()
    return jsonify({"blocked_ips": blocked, "count": len(blocked)})

@app.route("/api/unblock-ip", methods=["DELETE"])
@require_api_key
def api_unblock_ip():
    data = request.get_json(silent=True) or {}
    ip = data.get("ip", "").strip()
    if not ip:
        return jsonify({"error": "IP required"}), 400
    success = unblock_ip(ip)
    if not success:
        return jsonify({"error": f"{ip} not in block list"}), 404
    return jsonify({"success": True, "ip": ip})

@app.route("/api/upload-logs", methods=["POST"])
@require_api_key
def upload_logs():
    """Accept raw log file upload."""
    if "file" in request.files:
        f = request.files["file"]
        raw = f.read().decode("utf-8", errors="replace")
    elif request.data:
        raw = request.data.decode("utf-8", errors="replace")
    else:
        return jsonify({"error": "No file or data provided"}), 400

    if not raw.strip():
        return jsonify({"error": "Empty log file"}), 400

    ok, msg = rate_limiter.check()
    if not ok:
        return jsonify({"error": msg, "rate_stats": rate_limiter.stats()}), 429

    result = run_full_soc_analysis(raw[:500_000])
    return jsonify(result)

@app.route("/api/dashboard", methods=["GET"])
def dashboard():
    """Quick dashboard stats (public)."""
    alerts, total = get_alerts(limit=50)
    severity_counts = Counter(a.get("severity", "P3-Medium") for a in alerts)
    blocked_count = len(get_blocked_ips())
    return jsonify({
        "total_incidents": total,
        "total_blocked_ips": blocked_count,
        "recent_alerts": alerts[:10],
        "severity_counts": dict(severity_counts),
        "rate_stats": rate_limiter.stats(),
        "last_updated": datetime.now().isoformat(),
    })

@app.route("/api/alerts", methods=["GET"])
def get_alerts_endpoint():
    """Get alert history (public)."""
    limit = min(int(request.args.get("limit", 50)), 200)
    offset = int(request.args.get("offset", 0))
    alerts, total = get_alerts(limit, offset)
    return jsonify({
        "alerts": alerts,
        "total": total,
    })

@app.route("/api/clear-alerts", methods=["POST"])
@require_api_key
def clear_alerts_endpoint():
    clear_alerts()
    return jsonify({"success": True, "message": "Alert history cleared."})

@app.route("/api/quick-triage", methods=["POST"])
@require_api_key
def quick_triage():
    """L1-only quick triage for small log samples."""
    data = request.get_json(silent=True) or {}
    raw_logs = data.get("logs", "").strip()
    if not raw_logs:
        return jsonify({"error": "No logs provided"}), 400

    ok, msg = rate_limiter.check()
    if not ok:
        return jsonify({"error": msg}), 429

    parsed = parse_logs(raw_logs)
    l1 = call_gemini(build_l1_prompt(parsed, raw_logs), "L1-QuickTriage")
    # REMOVED duplicate rate_limiter.record() call

    return jsonify({
        "parsed": {k: v for k, v in parsed.items() if k != "sample_lines"},
        "l1_triage": l1,
        "rate_stats": rate_limiter.stats(),
    })

# ─────────────────────────────────────────────
#  ENTRY POINT
# ─────────────────────────────────────────────
if __name__ == "__main__":
    print("=" * 60)
    print("  AI SOC Backend — Multi-Level Analysis Engine (FIXED VERSION)")
    print(f"  Model  : {GEMINI_MODEL}")
    print(f"  Limits : {RATE_LIMIT_PER_MINUTE} RPM / {RATE_LIMIT_PER_DAY} RPD")
    print("  API    : http://localhost:5000")
    if API_SECRET_KEY:
        print(f"  API Key: {API_SECRET_KEY[:4]}... (set to secure endpoints)")
    else:
        print("  ⚠️  WARNING: No API key set! Sensitive endpoints are unprotected.")
    print("=" * 60)

    if GEMINI_API_KEY == "YOUR_GEMINI_API_KEY_HERE":
        print("\n⚠️  WARNING: Set your Gemini API key!")
        print("   export GEMINI_API_KEY='your-key-here'")
        print("   or edit GEMINI_API_KEY in this file.\n")

    # Use waitress for production (better than Flask's dev server)
    try:
        from waitress import serve
        print("Starting with waitress production server...")
        serve(app, host="0.0.0.0", port=5000)
    except ImportError:
        print("Warning: waitress not installed. Using Flask development server.")
        print("For production, run: pip install waitress")
        app.run(host="0.0.0.0", port=5000, debug=False)