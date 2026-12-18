"""
report.py - generate a SOC incident report for one investigation with Qwen (Ollama).

Design: "the model writes, the code supplies the facts".
    - Facts (IPs, times, rules, MITRE, risk) come from investigation.py, so they are
      always correct and never hallucinated.
    - Qwen writes the narrative sections (summary, story, impact, steps...).
    - Qwen must answer in a fixed JSON structure (Ollama "structured outputs").

Every report is saved to data/reports/<investigation_id>.json together with the
exact input that produced it. Those input -> output pairs are the dataset for
fine-tuning Qwen later.
"""

import json
import os
import time
import urllib.error
import urllib.request

from investigation import fmt_time

# ============================================================
# SETTINGS
# ============================================================

OLLAMA_URL = os.environ.get("OLLAMA_URL", "http://localhost:11434/api/chat")
REPORT_MODEL = os.environ.get("REPORT_MODEL", "soc-reporter")   # created from the Modelfile
TIMEOUT_SECONDS = 600            # a 4B model on an Intel CPU can take a few minutes

REPORTS_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data", "reports")

# The exact JSON structure Qwen must return (Ollama enforces it)
REPORT_SCHEMA = {
    "type": "object",
    "properties": {
        "executive_summary":   {"type": "string"},
        "attack_narrative":    {"type": "string"},
        "impact_assessment":   {"type": "string"},
        "key_findings":        {"type": "array", "items": {"type": "string"}},
        "containment_steps":   {"type": "array", "items": {"type": "string"}},
        "investigation_steps": {"type": "array", "items": {"type": "string"}},
        "recommendations":     {"type": "array", "items": {"type": "string"}},
        "limitations":         {"type": "array", "items": {"type": "string"}},
    },
    "required": [
        "executive_summary", "attack_narrative", "impact_assessment", "key_findings",
        "containment_steps", "investigation_steps", "recommendations", "limitations",
    ],
}


class ReportError(Exception):
    """Raised with a friendly message when the report can't be generated."""


# ============================================================
# 1. BUILD THE INPUT FOR QWEN (facts only, compact)
# ============================================================

def build_report_input(inv):
    """Turn an investigation into a compact, fact-only dictionary for the model."""
    analyses = []
    for a in inv["alerts"]:
        meta = a["_metadata"]
        analyses.append({
            "time":           fmt_time(a["_time"]),
            "rule_id":        meta.get("rule_id"),
            "wazuh_level":    meta.get("severity"),
            "ai_risk":        a.get("risk_level"),
            "attack_type":    a.get("attack_type"),
            "verdict":        a.get("verdict"),
            "confidence":     a.get("confidence"),
            "false_positive": a.get("false_positive"),
            "explanation":    a.get("explanation"),
            "recommendation": a.get("recommendation"),
            # optional fields (only if the Gemini prompt asks for them)
            "evidence":       a.get("evidence", []),
            "uncertainties":  a.get("uncertainties", []),
            "next_steps":     a.get("next_steps", []),
        })

    compromise = None
    if inv["compromise"]:
        c = inv["compromise"]
        compromise = {"rule_id": c["_metadata"].get("rule_id"), "time": fmt_time(c["_time"])}

    return {
        "investigation_id": inv["id"],
        "title":            inv["title"],
        "risk":             inv["risk"],
        "risk_escalated_by_correlation_rule": inv["escalated"],
        "ai_risk_before_escalation": inv["ai_risk"],
        "status":           inv["status"],
        "threat_status":    inv["threat_status"],
        "affected_agent":   inv["agent"],
        "source_ip":        inv["source_ip"],
        "first_seen":       inv["first_seen"],
        "last_seen":        inv["last_seen"],
        "duration":         inv["duration"],
        "ai_analyzed_alerts": inv["alert_count"],
        "attack_stages_reached": inv["stages"],
        "possible_compromise": compromise,
        "risk_trend":       inv["trend"],
        "attacker_history": inv["history"],
        "mitre_techniques": inv["mitre_labels"],
        "wazuh_rules":      [{k: r[k] for k in ("rule_id", "name", "count", "max_level", "first", "last")}
                             for r in inv["rule_rows"]],
        "per_alert_ai_analysis": analyses,
        "note": "Repeated identical alerts within 15 minutes were deduplicated before AI "
                "analysis, so the real number of Wazuh events may be higher.",
    }


# ============================================================
# 2. ASK QWEN THROUGH THE OLLAMA API
# ============================================================

def ask_qwen(report_input):
    """Send the investigation to Ollama and return the parsed JSON sections."""
    body = {
        "model": REPORT_MODEL,
        "messages": [{
            "role": "user",
            "content": "Write the incident report for this investigation:\n\n"
                       + json.dumps(report_input, indent=2),
        }],
        "stream": False,              # wait for the full answer
        "format": REPORT_SCHEMA,      # force this JSON structure
    }

    request = urllib.request.Request(
        OLLAMA_URL,
        data=json.dumps(body).encode(),
        headers={"Content-Type": "application/json"},
        method="POST",
    )

    try:
        with urllib.request.urlopen(request, timeout=TIMEOUT_SECONDS) as response:
            reply = json.loads(response.read())
    except urllib.error.HTTPError as e:
        detail = e.read().decode(errors="replace")
        if "not found" in detail:
            raise ReportError(f"Model '{REPORT_MODEL}' not found. "
                              "Run: ollama create soc-reporter -f Modelfile")
        raise ReportError(f"Ollama returned an error: {detail[:200]}")
    except urllib.error.URLError:
        raise ReportError("Cannot reach Ollama at localhost:11434. "
                          "Start the Ollama app (or run 'ollama serve').")
    except TimeoutError:
        raise ReportError("Qwen took too long to answer. Try again.")

    text = reply.get("message", {}).get("content", "")
    try:
        sections = json.loads(text)
    except json.JSONDecodeError:
        raise ReportError("Qwen did not return valid JSON. Try generating again.")

    # Make sure every section exists and has the right type
    for key, spec in REPORT_SCHEMA["properties"].items():
        value = sections.get(key)
        if spec["type"] == "array":
            sections[key] = [str(x) for x in value] if isinstance(value, list) else []
        else:
            sections[key] = str(value) if value else ""
    return sections


# ============================================================
# 3. GENERATE, SAVE, LOAD
# ============================================================

def report_path(inv_id):
    return os.path.join(REPORTS_DIR, f"{inv_id}.json")


def generate_report(inv):
    """Generate a report for one investigation and save it. Returns the saved record."""
    report_input = build_report_input(inv)

    started = time.time()
    sections = ask_qwen(report_input)

    record = {
        "investigation_id": inv["id"],
        "generated_at":     time.strftime("%Y-%m-%d %H:%M:%S"),
        "model":            REPORT_MODEL,
        "seconds":          round(time.time() - started, 1),
        "input":            report_input,   # kept for the fine-tuning dataset
        "sections":         sections,       # Qwen's answer
        "reviewed":         False,          # later: set True after an analyst checks it
    }

    os.makedirs(REPORTS_DIR, exist_ok=True)
    with open(report_path(inv["id"]), "w") as f:
        json.dump(record, f, indent=2)
    return record


def load_report(inv_id):
    """Return the saved report for this investigation, or None."""
    try:
        with open(report_path(inv_id), "r") as f:
            return json.load(f)
    except (FileNotFoundError, json.JSONDecodeError):
        return None


# ============================================================
# 4. EXPORT AS MARKDOWN (for download / sharing)
# ============================================================

def to_markdown(inv, record):
    """Full report as Markdown text: facts from the code + sections from Qwen."""
    s = record["sections"]
    lines = [
        f"# Incident Report: {inv['title']}",
        "",
        f"- **Investigation ID:** {inv['id']}",
        f"- **Risk:** {inv['risk']}" + (f" (escalated from {inv['ai_risk']} by correlation rule)"
                                        if inv["escalated"] else ""),
        f"- **Status:** {inv['status']} / {inv['threat_status']}",
        f"- **Affected endpoint:** {inv['agent']}",
        f"- **Source IP:** {inv['source_ip']}",
        f"- **Activity:** {inv['first_seen']} to {inv['last_seen']} ({inv['duration']})",
        f"- **Attack stages reached:** {', '.join(inv['stages']) or 'Unknown'}",
        f"- **MITRE ATT&CK:** {', '.join(inv['mitre_labels']) or 'None identified'}",
        f"- **Report generated:** {record['generated_at']} by {record['model']} (AI-generated, verify before acting)",
        "",
        "## Executive Summary", "", s["executive_summary"], "",
        "## Attack Narrative", "", s["attack_narrative"], "",
        "## Timeline", "",
    ]
    for a in inv["alerts"]:
        lines.append(f"- {fmt_time(a['_time'])} - Rule {a['_metadata'].get('rule_id')} "
                     f"({a.get('risk_level')}): {a.get('attack_type')}")
    lines += ["", "## Key Findings", ""] + [f"- {x}" for x in s["key_findings"]]
    lines += ["", "## Impact Assessment", "", s["impact_assessment"]]
    lines += ["", "## Indicators", "", f"- Source IP: {inv['source_ip']}",
              f"- Wazuh rules: {', '.join(inv['rules'])}"]
    lines += ["", "## Containment Steps", ""] + [f"{i}. {x}" for i, x in enumerate(s["containment_steps"], 1)]
    lines += ["", "## Investigation Steps", ""] + [f"{i}. {x}" for i, x in enumerate(s["investigation_steps"], 1)]
    lines += ["", "## Recommendations", ""] + [f"- {x}" for x in s["recommendations"]]
    lines += ["", "## Limitations", ""] + [f"- {x}" for x in s["limitations"]]
    return "\n".join(lines) + "\n"