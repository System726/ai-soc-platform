"""
investigation.py - turn individual AI-analyzed alerts into investigations.

Wazuh shows alerts one by one. This module groups related alerts into
one "investigation" and adds the details a SOC analyst needs to monitor it:

    grouping       same agent + same source IP (or agent + rule for local events),
                   split when alerts are more than SPLIT_GAP apart
    threat status  ongoing / recent / inactive
    progression    which attack stages have been reached (recon -> access -> ...)
    compromise     brute force followed by a successful login -> escalate to Critical
    trend          is the risk going up or down?
    history        has this attacker IP been seen before / on other endpoints?
    rules          per-rule breakdown
    checklist      all AI-recommended steps, without duplicates

Active vs archive:
    active   = activity in the last ACTIVE_WINDOW      -> main queue
    archive  = older, but High or Critical             -> Archive page
"""

import hashlib                                   # short stable ID for each investigation
import json                                      # reads the JSONL results file
from datetime import datetime, timedelta, timezone

# ============================================================
# SETTINGS (change these to tune the behaviour)
# ============================================================

ACTIVE_WINDOW = timedelta(hours=24)    # how long an investigation stays in the main queue
SPLIT_GAP = timedelta(hours=1)         # a bigger gap between alerts = a new investigation
ONGOING_WINDOW = timedelta(minutes=15) # activity this recent = "ongoing" threat
ARCHIVE_RISKS = {"High", "Critical"}   # which old investigations are kept in the archive

# Order used to compare risk levels
RISK_ORDER = {"Low": 1, "Medium": 2, "High": 3, "Critical": 4}

# Wazuh rules / MITRE techniques that mean "the attacker probably got in"
COMPROMISE_RULES = {"40112"}           # multiple auth failures followed by a success
COMPROMISE_TECHNIQUES = {"T1078"}      # Valid Accounts

# Names for common MITRE ATT&CK techniques (shown next to the ID)
MITRE_NAMES = {
    "T1110":     "Brute Force",
    "T1110.001": "Password Guessing",
    "T1110.003": "Password Spraying",
    "T1078":     "Valid Accounts",
    "T1021":     "Remote Services",
    "T1021.004": "Remote Services: SSH",
    "T1136":     "Create Account",
    "T1098":     "Account Manipulation",
    "T1053":     "Scheduled Task/Job",
    "T1548":     "Abuse Elevation Control Mechanism",
    "T1548.003": "Sudo and Sudo Caching",
    "T1068":     "Exploitation for Privilege Escalation",
    "T1059":     "Command and Scripting Interpreter",
    "T1595":     "Active Scanning",
    "T1046":     "Network Service Discovery",
    "T1190":     "Exploit Public-Facing Application",
    "T1070":     "Indicator Removal",
    "T1565":     "Data Manipulation",
    "T1485":     "Data Destruction",
    "T1486":     "Data Encrypted for Impact",
}

# A simplified attack progression, in the order an attacker usually moves.
# (Inspired by MITRE ATT&CK tactics, simplified for a quick visual.)
STAGES = [
    "Recon",
    "Credential attack",
    "Access gained",
    "Privilege escalation",
    "Persistence",
    "Defense evasion",
    "Lateral movement",
    "Impact",
]

# Which stage each MITRE technique belongs to (base ID, without ".001")
TECHNIQUE_STAGE = {
    "T1595": "Recon",               "T1046": "Recon",
    "T1110": "Credential attack",
    "T1078": "Access gained",       "T1190": "Access gained",
    "T1548": "Privilege escalation", "T1068": "Privilege escalation",
    "T1136": "Persistence",         "T1098": "Persistence",  "T1053": "Persistence",
    "T1070": "Defense evasion",
    "T1021": "Lateral movement",
    "T1565": "Impact",              "T1485": "Impact",       "T1486": "Impact",
}


# ============================================================
# READ THE RESULTS FILE
# ============================================================

def load_results(path):
    """Read the AI triage results file: one JSON alert per line."""
    results = []
    try:
        with open(path, "r") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    results.append(json.loads(line))
                except json.JSONDecodeError:   # skip a broken line, keep the rest
                    continue
    except FileNotFoundError:
        pass
    return results


# ============================================================
# SMALL HELPERS
# ============================================================

def parse_time(text):
    """
    Turn a Wazuh timestamp like "2026-10-01T13:17:19.596-0400" into a datetime.
    Returns a very old date if the text is missing or unreadable,
    so a bad timestamp never crashes the page.
    """
    for fmt in ("%Y-%m-%dT%H:%M:%S.%f%z", "%Y-%m-%dT%H:%M:%S%z"):
        try:
            return datetime.strptime(text, fmt)
        except (TypeError, ValueError):
            continue
    return datetime(1970, 1, 1, tzinfo=timezone.utc)


def fmt_time(t):
    """datetime -> '2026-10-01 13:17:19'"""
    return t.strftime("%Y-%m-%d %H:%M:%S")


def ago(delta):
    """timedelta -> short text like '5 min ago', '3 h ago', '2 days ago'."""
    minutes = int(delta.total_seconds() // 60)
    if minutes < 1:
        return "just now"
    if minutes < 60:
        return f"{minutes} min ago"
    hours = minutes // 60
    if hours < 48:
        return f"{hours} h ago"
    return f"{hours // 24} days ago"


def duration_text(delta):
    """timedelta -> '45 s', '12 min', '2 h 5 min'."""
    seconds = int(delta.total_seconds())
    if seconds < 60:
        return f"{seconds} s"
    minutes = seconds // 60
    if minutes < 60:
        return f"{minutes} min"
    return f"{minutes // 60} h {minutes % 60} min"


def group_key(alert):
    """Decide which group an alert belongs to (before splitting by time)."""
    meta = alert.get("_metadata", {})
    agent = meta.get("agent", "unknown")
    ip = meta.get("source_ip", "unknown")
    if ip != "unknown":
        return f"{agent}|{ip}"                             # e.g. paddy_endpoint|192.168.56.4
    return f"{agent}|rule-{meta.get('rule_id', '?')}"      # local event, no IP


def make_id(key, first_time):
    """Short, stable ID for the URL: /investigation/3f9a1c2b7d"""
    return hashlib.sha1(f"{key}|{first_time}".encode()).hexdigest()[:10]


def mitre_label(technique):
    """'T1110' -> 'T1110 Brute Force' (or just the ID if the name is unknown)."""
    name = MITRE_NAMES.get(technique)
    return f"{technique} {name}" if name else technique


def split_by_gap(alerts):
    """
    Split one group's alerts (already sorted by time) into sessions.
    A new session starts when two alerts are more than SPLIT_GAP apart.
    """
    sessions = []
    for alert in alerts:
        t = alert["_time"]
        if sessions and t - sessions[-1][-1]["_time"] <= SPLIT_GAP:
            sessions[-1].append(alert)        # close in time: same session
        else:
            sessions.append([alert])          # big gap (or first alert): new session
    return sessions


# ============================================================
# MONITORING DETAILS
# ============================================================

def attack_stages(alerts, compromise):
    """Which stages of the attack progression were reached (in STAGES order)."""
    reached = set()
    for a in alerts:
        for t in a.get("mitre_techniques", []):
            stage = TECHNIQUE_STAGE.get(t.split(".")[0])   # "T1110.001" -> "T1110"
            if stage:
                reached.add(stage)
    if compromise:
        reached.add("Access gained")      # a successful login is access, even without MITRE
    return [s for s in STAGES if s in reached]


def find_compromise(alerts):
    """Return the first alert that suggests the attacker got in, or None."""
    for a in alerts:
        if a["_metadata"].get("rule_id") in COMPROMISE_RULES:
            return a
        if COMPROMISE_TECHNIQUES & set(a.get("mitre_techniques", [])):
            return a
    return None


def risk_trend(alerts):
    """Compare the first and last alert: is the risk going up or down?"""
    if len(alerts) < 2:
        return "Single alert"
    first = RISK_ORDER.get(alerts[0].get("risk_level"), 0)
    last = RISK_ORDER.get(alerts[-1].get("risk_level"), 0)
    if last > first:
        return "Escalating"
    if last < first:
        return "De-escalating"
    return "Stable"


def rule_breakdown(alerts):
    """One row per Wazuh rule: how often it fired, highest level, first/last time."""
    rows = {}
    for a in alerts:
        meta = a["_metadata"]
        rid = meta.get("rule_id", "?")
        row = rows.setdefault(rid, {
            "rule_id": rid, "count": 0, "max_level": 0,
            "name": meta.get("description") or a.get("attack_type", ""),
            "first": a["_time"], "last": a["_time"],
        })
        row["count"] += 1
        row["max_level"] = max(row["max_level"], int(meta.get("severity", 0) or 0))
        row["last"] = a["_time"]
    out = sorted(rows.values(), key=lambda r: r["first"])
    for r in out:
        r["first"], r["last"] = fmt_time(r["first"]), fmt_time(r["last"])
    return out


def analyst_checklist(lead, limit=5):
    """The lead alert's recommended steps, de-duplicated.

    We take the steps from the single most important alert (the compromise or
    worst one) instead of every alert. Every alert's Gemini response says
    roughly the same thing worded slightly differently, so collecting them all
    produced a long list of near-duplicates. The lead alert alone gives a few
    specific, well-informed steps.
    """
    steps, seen = [], set()
    for step in [lead.get("recommendation", "")] + list(lead.get("next_steps", [])):
        step = (step or "").strip()
        if step and step.lower() not in seen:
            seen.add(step.lower())
            steps.append(step)
    return steps[:limit]


# ============================================================
# BUILD INVESTIGATIONS
# ============================================================

def summarize(key, alerts, now):
    """Turn one session of alerts into one investigation dictionary."""
    # The alert that leads the investigation:
    #   a compromise alert if there is one, otherwise the most serious (newest on ties)
    compromise_alert = find_compromise(alerts)
    worst = compromise_alert or max(
        alerts, key=lambda a: (RISK_ORDER.get(a.get("risk_level"), 0), a["_time"]))
    meta = worst["_metadata"]

    mitre = sorted({t for a in alerts for t in a.get("mitre_techniques", [])})
    rules = sorted({a["_metadata"].get("rule_id", "?") for a in alerts},
                   key=lambda r: int(r) if r.isdigit() else 0)

    # --- Risk: start from the AI, then apply our deterministic correlation rule
    ai_risk = max((a.get("risk_level", "Low") for a in alerts),
                  key=lambda r: RISK_ORDER.get(r, 0))
    escalated = compromise_alert is not None and ai_risk != "Critical"
    risk = "Critical" if compromise_alert else ai_risk

    all_benign = all(a.get("false_positive") for a in alerts) and not compromise_alert
    if all_benign:
        status = "Likely benign"
    elif risk in ("High", "Critical"):
        status = "Needs attention"
    else:
        status = "To review"

    # --- Time facts
    first_time = alerts[0]["_time"]
    last_time = alerts[-1]["_time"]
    since_last = now - last_time
    active = since_last <= ACTIVE_WINDOW

    if since_last <= ONGOING_WINDOW:
        threat_status = "Ongoing"
    elif active:
        threat_status = "Recent"
    else:
        threat_status = "Inactive"

    stages = attack_stages(alerts, compromise_alert is not None)

    return {
        "id":            make_id(key, alerts[0]["_metadata"].get("timestamp", "")),
        "title":         worst.get("attack_type", "Unknown activity"),
        "risk":          risk,
        "ai_risk":       ai_risk,
        "escalated":     escalated,
        "confidence":    worst.get("confidence", 0),
        "status":        status,
        "agent":         meta.get("agent", "unknown"),
        "agent_ip":      meta.get("agent_ip", "unknown"),
        "source_ip":     meta.get("source_ip", "unknown"),
        "alert_count":   len(alerts),
        "mitre":         mitre,
        "mitre_labels":  [mitre_label(t) for t in mitre],
        "rules":         rules,
        "first_seen":    fmt_time(first_time),
        "last_seen":     fmt_time(last_time),
        "first_time":    first_time,               # datetimes, used for sorting/history
        "last_time":     last_time,
        "active":        active,
        "archived":      (not active) and risk in ARCHIVE_RISKS,
        # --- monitoring details
        "threat_status": threat_status,
        "last_ago":      ago(since_last),
        "duration":      duration_text(last_time - first_time),
        "peak_level":    max(int(a["_metadata"].get("severity", 0) or 0) for a in alerts),
        "stages":        stages,
        "stage":         stages[-1] if stages else "Unknown",
        "compromise":    compromise_alert,         # the alert that shows access, or None
        "trend":         risk_trend(alerts),
        "rule_rows":     rule_breakdown(alerts),
        "checklist":     analyst_checklist(worst),
        "history":       None,                     # filled in by add_attacker_history()
        "worst":         worst,
        "alerts":        alerts,
    }


def add_attacker_history(investigations):
    """For each investigation, look up the same source IP in all other investigations."""
    by_ip = {}
    for inv in investigations:
        if inv["source_ip"] != "unknown":
            by_ip.setdefault(inv["source_ip"], []).append(inv)

    for inv in investigations:
        if inv["source_ip"] == "unknown":
            continue                                  # local event: no attacker IP
        same_ip = by_ip[inv["source_ip"]]
        earlier = [i for i in same_ip if i["last_time"] < inv["first_time"]]
        agents = sorted({i["agent"] for i in same_ip})
        inv["history"] = {
            "earlier_cases":   len(earlier),
            "total_cases":     len(same_ip),
            "agents":          agents,
            "first_seen_ever": fmt_time(min(i["first_time"] for i in same_ip)),
            "repeat":          len(earlier) > 0 or len(agents) > 1,
        }


def build_investigations(results, now=None):
    """
    Group alerts into investigations (ALL of them, active and old).
    Use active_investigations() / archived_investigations() to filter.
    """
    now = now or datetime.now(timezone.utc)

    # 1. Attach a real datetime to every alert (stored as "_time")
    for alert in results:
        alert["_time"] = parse_time(alert.get("_metadata", {}).get("timestamp"))

    # 2. Group by agent + IP (or agent + rule)
    groups = {}
    for alert in results:
        groups.setdefault(group_key(alert), []).append(alert)

    # 3. Inside each group, sort by time and split on big gaps
    investigations = []
    for key, alerts in groups.items():
        alerts.sort(key=lambda a: a["_time"])
        for session in split_by_gap(alerts):
            investigations.append(summarize(key, session, now))

    # 4. Cross-investigation details (needs every investigation)
    add_attacker_history(investigations)

    # 5. Ongoing first, then most serious, then most recent
    investigations.sort(
        key=lambda i: (i["threat_status"] == "Ongoing",
                       RISK_ORDER.get(i["risk"], 0),
                       i["last_time"]),
        reverse=True,
    )
    return investigations


def active_investigations(investigations):
    """Only investigations with activity inside ACTIVE_WINDOW (the main queue)."""
    return [i for i in investigations if i["active"]]


def archived_investigations(investigations):
    """Older High/Critical investigations, newest first (the Archive page)."""
    old = [i for i in investigations if i["archived"]]
    return sorted(old, key=lambda i: i["last_time"], reverse=True)


# ============================================================
# EVIDENCE FROM THE WAZUH DATA (not from the AI)
# ============================================================

def build_evidence(inv):
    """Facts from the alerts themselves that support (or question) the AI's assessment."""
    evidence = []
    count = inv["alert_count"]
    if count > 1:
        evidence.append(f"{count} AI-analyzed alerts grouped into this investigation "
                        "(repeats within 15 min are deduplicated before AI)")
    if inv["source_ip"] != "unknown":
        evidence.append(f"All activity came from the same source IP ({inv['source_ip']})")
    evidence.append(f"Affected endpoint: {inv['agent']}")
    evidence.append("Wazuh rules triggered: " + ", ".join(inv["rules"]))
    if count > 1:
        evidence.append(f"Activity window: {inv['first_seen']} to {inv['last_seen']} ({inv['duration']})")
    if inv["compromise"]:
        c = inv["compromise"]
        evidence.append(f"Rule {c['_metadata'].get('rule_id')} at "
                        f"{fmt_time(c['_time'])} indicates a successful login after failures")
    if inv["mitre"]:
        evidence.append("MITRE ATT&CK techniques: " + ", ".join(inv["mitre_labels"]))
    return evidence