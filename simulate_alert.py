"""
simulate_alert.py - add a fake AI-analyzed alert to test the popups.

Usage:
    python simulate_alert.py            # new SSH brute force from a new IP
    python simulate_alert.py again      # one more alert for the same attack

It appends one line to data/sample_results.jsonl, exactly like the
Gemini script appends to ai-triage-results.jsonl on the Wazuh server.
"""

import json
import os
import sys
from datetime import datetime, timezone

RESULTS_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                            "data", "sample_results.jsonl")

alert = {
    "verdict": "Suspicious activity requiring investigation",
    "false_positive": False,
    "confidence": 0.9,
    "risk_level": "High",
    "attack_type": "SSH Brute Force",
    "explanation": "Many failed SSH logins from a new source IP in a short time.",
    "mitre_techniques": ["T1110"],
    "recommendation": "Check whether 192.168.56.9 is a known system and look for any successful login.",
    "_metadata": {
        "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000+0000"),
        "rule_id": "5763",
        "severity": 10,
        "description": "sshd: brute force trying to get access to the system",
        "agent": "paddy_endpoint",
        "source_ip": "192.168.56.9",
    },
}

with open(RESULTS_FILE, "a") as f:
    f.write(json.dumps(alert) + "\n")

if len(sys.argv) > 1 and sys.argv[1] == "again":
    print("Added another alert for 192.168.56.9 (existing investigation grows).")
else:
    print("Added an SSH brute force alert from 192.168.56.9.")
print("A popup should appear on the dashboard within 10 seconds.")