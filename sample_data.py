"""
make_sample_data.py - (re)create data/sample_results.jsonl with 7 test alerts.
Run: python make_sample_data.py
"""

import json


def alert(risk, conf, attack, verdict, explanation, mitre, recommendation,
          time, rule, level, description, ip, fp=False):
    return {
        "verdict": verdict,
        "false_positive": fp,
        "confidence": conf,
        "risk_level": risk,
        "attack_type": attack,
        "explanation": explanation,
        "mitre_techniques": mitre,
        "recommendation": recommendation,
        "_metadata": {
            "timestamp": f"2026-09-27T{time}.000+0000",
            "rule_id": rule,
            "severity": level,
            "description": description,
            "agent": "paddy_endpoint",
            "source_ip": ip,
        },
    }


SUSP = "Suspicious activity requiring investigation"

alerts = [
    alert("Medium", 0.6, "SSH authentication failures", "Requires investigation",
          "Several failed SSH logins for different user names from one source IP.",
          ["T1110"], "Check whether 192.168.56.4 is a known internal system.",
          "09:12:40", "5710", 10, "sshd: Attempt to login using a non-existent user",
          "192.168.56.4"),
    alert("High", 0.9, "SSH Brute Force", SUSP,
          "Many failed SSH logins from the same source IP in a short time, "
          "which matches an automated password-guessing attack.",
          ["T1110"], "Review auth.log for any successful login from this IP.",
          "09:14:02", "5763", 10, "sshd: brute force trying to get access to the system",
          "192.168.56.4"),
    alert("Critical", 0.85, "Successful login after brute force", SUSP,
          "A successful SSH login from the same IP followed repeated failures, "
          "which suggests the password may have been guessed.",
          ["T1110", "T1078"], "Confirm with the account owner whether this login was legitimate.",
          "09:31:47", "40112", 12, "Multiple authentication failures followed by a success",
          "192.168.56.4"),
    alert("Medium", 0.7, "Web directory scanning", "Requires investigation",
          "One client requested many common admin paths and received 404 responses.",
          ["T1595"], "Check the web access log for any 200 responses to this IP.",
          "10:44:10", "31151", 10, "Multiple web server 400 error codes from same source ip",
          "192.168.56.7"),
    alert("Medium", 0.75, "Web directory scanning", "Requires investigation",
          "Scanning continued with requests for configuration and backup files.",
          ["T1595"], "Confirm no .env or backup files are reachable on the web server.",
          "10:45:29", "31151", 10, "Multiple web server 400 error codes from same source ip",
          "192.168.56.7"),
    alert("Low", 0.7, "Failed sudo attempt", "Likely benign",
          "Three incorrect sudo passwords by a local user, typical of a typing mistake.",
          [], "No action needed unless it repeats frequently.",
          "10:02:13", "5404", 10, "Three failed attempts to run sudo",
          "unknown", fp=True),
    alert("High", 0.8, "Critical file modified", SUSP,
          "The /etc/passwd file changed, which can indicate a new or modified account.",
          ["T1136"], "Compare /etc/passwd with the previous version.",
          "11:20:55", "550", 11, "Integrity checksum changed",
          "unknown"),
]

# JSONL: one JSON object per line
with open("data/sample_results.jsonl", "w") as f:
    for a in alerts:
        f.write(json.dumps(a) + "\n")

print(f"Wrote {len(alerts)} alerts to data/sample_results.jsonl")