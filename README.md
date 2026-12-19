# AI-Powered SOC Investigation Platform

An AI-assisted Security Operations Center (SOC) platform that connects Wazuh, Python, Google Gemini, and a local LLM to triage security alerts, turn them into investigations, and present everything on a live analyst dashboard.

I built this to understand a real problem: security teams get buried in alerts, and most never get investigated. I wanted to see whether an AI layer could do the slow first-pass triage a human analyst normally does — and where it would fail.

**Wazuh detects. Python organizes. Gemini investigates. A local model writes the report. The dashboard helps the analyst act.**



## Overview

Security Operations Centers generate huge volumes of alerts from endpoints, applications, and network activity. Investigating them by hand is slow — an analyst reads each alert, decides whether it's real, judges its impact, and works out what to do. Most alerts never get that attention. This is called alert fatigue, and it's how real threats slip through.

This project adds an AI-assisted investigation layer on top of a traditional SIEM. Wazuh detects the activity, Python processes each alert, Google Gemini analyzes it, and a local language model writes the incident report on demand. The results are presented through a Flask dashboard built for a SOC analyst. It does not replace the SIEM or the analyst — it automates the repetitive Tier-1 triage so a human can focus on what's real.

## Architecture

```mermaid
flowchart TD
    A[Endpoints: Linux + Windows/Sysmon] --> B[Wazuh Manager]
    B -->|custom rules, MITRE tags| C[Wazuh Integrator]
    C --> D[custom-ai-triage.py: parse, dedup, build prompt]
    D --> E[Google Gemini: verdict, risk, MITRE]
    E --> F[(ai-triage-results.jsonl)]
    F -->|SSH / rsync| G[Flask Dashboard]
    G --> H[investigation.py: group, risk, evidence]
    G --> I[Auth: email allowlist]
    G --> J[Live popups, filter, archive]
    H -->|on demand| K[Qwen via Ollama - local report]
```

## Key Features

### 1. Wazuh SIEM Integration
- Receives alerts from Wazuh across connected Linux and Windows endpoints.
- Windows endpoints use Sysmon for richer process and file telemetry.
- Uses the Wazuh integration framework to trigger custom Python processing.

### 2. Custom Detection Rules
- Custom Wazuh rules escalate specific techniques (for example, unexpected local-account creation) so they reach the AI triage layer instead of being lost as low-severity noise.

### 3. AI-Powered Alert Triage
- Sends each alert's facts to Google Gemini for analysis.
- Returns a structured JSON assessment: verdict, false-positive judgment, confidence, risk level, attack type, plain-English explanation, MITRE ATT&CK techniques, and a recommended next step.

### 4. Alert Deduplication
- Fingerprint-based deduplication using rule ID, source IP, and agent name.
- A configurable 15-minute window, with file locking to avoid concurrent-processing conflicts.

### 5. Investigation Grouping
- Groups related AI-analyzed alerts by endpoint and source IP.
- Tracks alert counts, timestamps, triggered rules, and MITRE techniques, and flags the highest-risk assessment in each investigation.
- Detects likely compromise (a successful login following repeated failures) and escalates the case.

### 6. Local LLM Incident Reports
- Generates a full incident report — summary, attack narrative, impact, containment and investigation steps — using a local model (Qwen via Ollama), on demand per investigation.
- The report-writing step runs on-device. Note that the initial alert analysis uses the Google Gemini API, so alert data is sent to Gemini; only the report generation is local.

### 7. SOC Dashboard
- A custom dark interface (no UI framework) built for analyst workflow.
- Real-time popups for new high-risk investigations.
- Risk filtering and search, an investigation queue, and an archive for closed or older cases.
- Each investigation shows the affected endpoint and IP, related alerts, MITRE stages, the AI's reasoning, and its recommendation.

### 8. Access Control
- Email-allowlist authentication: only approved email addresses can register and sign in.
- Passwords are stored as salted hashes, never in plain text.

### 9. Automated Result Synchronization
- Uses SSH and rsync to move AI results from the Wazuh Manager to the dashboard environment on a short interval, keeping alert processing separate from presentation.

## A Core Design Principle

The facts — IP addresses, rule IDs, timestamps, MITRE techniques — always come from the Wazuh data, never from the AI. The models only write the interpretation around those facts, so the AI can explain an alert but can never invent evidence. This keeps the output grounded and auditable, and it's the main guardrail against AI hallucination in a security context.

Data handling note: alert data is sent to the Google Gemini API for analysis. The local Qwen model is used only to write the final report.

## Technology Stack

| Component | Technology |
|---|---|
| SIEM | Wazuh |
| Endpoint telemetry | Wazuh agents (Linux, Windows), Sysmon |
| Backend | Python 3 |
| AI triage | Google Gemini API (google-genai SDK) |
| Local reports | Qwen via Ollama |
| Web framework | Flask |
| Auth store | SQLite |
| Frontend | HTML, CSS, JavaScript (custom dark UI) |
| Data format | JSON / JSONL |
| Synchronization | SSH, rsync |
| Version control | Git, GitHub |

## How It Works, Step by Step

1. A connected endpoint generates activity; Wazuh detects it and raises an alert with a severity level and MITRE tags. Custom rules escalate certain techniques so they clear the triage threshold.
2. Wazuh's integrator hands the alert to custom-ai-triage.py, which extracts the key fields, de-duplicates repeats, and builds a fact-only prompt.
3. Gemini analyzes the alert and returns a structured JSON assessment.
4. The result is appended to ai-triage-results.jsonl on the Wazuh Manager.
5. A sync script copies that file to the dashboard environment over SSH and rsync.
6. investigation.py reads the results, groups related alerts into investigations, assigns risk and status, and builds supporting evidence.
7. The Flask dashboard presents each investigation and raises live popups for new high-risk cases. On request, Qwen generates a full incident report locally.

## Reproduce a Test Investigation

On a connected Windows endpoint, create a local user account (a common persistence technique):

```bash
net user demo_user P@ssw0rd123 /add
```

Wazuh detects it, the triage script sends it to Gemini, the result syncs to the dashboard, and a new investigation appears with a live popup. Clean up afterward:

```bash
net user demo_user /delete
```

On Linux, do the same with useradd and userdel.

## Setup

### Prerequisites
- A working Wazuh Manager and at least one connected agent.
- Python 3.
- A Google Gemini API key.
- Ollama installed on the dashboard machine, for local report generation.
- SSH access and rsync between the Wazuh Manager and the dashboard environment.

### Gemini API key
The triage script receives the API key from Wazuh's integration configuration — the integrator passes it to the script. Configure it in the Wazuh Manager's ossec.conf and never commit the real key:

```xml
<integration>
    <name>custom-ai-triage.py</name>
    <level>10</level>
    <api_key>YOUR_API_KEY</api_key>
    <alert_format>json</alert_format>
</integration>
```

### Local report model (Ollama)

```bash
ollama create soc-reporter -f Modelfile
```

### Dependencies

```bash
pip install -r requirements.txt
```

### Run it
1. Start the Wazuh Manager and confirm agents are connected.
2. Confirm the custom integration is configured.
3. Start the sync script.
4. Start the Flask dashboard.
5. Generate a test event and confirm the investigation appears on the dashboard.

## Limitations

- AI analysis depends on the Gemini API's availability and quota.
- Deduplication uses a fingerprint and time window, so distinct events sharing the same fingerprint can be suppressed.
- Investigation grouping is based on endpoint and source IP; it does not prove that alerts belong to the same real-world attack.
- AI risk ratings and recommendations require human review. During testing, the AI once rated a benign Windows driver install as a critical exploit — a reminder that a confident AI assessment is a starting point, not a verdict.
- A burst of alerts can exceed the AI's rate limit; a production version would queue and process alerts with backoff.

## Disclaimer

This project was built for educational and cybersecurity-lab purposes. It demonstrates how AI can assist with alert triage and investigation. It is a proof of concept, not a replacement for a production SOC, professional analysts, or established incident-response procedures.

## Author

Pradyumnaa Kadam
M.Eng. Cybersecurity, University of Maryland

GitHub: https://github.com/System726
LinkedIn: https://www.linkedin.com/in/pradyumnaa-kadam-835b6924b/
