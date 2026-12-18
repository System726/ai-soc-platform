"""
app.py - Flask backend for the Wazuh AI-SOC investigation platform.
"""

import os                            # read environment variables, build paths
import json                          # read/write the manual-archive list
from datetime import timedelta       # express "8 hours" for session lifetime
from functools import wraps          # keeps route names intact inside decorators

from flask import (
    Flask, render_template, request, redirect, url_for, session, flash, abort, jsonify,
    Response,
)
from werkzeug.security import check_password_hash, generate_password_hash

from db import init_db, get_password_hash, save_analyst          # analyst accounts
from auth_config import is_email_allowed                         # email allowlist (who may register)
from investigation import (
    load_results, build_investigations, build_evidence,
    active_investigations, archived_investigations, mitre_label, STAGES,
)
from report import generate_report, load_report, to_markdown, ReportError   # Qwen reports


# ============================================================
# APP SETUP
# ============================================================

app = Flask(__name__)   # create the web app

# Secret key signs the session cookie so it can't be tampered with.
app.secret_key = os.environ.get("FLASK_SECRET_KEY", "dev-only-change-me")

app.config.update(
    SESSION_COOKIE_HTTPONLY=True,                   # JS can't read the cookie
    SESSION_COOKIE_SAMESITE="Lax",                  # blocks most cross-site form tricks
    PERMANENT_SESSION_LIFETIME=timedelta(hours=8),  # login lasts one shift
)

init_db()   # create the analysts table on startup if it's missing

# Let templates turn "T1110" into "T1110 Brute Force":  {{ t | mitre }}
app.jinja_env.filters["mitre"] = mitre_label

# A fake hash used when the analyst ID doesn't exist, so the check takes
# the same time either way (prevents guessing valid IDs by timing).
DUMMY_HASH = generate_password_hash("not-a-real-password")

# The AI triage results file, copied from the Wazuh VM by sync_results.sh.
# (For testing with fake data, change the name to "sample_results.jsonl".)
RESULTS_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                            "data", "ai-triage-results.jsonl")

# Investigations an analyst manually sent to the archive (list of investigation IDs).
MANUAL_ARCHIVE_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                   "data", "manual_archive.json")


# ============================================================
# MANUAL ARCHIVE (analyst-controlled)
# ============================================================

def load_manual_archive():
    """Return the set of investigation IDs the analyst moved to the archive."""
    try:
        with open(MANUAL_ARCHIVE_FILE) as f:
            return set(json.load(f))
    except (FileNotFoundError, json.JSONDecodeError):
        return set()


def save_manual_archive(ids):
    """Save the set of manually archived investigation IDs."""
    os.makedirs(os.path.dirname(MANUAL_ARCHIVE_FILE), exist_ok=True)
    with open(MANUAL_ARCHIVE_FILE, "w") as f:
        json.dump(sorted(ids), f, indent=2)


def split_active_archive(everything):
    """Split all investigations into (active, archived), honouring manual archiving.

    - active   = recent cases, minus anything the analyst manually archived
    - archived = auto-archived (old High/Critical) PLUS manually archived cases
    """
    manual = load_manual_archive()

    active = [i for i in active_investigations(everything) if i["id"] not in manual]

    auto_archived = archived_investigations(everything)
    auto_ids = {i["id"] for i in auto_archived}
    manual_archived = [i for i in everything if i["id"] in manual and i["id"] not in auto_ids]

    archived = auto_archived + manual_archived
    return active, archived


# ============================================================
# LOGIN REQUIRED DECORATOR
# ============================================================

def login_required(view):
    """Send the user to /login if they are not logged in."""
    @wraps(view)
    def wrapper(*args, **kwargs):
        if "analyst_id" not in session:                     # not logged in
            flash("Please sign in to continue.", "warning")
            return redirect(url_for("login", next=request.path))
        return view(*args, **kwargs)                        # logged in: run the page
    return wrapper


# ============================================================
# AUTH ROUTES
# ============================================================

@app.route("/")
def index():
    # Home: logged in -> dashboard, otherwise -> login
    if "analyst_id" in session:
        return redirect(url_for("dashboard"))
    return redirect(url_for("login"))


@app.route("/login", methods=["GET", "POST"])
def login():
    # Already logged in? Skip the form.
    if request.method == "GET" and "analyst_id" in session:
        return redirect(url_for("dashboard"))

    if request.method == "POST":                                  # form submitted
        analyst_id = request.form.get("analyst_id", "").strip()   # read the ID field (your email)
        password = request.form.get("password", "")               # read the password field

        stored_hash = get_password_hash(analyst_id)               # look up in database
        valid = check_password_hash(stored_hash or DUMMY_HASH, password)

        if stored_hash and valid:                                 # correct ID + password
            session.clear()                                       # wipe any old session
            session["analyst_id"] = analyst_id                    # remember who logged in
            session.permanent = True                              # apply the 8h lifetime

            # Return to the page they originally wanted (only if it's on our site)
            next_page = request.args.get("next")
            if next_page and next_page.startswith("/") and not next_page.startswith("//"):
                return redirect(next_page)
            return redirect(url_for("dashboard"))

        # Same message for wrong ID or wrong password
        flash("Invalid email or password.", "error")
        return render_template("login.html", analyst_id=analyst_id), 401  # keep ID filled in

    return render_template("login.html")                          # GET: show the form


@app.route("/register", methods=["GET", "POST"])
def register():
    """Create a new analyst account. The email IS the account ID.
    Only emails on the allowlist (auth_config.py) are permitted - that is the privilege gate."""
    # Already signed in? No need to register.
    if "analyst_id" in session:
        return redirect(url_for("dashboard"))

    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()     # email is the account ID
        password = request.form.get("password", "")
        confirm = request.form.get("confirm", "")

        # 1. Must be on the allowlist (the "privilege" gate)
        if not is_email_allowed(email):
            flash("That email is not authorized to access this dashboard.", "error")
            return render_template("register.html", email=email), 403

        # 2. Password checks
        if password != confirm:
            flash("Passwords do not match.", "error")
            return render_template("register.html", email=email), 400
        if len(password) < 8:
            flash("Password must be at least 8 characters.", "error")
            return render_template("register.html", email=email), 400

        # 3. Don't silently overwrite an existing account
        if get_password_hash(email):
            flash("An account with this email already exists. Please sign in.", "warning")
            return redirect(url_for("login"))

        # 4. Create the account (store only the hash) and sign them in
        save_analyst(email, generate_password_hash(password))
        session.clear()
        session["analyst_id"] = email
        session.permanent = True
        return redirect(url_for("dashboard"))

    return render_template("register.html")                       # GET: show the form


@app.route("/logout", methods=["POST"])
def logout():
    session.clear()                                   # forget the login
    flash("You have been signed out.", "info")
    return redirect(url_for("login"))


# ============================================================
# INVESTIGATION ROUTES
# ============================================================

@app.route("/dashboard")
@login_required
def dashboard():
    """Home page: the AI investigation queue (only recent activity)."""
    everything = build_investigations(load_results(RESULTS_FILE))
    investigations, archived = split_active_archive(everything)   # manual archive respected
    archive_count = len(archived)                                 # for the Archive link

    # Numbers for the overview cards
    overview = {
        "active":          len(investigations),
        "needs_attention": sum(1 for i in investigations if i["status"] == "Needs attention"),
        "to_review":       sum(1 for i in investigations if i["status"] == "To review"),
        "likely_benign":   sum(1 for i in investigations if i["status"] == "Likely benign"),
        "alerts":          sum(i["alert_count"] for i in investigations),
        "ongoing":         sum(1 for i in investigations if i["threat_status"] == "Ongoing"),
        "compromised":     sum(1 for i in investigations if i["compromise"]),
    }

    return render_template(
        "dashboard.html",
        analyst_id=session["analyst_id"],
        investigations=investigations,
        overview=overview,
        archive_count=archive_count,
    )


@app.route("/archive")
@login_required
def archive():
    """Older High/Critical investigations plus anything an analyst archived by hand."""
    everything = build_investigations(load_results(RESULTS_FILE))
    _active, archived = split_active_archive(everything)
    return render_template(
        "archive.html",
        analyst_id=session["analyst_id"],
        investigations=archived,
        manual_ids=load_manual_archive(),   # which ones can be restored
    )


@app.route("/investigation/<inv_id>/archive", methods=["POST"])
@login_required
def archive_investigation(inv_id):
    """Analyst moves an active investigation to the archive."""
    ids = load_manual_archive()
    ids.add(inv_id)
    save_manual_archive(ids)
    flash("Investigation moved to the archive.", "info")
    return redirect(url_for("dashboard"))


@app.route("/investigation/<inv_id>/unarchive", methods=["POST"])
@login_required
def unarchive_investigation(inv_id):
    """Analyst restores a manually archived investigation back to the active queue."""
    ids = load_manual_archive()
    ids.discard(inv_id)
    save_manual_archive(ids)
    flash("Investigation restored to the active queue.", "info")
    return redirect(url_for("archive"))


@app.route("/investigation/<inv_id>")
@login_required
def investigation(inv_id):
    """One investigation: detection -> AI interpretation -> SOC action."""
    investigations = build_investigations(load_results(RESULTS_FILE))   # active AND archived

    # Find the investigation with this ID, or show 404 Not Found
    inv = next((i for i in investigations if i["id"] == inv_id), None)
    if inv is None:
        abort(404)

    return render_template(
        "investigation.html",
        analyst_id=session["analyst_id"],
        inv=inv,
        evidence=build_evidence(inv),
        stages_all=STAGES,
        report=load_report(inv["id"]),     # saved Qwen report, or None
    )


def find_investigation(inv_id):
    """Return the investigation with this ID, or stop with 404 Not Found."""
    for inv in build_investigations(load_results(RESULTS_FILE)):
        if inv["id"] == inv_id:
            return inv
    abort(404)


# ============================================================
# SOC REPORT (Qwen via Ollama)
# ============================================================

@app.route("/investigation/<inv_id>/report", methods=["POST"])
@login_required
def create_report(inv_id):
    """Ask Qwen to write the report. Called by report.js; answers with JSON."""
    inv = find_investigation(inv_id)
    try:
        record = generate_report(inv)
    except ReportError as e:
        return jsonify({"ok": False, "error": str(e)}), 502
    return jsonify({"ok": True, "seconds": record["seconds"]})


@app.route("/investigation/<inv_id>/report.md")
@login_required
def download_report(inv_id):
    """Download the saved report as a Markdown file."""
    inv = find_investigation(inv_id)
    record = load_report(inv_id)
    if record is None:
        abort(404)
    return Response(
        to_markdown(inv, record),
        mimetype="text/markdown",
        headers={"Content-Disposition": f"attachment; filename=soc-report-{inv_id}.md"},
    )


# ============================================================
# JSON API (used by the notification JavaScript)
# ============================================================

@app.route("/api/investigations")
def api_investigations():
    """Return a short summary of every investigation as JSON."""
    # An API answers with JSON, so no redirect to the login page here
    if "analyst_id" not in session:
        return jsonify({"error": "not logged in"}), 401

    # Only active investigations: old ones should never trigger popups
    everything = build_investigations(load_results(RESULTS_FILE))
    investigations, _archived = split_active_archive(everything)

    summary = []
    for inv in investigations:
        summary.append({
            "id":          inv["id"],
            "title":       inv["title"],
            "risk":        inv["risk"],
            "verdict":     inv["worst"].get("verdict", ""),
            "confidence":  inv["confidence"],
            "alert_count": inv["alert_count"],
            "agent":       inv["agent"],
            "source_ip":   inv["source_ip"],
            "rules":       inv["rules"],
            "stage":       inv["stage"],
            "compromise":  inv["compromise"] is not None,
            "url":         url_for("investigation", inv_id=inv["id"]),
        })

    return jsonify(summary)   # Python list -> JSON text for the browser


if __name__ == "__main__":
    app.run(debug=True, port=5001)   # start the dev server at http://127.0.0.1:5001
