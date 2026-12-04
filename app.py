from scope_manager import is_authorized_target
from flask import send_file
from pdf_report import generate_pdf
from flask import Flask, render_template, request, abort
from flask import redirect, url_for, flash
from scope_manager import load_hosts, add_host, remove_host
from scanner import scan_site
import sqlite3
import json
import uuid
from datetime import datetime, timezone
import os
import secrets
import traceback
import logging
from security_summary import generate_security_summary

# if you want log then uncomment logging
# logging.basicConfig(level=logging.DEBUG)

app = Flask(__name__)

app.secret_key = os.environ.get(
    "FLASK_SECRET_KEY",
    secrets.token_hex(32)
)

DB = "reports.db"

def init_db():
    with sqlite3.connect(DB) as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS scans (
                id TEXT PRIMARY KEY,
                target TEXT NOT NULL,
                scanned_at TEXT NOT NULL,
                report TEXT NOT NULL
            )
        """)

def save_scan(report):
    scan_id = str(uuid.uuid4())
    timestamp = datetime.now().astimezone().isoformat()

    with sqlite3.connect(DB) as conn:
        conn.execute(
            "INSERT INTO scans VALUES (?, ?, ?, ?)",
            (
                scan_id,
                report["target"],
                timestamp,
                json.dumps(report)
            )
        )

    return scan_id

def get_history():
    with sqlite3.connect(DB) as conn:
        conn.row_factory = sqlite3.Row
        rows = conn.execute(
            """SELECT id, target, scanned_at, report
               FROM scans ORDER BY scanned_at DESC
               LIMIT 100"""
        ).fetchall()

    history = []

    for row in rows:
        data = json.loads(row["report"])
        findings = data.get("findings", [])

        history.append({
            "id": row["id"],
            "target": row["target"],
            "scanned_at": row["scanned_at"],
            "pages": len(data.get("pages", [])),
            "findings": len(findings),
            "high": sum(
                f.get("severity") == "High"
                for f in findings
            )
        })

    return history

@app.route("/", methods=["GET", "POST"])
def index():
    report = None
    error = None
    scan_id = None

    if request.method == "POST":
        target = request.form.get("target", "").strip()

        try:
            report = scan_site(target)
            scan_id = save_scan(report)

        except Exception as e:
            print("\n========== SCAN ERROR ==========")
            import traceback
            traceback.print_exc()
            print("================================\n")

            app.logger.exception("Scan failed")
            error = str(e)
            flash(error, "error")


    return render_template(
        "index.html",
        report=report,
        error=error,
        scan_id=scan_id,
        history=get_history()
    )


@app.route("/report/<scan_id>")
def report_view(scan_id):
    with sqlite3.connect(DB) as conn:
        row = conn.execute(
            "SELECT report, scanned_at FROM scans WHERE id=?",
            (scan_id,)
        ).fetchone()

    if not row:
        abort(404)

    report = json.loads(row[0])

    # Support older reports created before Phase 7.
    if "summary" not in report:
        report["summary"] = generate_security_summary(
            report.get("findings", []),
            report.get("pages", []),
            report.get("endpoints", []),
            report.get("forms", [])
        )

    return render_template(
        "report.html",
        report=report,
        scan_id=scan_id,
        scanned_at=row[1]
    )


@app.route("/report/<scan_id>/pdf")
def download_pdf(scan_id):
    with sqlite3.connect(DB) as conn:
        row = conn.execute(
            "SELECT target, scanned_at, report FROM scans WHERE id=?",
            (scan_id,)
        ).fetchone()

    if row is None:
        return "Scan not found", 404

    target, scanned_at, report_json = row
    report = json.loads(report_json)

    if "summary" not in report:
        report["summary"] = generate_security_summary(
            report.get("findings", []),
            report.get("pages", []),
            report.get("endpoints", []),
            report.get("forms", [])
        )

    pdf_buffer = generate_pdf(
        report,
        target,
        scan_date=scanned_at
    )

    return send_file(
        pdf_buffer,
        mimetype="application/pdf",
        as_attachment=True,
        download_name="shadow_web_security_report.pdf"
    )

@app.route("/scan/delete/<scan_id>", methods=["POST"])
def delete_scan(scan_id):
    with sqlite3.connect(DB) as conn:
        cursor = conn.execute(
            "DELETE FROM scans WHERE id = ?",
            (scan_id,)
        )

    if cursor.rowcount:
        flash("Scan deleted successfully.", "success")
    else:
        flash("Scan not found.", "error")

    return redirect(url_for("index"))


@app.route("/history/clear", methods=["POST"])
def clear_history():
    with sqlite3.connect(DB) as conn:
        conn.execute("DELETE FROM scans")

    flash("All scan history deleted successfully.", "success")
    return redirect(url_for("index"))

@app.route("/scope", methods=["GET", "POST"])
def scope_management():

    if request.method == "POST":
        host = request.form.get("host", "").strip()

        try:
            if add_host(host):
                flash("Host added successfully.", "success")
            else:
                flash("Host already exists.", "warning")

        except ValueError as exc:
            flash(str(exc), "error")

        return redirect(url_for("scope_management"))

    return render_template(
        "scope.html",
        hosts=load_hosts()
    )


@app.route("/scope/remove", methods=["POST"])
def remove_authorized_host():

    host = request.form.get("host", "")

    try:
        remove_host(host)
        flash("Host removed.", "success")
    except ValueError as exc:
        flash(str(exc), "error")

    return redirect(url_for("scope_management"))

if __name__ == "__main__":
    init_db()

    app.run(
        host="127.0.0.1",
        port=5000,
        debug=False
    )
