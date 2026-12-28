
from flask import Flask, jsonify, request, send_file
from flask_cors import CORS
from werkzeug.utils import secure_filename

from uploaded_log_analyzer import analyze_uploaded_logs

from evidence_manager import (
    calculate_file_hash,
    verify_file_integrity,
    compare_evidence_hashes
)

from evidence_analyzer import analyze_evidence

from custody_manager import (
    record_custody_event,
    get_custody_history,
    get_integrity_verification_history,
    get_evidence_activity_audit,
    get_evidence_audit_summary
)

from report_generator import (
    generate_custody_report,
    generate_evidence_audit_report
)

import sqlite3
import pandas as pd
import uuid

from pathlib import Path
from datetime import datetime, timezone


# ==========================================
# FLASK CONFIGURATION
# ==========================================

app = Flask(__name__)
CORS(app)

BASE_DIR = Path(__file__).resolve().parent

DATABASE_PATH = BASE_DIR / "cybersleuth.db"

UPLOAD_DIR = BASE_DIR.parent / "uploads"
UPLOAD_DIR.mkdir(exist_ok=True)

EVIDENCE_DIR = BASE_DIR.parent / "evidence-files"
EVIDENCE_DIR.mkdir(exist_ok=True)

app.config["MAX_CONTENT_LENGTH"] = 2 * 1024 * 1024


# ==========================================
# DATABASE CONNECTION
# ==========================================

def get_database():

    connection = sqlite3.connect(DATABASE_PATH)
    connection.row_factory = sqlite3.Row

    return connection


# ==========================================
# INVESTIGATION DATABASE
# ==========================================

def initialize_investigation_database():

    connection = get_database()

    try:

        connection.execute("""
            CREATE TABLE IF NOT EXISTS investigations (
                event_id INTEGER PRIMARY KEY,
                severity TEXT NOT NULL DEFAULT 'Medium',
                reason TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'Pending',
                notes TEXT DEFAULT '',
                updated_at TEXT NOT NULL
            )
        """)

        connection.execute("""
            CREATE TABLE IF NOT EXISTS investigation_history (
                history_id INTEGER PRIMARY KEY AUTOINCREMENT,
                event_id INTEGER NOT NULL,
                previous_status TEXT,
                new_status TEXT NOT NULL,
                previous_severity TEXT,
                new_severity TEXT NOT NULL,
                previous_notes TEXT DEFAULT '',
                new_notes TEXT DEFAULT '',
                changed_at TEXT NOT NULL,
                FOREIGN KEY (event_id)
                REFERENCES investigations(event_id)
            )
        """)

        connection.commit()

        print("Investigation database initialized successfully!")
        print("Investigation history database initialized successfully!")

    finally:

        connection.close()


# ==========================================
# EVIDENCE DATABASE
# ==========================================

def initialize_evidence_database():

    connection = get_database()

    try:

        connection.execute("""
            CREATE TABLE IF NOT EXISTS evidence (
                evidence_id INTEGER PRIMARY KEY AUTOINCREMENT,
                evidence_name TEXT NOT NULL,
                description TEXT DEFAULT '',
                evidence_type TEXT NOT NULL,
                stored_path TEXT NOT NULL,
                sha256_hash TEXT NOT NULL,
                registered_at TEXT NOT NULL
            )
        """)

        connection.execute("""
            CREATE TABLE IF NOT EXISTS evidence_custody (
                custody_id INTEGER PRIMARY KEY AUTOINCREMENT,
                evidence_id INTEGER NOT NULL,
                action TEXT NOT NULL,
                details TEXT DEFAULT '',
                performed_at TEXT NOT NULL,
                FOREIGN KEY (evidence_id)
                REFERENCES evidence(evidence_id)
            )
        """)

        connection.commit()

        print("Evidence database initialized successfully!")
        print("Evidence custody database initialized successfully!")

    finally:

        connection.close()


# ==========================================
# HELPER: GET LATEST INTEGRITY STATUS
# ==========================================

def get_latest_integrity_status(connection, evidence_id):

    record = connection.execute("""
        SELECT action
        FROM evidence_custody
        WHERE evidence_id = ?
        AND action IN (
            'Integrity Verified',
            'Integrity Check Failed'
        )
        ORDER BY custody_id DESC
        LIMIT 1
    """, (evidence_id,)).fetchone()

    if record is None:
        return "Pending"

    if record["action"] == "Integrity Verified":
        return "Verified"

    if record["action"] == "Integrity Check Failed":
        return "Failed"

    return "Pending"


# ==========================================
# HELPER: FORMAT EVIDENCE RECORD
# ==========================================

def format_evidence_record(connection, record):

    item = dict(record)

    item["evidence_code"] = (
        f"EVD-{item['evidence_id']:05d}"
    )

    stored_path = item.get("stored_path", "")

    stored_name = (
        Path(stored_path).name
        if stored_path else ""
    )

    if (
        len(stored_name) > 33
        and stored_name[32] == "_"
        and all(
            character in "0123456789abcdef"
            for character in stored_name[:32].lower()
        )
    ):

        item["original_filename"] = stored_name[33:]

    else:

        item["original_filename"] = stored_name

    item["integrity_status"] = get_latest_integrity_status(
        connection,
        item["evidence_id"]
    )

    item.pop("stored_path", None)

    return item


# ==========================================
# SEVERITY CLASSIFICATION
# ==========================================

def classify_severity(event):

    event_type = str(event["event_type"]).upper()
    status = str(event["status"]).upper()
    device = str(event["device"]).lower()

    reasons = []

    if event_type == "ADMIN_ACCESS":

        severity = "High"

        reasons.append(
            "Administrative access was flagged for investigation."
        )

    elif status == "FAILED":

        severity = "Medium"

        reasons.append(
            "Failed security activity was identified."
        )

    else:

        severity = "Low"

        reasons.append(
            "The AI model identified unusual activity."
        )

    if device == "unknown":

        reasons.append(
            "The event originated from an unknown device."
        )

        if severity == "Low":
            severity = "Medium"

    return severity, " ".join(reasons)


# ==========================================
# HOME API
# ==========================================

@app.route("/")
def home():

    return "Welcome to CyberSleuth!"


# ==========================================
# HEALTH API
# ==========================================

@app.route("/health")
def health():

    return jsonify({
        "project": "CyberSleuth",
        "status": "Running successfully",
        "version": "1.0"
    })


# ==========================================
# DASHBOARD API
# ==========================================

@app.route("/api/dashboard")
def dashboard():

    connection = get_database()

    try:

        total = connection.execute("""
            SELECT COUNT(*) FROM security_events
        """).fetchone()[0]

        normal = connection.execute("""
            SELECT COUNT(*)
            FROM security_events
            WHERE prediction = 1
        """).fetchone()[0]

        anomalies = connection.execute("""
            SELECT COUNT(*)
            FROM security_events
            WHERE prediction = -1
        """).fetchone()[0]

        return jsonify({
            "total_events": total,
            "normal_events": normal,
            "anomalous_events": anomalies
        })

    finally:

        connection.close()


# ==========================================
# ANOMALY DETECTION API
# ==========================================

@app.route("/api/anomalies")
def get_anomalies():

    connection = get_database()

    try:

        records = connection.execute("""
            SELECT
                event_id,
                username,
                event_type,
                source_ip,
                device,
                analysis
            FROM security_events
            WHERE prediction = -1
            ORDER BY event_id
        """).fetchall()

        return jsonify([
            dict(record) for record in records
        ])

    finally:

        connection.close()


# ==========================================
# DAY 27: SECURITY DASHBOARD ANALYTICS
# ==========================================

@app.route("/api/security/analytics", methods=["GET"])
def security_analytics():

    connection = get_database()

    try:

        overview = connection.execute("""
            SELECT
                COUNT(*) AS total_events,

                SUM(CASE WHEN prediction = 1 THEN 1 ELSE 0 END)
                    AS normal_events,

                SUM(CASE WHEN prediction = -1 THEN 1 ELSE 0 END)
                    AS anomalous_events

            FROM security_events
        """).fetchone()

        event_type_records = connection.execute("""
            SELECT
                event_type,
                COUNT(*) AS total,

                SUM(
                    CASE WHEN prediction = -1 THEN 1 ELSE 0 END
                ) AS anomalous

            FROM security_events
            GROUP BY event_type
            ORDER BY total DESC
        """).fetchall()

        date_records = connection.execute("""
            SELECT
                DATE(timestamp) AS event_date,
                COUNT(*) AS total_events,

                SUM(
                    CASE WHEN prediction = -1 THEN 1 ELSE 0 END
                ) AS anomalous_events

            FROM security_events
            GROUP BY DATE(timestamp)
            ORDER BY event_date ASC
        """).fetchall()

        user_records = connection.execute("""
            SELECT
                username,
                COUNT(*) AS anomalous_events

            FROM security_events
            WHERE prediction = -1
            GROUP BY username
            ORDER BY anomalous_events DESC
        """).fetchall()

        return jsonify({

            "message": (
                "Security dashboard analytics retrieved successfully."
            ),

            "overview": {
                "total_events": overview["total_events"] or 0,
                "normal_events": overview["normal_events"] or 0,
                "anomalous_events": overview["anomalous_events"] or 0
            },

            "event_type_statistics": [
                dict(record) for record in event_type_records
            ],

            "daily_statistics": [
                dict(record) for record in date_records
            ],

            "anomalous_users": [
                dict(record) for record in user_records
            ]

        }), 200

    except Exception as error:

        print("Security analytics error:", error)

        return jsonify({
            "error": "Unable to retrieve security analytics."
        }), 500

    finally:

        connection.close()


# ==========================================
# DAY 31 + DAY 38:
# INVESTIGATION SEARCH, FILTERING AND SORTING
# ==========================================

@app.route("/api/investigations", methods=["GET"])
def get_investigations():

    search_query = request.args.get("q", "").strip()

    severity_filter = request.args.get("severity", "").strip()

    status_filter = request.args.get("status", "").strip()

    sort_order = request.args.get(
        "sort",
        "newest"
    ).strip().lower()

    if len(search_query) > 150:

        return jsonify({
            "error": "Search query cannot exceed 150 characters."
        }), 400

    allowed_severities = [
        "Low",
        "Medium",
        "High"
    ]

    if severity_filter and severity_filter not in allowed_severities:

        return jsonify({
            "error": "Invalid severity filter.",
            "allowed_severities": allowed_severities
        }), 400

    allowed_statuses = [
        "Pending",
        "Under Investigation",
        "Resolved"
    ]

    if status_filter and status_filter not in allowed_statuses:

        return jsonify({
            "error": "Invalid status filter.",
            "allowed_statuses": allowed_statuses
        }), 400

    if sort_order not in ["newest", "oldest"]:

        return jsonify({
            "error": "Invalid sort order.",
            "allowed_sort_orders": [
                "newest",
                "oldest"
            ]
        }), 400

    connection = get_database()

    try:

        events = connection.execute("""
            SELECT *
            FROM security_events
            WHERE prediction = -1
        """).fetchall()

        for event in events:

            event_data = dict(event)

            severity, reason = classify_severity(event_data)

            connection.execute("""
                INSERT OR IGNORE INTO investigations (
                    event_id,
                    severity,
                    reason,
                    status,
                    notes,
                    updated_at
                )
                VALUES (?, ?, ?, 'Pending', '', ?)
            """, (
                event_data["event_id"],
                severity,
                reason,
                datetime.now(timezone.utc).isoformat()
            ))

        connection.commit()

        conditions = [
            "se.prediction = -1"
        ]

        parameters = []

        if search_query:

            search_pattern = f"%{search_query}%"

            conditions.append("""
                (
                    CAST(se.event_id AS TEXT) LIKE ?
                    OR se.username LIKE ?
                    OR se.source_ip LIKE ?
                )
            """)

            parameters.extend([
                search_pattern,
                search_pattern,
                search_pattern
            ])

        if severity_filter:

            conditions.append(
                "i.severity = ?"
            )

            parameters.append(severity_filter)

        if status_filter:

            conditions.append(
                "i.status = ?"
            )

            parameters.append(status_filter)

        where_clause = " AND ".join(conditions)

        sort_direction = (
            "DESC"
            if sort_order == "newest"
            else "ASC"
        )

        # DAY 38 FIX:
        # Sort using the actual security event timestamp.
        # Do not use i.updated_at because that field changes
        # whenever an investigation is edited.

        query = f"""
            SELECT
                se.*,
                i.severity,
                i.reason,
                i.status AS investigation_status,
                i.notes,
                i.updated_at

            FROM security_events se

            INNER JOIN investigations i
            ON se.event_id = i.event_id

            WHERE {where_clause}

            ORDER BY
                se.timestamp {sort_direction},
                se.event_id {sort_direction}
        """

        records = connection.execute(
            query,
            parameters
        ).fetchall()

        results = [
            dict(record)
            for record in records
        ]

        return jsonify({

            "message": (
                "Investigation search and filtering completed successfully."
            ),

            "filters": {
                "search": search_query,
                "severity": severity_filter or "All",
                "status": status_filter or "All",
                "sort": sort_order
            },

            "total_results": len(results),

            "investigations": results

        }), 200

    except Exception as error:

        print("Investigation search error:", error)

        return jsonify({
            "error": "Unable to retrieve investigations."
        }), 500

    finally:

        connection.close()


# ==========================================
# DAY 29: UPDATE INVESTIGATION
# ==========================================

@app.route(
    "/api/investigations/<int:event_id>",
    methods=["PUT"]
)
def update_investigation(event_id):

    data = request.get_json(silent=True) or {}

    allowed_statuses = [
        "Pending",
        "Under Investigation",
        "Resolved"
    ]

    new_status = data.get("status")

    if new_status not in allowed_statuses:

        return jsonify({
            "error": "Invalid investigation status",
            "allowed_statuses": allowed_statuses
        }), 400

    notes = data.get("notes", "")

    if not isinstance(notes, str):

        return jsonify({
            "error": "Notes must be text"
        }), 400

    if len(notes) > 2000:

        return jsonify({
            "error": "Notes cannot exceed 2000 characters"
        }), 400

    notes = notes.strip()

    connection = get_database()

    try:

        event = connection.execute("""
            SELECT *
            FROM security_events
            WHERE event_id = ?
            AND prediction = -1
        """, (event_id,)).fetchone()

        if event is None:

            return jsonify({
                "error": "Flagged security event not found"
            }), 404

        event_data = dict(event)

        severity, reason = classify_severity(event_data)

        previous = connection.execute("""
            SELECT *
            FROM investigations
            WHERE event_id = ?
        """, (event_id,)).fetchone()

        if previous is None:

            previous_status = "Pending"
            previous_severity = severity
            previous_notes = ""

        else:

            previous_status = previous["status"]
            previous_severity = previous["severity"]
            previous_notes = previous["notes"] or ""

        updated_at = datetime.now(timezone.utc).isoformat()

        connection.execute("""
            INSERT INTO investigations (
                event_id,
                severity,
                reason,
                status,
                notes,
                updated_at
            )
            VALUES (?, ?, ?, ?, ?, ?)

            ON CONFLICT(event_id)
            DO UPDATE SET
                severity = excluded.severity,
                reason = excluded.reason,
                status = excluded.status,
                notes = excluded.notes,
                updated_at = excluded.updated_at
        """, (
            event_id,
            severity,
            reason,
            new_status,
            notes,
            updated_at
        ))

        connection.execute("""
            INSERT INTO investigation_history (
                event_id,
                previous_status,
                new_status,
                previous_severity,
                new_severity,
                previous_notes,
                new_notes,
                changed_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            event_id,
            previous_status,
            new_status,
            previous_severity,
            severity,
            previous_notes,
            notes,
            updated_at
        ))

        connection.commit()

        return jsonify({

            "message": (
                "Investigation updated and history recorded successfully!"
            ),

            "event_id": event_id,
            "severity": severity,
            "status": new_status,
            "notes": notes,
            "updated_at": updated_at

        }), 200

    except Exception as error:

        connection.rollback()

        print("Investigation update error:", error)

        return jsonify({
            "error": "Unable to update investigation."
        }), 500

    finally:

        connection.close()


# ==========================================
# DAY 29: INVESTIGATION ACTIVITY HISTORY
# ==========================================

@app.route(
    "/api/investigations/<int:event_id>/history",
    methods=["GET"]
)
def get_investigation_history(event_id):

    connection = get_database()

    try:

        event = connection.execute("""
            SELECT
                event_id,
                username,
                event_type,
                source_ip
            FROM security_events
            WHERE event_id = ?
            AND prediction = -1
        """, (event_id,)).fetchone()

        if event is None:

            return jsonify({
                "error": "Flagged security event not found."
            }), 404

        records = connection.execute("""
            SELECT
                history_id,
                event_id,
                previous_status,
                new_status,
                previous_severity,
                new_severity,
                previous_notes,
                new_notes,
                changed_at
            FROM investigation_history
            WHERE event_id = ?
            ORDER BY history_id DESC
        """, (event_id,)).fetchall()

        history = [
            dict(record) for record in records
        ]

        return jsonify({

            "message": (
                "Investigation activity history retrieved successfully."
            ),

            "event": dict(event),
            "total_activities": len(history),
            "history": history

        }), 200

    except Exception as error:

        print("Investigation history error:", error)

        return jsonify({
            "error": "Unable to retrieve investigation history."
        }), 500

    finally:

        connection.close()


# ==========================================
# DAY 30: GENERATE INVESTIGATION REPORT
# ==========================================

@app.route(
    "/api/investigations/<int:event_id>/report",
    methods=["GET"]
)
def download_investigation_report(event_id):

    connection = get_database()

    try:

        event = connection.execute("""
            SELECT *
            FROM security_events
            WHERE event_id = ?
            AND prediction = -1
        """, (event_id,)).fetchone()

        if event is None:

            return jsonify({
                "success": False,
                "error": "Flagged security event not found."
            }), 404

        event_data = dict(event)

        severity, reason = classify_severity(event_data)

        connection.execute("""
            INSERT OR IGNORE INTO investigations (
                event_id,
                severity,
                reason,
                status,
                notes,
                updated_at
            )
            VALUES (?, ?, ?, 'Pending', '', ?)
        """, (
            event_id,
            severity,
            reason,
            datetime.now(timezone.utc).isoformat()
        ))

        connection.commit()

    except Exception as error:

        print("Investigation report preparation error:", error)

        return jsonify({
            "success": False,
            "error": "Unable to prepare investigation report."
        }), 500

    finally:

        connection.close()

    try:

        from report_generator import generate_investigation_report

        report_path = generate_investigation_report(event_id)

        return send_file(
            report_path,
            as_attachment=True,
            download_name=(
                f"CyberSleuth_Investigation_Report_Event_{event_id}.pdf"
            ),
            mimetype="application/pdf"
        )

    except ValueError as error:

        return jsonify({
            "success": False,
            "error": str(error)
        }), 404

    except Exception as error:

        print("Investigation report generation error:", error)

        return jsonify({
            "success": False,
            "error": "Unable to generate investigation report."
        }), 500


# ==========================================
# DAY 28: INVESTIGATION ANALYTICS
# ==========================================

@app.route(
    "/api/investigations/analytics",
    methods=["GET"]
)
def investigation_analytics():

    connection = get_database()

    try:

        flagged_events = connection.execute("""
            SELECT *
            FROM security_events
            WHERE prediction = -1
        """).fetchall()

        for event in flagged_events:

            event_data = dict(event)

            severity, reason = classify_severity(event_data)

            connection.execute("""
                INSERT OR IGNORE INTO investigations (
                    event_id,
                    severity,
                    reason,
                    status,
                    notes,
                    updated_at
                )
                VALUES (?, ?, ?, 'Pending', '', ?)
            """, (
                event_data["event_id"],
                severity,
                reason,
                datetime.now(timezone.utc).isoformat()
            ))

        connection.commit()

        overview = connection.execute("""
            SELECT
                COUNT(*) AS total_investigations,

                SUM(
                    CASE WHEN status = 'Pending' THEN 1 ELSE 0 END
                ) AS pending_investigations,

                SUM(
                    CASE WHEN status = 'Under Investigation'
                    THEN 1 ELSE 0 END
                ) AS active_investigations,

                SUM(
                    CASE WHEN status = 'Resolved' THEN 1 ELSE 0 END
                ) AS resolved_investigations

            FROM investigations
        """).fetchone()

        total = overview["total_investigations"] or 0
        pending = overview["pending_investigations"] or 0
        active = overview["active_investigations"] or 0
        resolved = overview["resolved_investigations"] or 0

        resolution_rate = (
            round((resolved / total) * 100, 2)
            if total > 0 else 0.0
        )

        severity_records = connection.execute("""
            SELECT severity, COUNT(*) AS total
            FROM investigations
            GROUP BY severity
            ORDER BY
                CASE severity
                    WHEN 'High' THEN 1
                    WHEN 'Medium' THEN 2
                    WHEN 'Low' THEN 3
                    ELSE 4
                END
        """).fetchall()

        status_records = connection.execute("""
            SELECT status, COUNT(*) AS total
            FROM investigations
            GROUP BY status
            ORDER BY
                CASE status
                    WHEN 'Pending' THEN 1
                    WHEN 'Under Investigation' THEN 2
                    WHEN 'Resolved' THEN 3
                    ELSE 4
                END
        """).fetchall()

        return jsonify({

            "message": (
                "Investigation analytics retrieved successfully."
            ),

            "overview": {
                "total_investigations": total,
                "pending_investigations": pending,
                "active_investigations": active,
                "resolved_investigations": resolved,
                "resolution_rate": resolution_rate
            },

            "severity_statistics": [
                dict(record) for record in severity_records
            ],

            "status_statistics": [
                dict(record) for record in status_records
            ]

        }), 200

    except Exception as error:

        print("Investigation analytics error:", error)

        return jsonify({
            "error": "Unable to retrieve investigation analytics."
        }), 500

    finally:

        connection.close()


# ==========================================
# CSV UPLOAD API
# ==========================================

@app.route("/api/upload", methods=["POST"])
def upload_logs():

    if "file" not in request.files:

        return jsonify({
            "error": "No file selected"
        }), 400

    uploaded_file = request.files["file"]

    if uploaded_file.filename == "":

        return jsonify({
            "error": "Please select a CSV file"
        }), 400

    filename = secure_filename(uploaded_file.filename)

    if not filename.lower().endswith(".csv"):

        return jsonify({
            "error": "Only CSV files are allowed"
        }), 400

    save_path = None

    try:

        df = pd.read_csv(uploaded_file)

        required_columns = [
            "event_id",
            "timestamp",
            "username",
            "source_ip",
            "event_type",
            "status",
            "device"
        ]

        missing_columns = [
            column for column in required_columns
            if column not in df.columns
        ]

        if missing_columns:

            return jsonify({
                "error": "Missing required columns",
                "missing_columns": missing_columns
            }), 400

        if df.empty:

            return jsonify({
                "error": "CSV file is empty"
            }), 400

        if df[required_columns].isnull().any().any():

            return jsonify({
                "error": "CSV contains missing values"
            }), 400

        if df["event_id"].duplicated().any():

            return jsonify({
                "error": "Duplicate event IDs found"
            }), 400

        valid_timestamps = pd.to_datetime(
            df["timestamp"],
            errors="coerce"
        )

        if valid_timestamps.isnull().any():

            return jsonify({
                "error": "Invalid timestamps found"
            }), 400

        if not df["status"].isin(
            ["SUCCESS", "FAILED"]
        ).all():

            return jsonify({
                "error": "Invalid status values"
            }), 400

        saved_name = uuid.uuid4().hex + "_" + filename

        save_path = UPLOAD_DIR / saved_name

        uploaded_file.seek(0)
        uploaded_file.save(save_path)

        return jsonify({

            "message": "Security log uploaded successfully!",
            "filename": saved_name,
            "original_filename": filename,
            "saved_file": saved_name,
            "total_records": len(df)

        }), 200

    except Exception:

        if save_path and save_path.exists():
            save_path.unlink()

        return jsonify({
            "error": "Unable to read or validate this CSV file"
        }), 400


# ==========================================
# AI ANALYSIS OF UPLOADED CSV
# ==========================================

@app.route("/api/analyze-upload", methods=["POST"])
def analyze_upload():

    data = request.get_json(silent=True) or {}

    filename = (
        data.get("saved_file")
        or data.get("filename")
        or ""
    )

    if not isinstance(filename, str) or not filename:

        return jsonify({
            "error": "Uploaded filename is required"
        }), 400

    if Path(filename).name != filename:

        return jsonify({
            "error": "Invalid uploaded filename"
        }), 400

    file_path = UPLOAD_DIR / filename

    if not file_path.is_file():

        return jsonify({
            "error": "Uploaded file not found"
        }), 404

    try:

        results = analyze_uploaded_logs(file_path)

        return jsonify({

            "message": "AI analysis completed successfully!",
            "results": results

        }), 200

    except Exception as error:

        print("Uploaded log analysis error:", error)

        return jsonify({
            "error": (
                "AI analysis failed. Please check the uploaded CSV and AI model."
            )
        }), 500


# ==========================================
# DAY 16: REGISTER DIGITAL EVIDENCE
# ==========================================

@app.route("/api/evidence", methods=["POST"])
def register_evidence():

    if "file" not in request.files:

        return jsonify({
            "error": "Please select an evidence file."
        }), 400

    uploaded_file = request.files["file"]

    if not uploaded_file.filename:

        return jsonify({
            "error": "Evidence filename is missing."
        }), 400

    original_filename = secure_filename(
        uploaded_file.filename
    )

    if not original_filename:

        return jsonify({
            "error": "Invalid filename."
        }), 400

    evidence_name = request.form.get(
        "evidence_name",
        original_filename
    ).strip()

    description = request.form.get(
        "description",
        ""
    ).strip()

    evidence_type = request.form.get(
        "evidence_type",
        "Other"
    ).strip()

    if not evidence_name or not evidence_type:

        return jsonify({
            "error": "Evidence name and type are required."
        }), 400

    if len(evidence_name) > 150 or len(description) > 1000:

        return jsonify({
            "error": "Evidence name or description is too long."
        }), 400

    saved_filename = uuid.uuid4().hex + "_" + original_filename

    save_path = EVIDENCE_DIR / saved_filename

    connection = get_database()

    try:

        uploaded_file.save(save_path)

        file_hash = calculate_file_hash(save_path)

        registered_at = datetime.now(
            timezone.utc
        ).isoformat()

        cursor = connection.execute("""
            INSERT INTO evidence (
                evidence_name,
                description,
                evidence_type,
                stored_path,
                sha256_hash,
                registered_at
            )
            VALUES (?, ?, ?, ?, ?, ?)
        """, (
            evidence_name,
            description,
            evidence_type,
            str(save_path.resolve()),
            file_hash,
            registered_at
        ))

        database_id = cursor.lastrowid

        record_custody_event(
            connection,
            database_id,
            "Evidence Registered",
            "Evidence file registered and SHA-256 baseline recorded."
        )

        connection.commit()

        return jsonify({

            "message": "Evidence registered successfully!",
            "evidence_id": database_id,
            "evidence_code": f"EVD-{database_id:05d}",
            "evidence_name": evidence_name,
            "evidence_type": evidence_type,
            "sha256_hash": file_hash,
            "registered_at": registered_at

        }), 201

    except Exception as error:

        connection.rollback()

        print("Evidence registration error:", error)

        if save_path.exists():
            save_path.unlink()

        return jsonify({
            "error": "Unable to register evidence."
        }), 500

    finally:

        connection.close()


# ==========================================
# DAY 16 + DAY 32: VIEW REGISTERED EVIDENCE
# ==========================================

@app.route("/api/evidence", methods=["GET"])
def get_evidence():

    connection = get_database()

    try:

        records = connection.execute("""
            SELECT
                evidence_id,
                evidence_name,
                description,
                evidence_type,
                stored_path,
                sha256_hash,
                registered_at
            FROM evidence
            ORDER BY evidence_id DESC
        """).fetchall()

        results = []

        for record in records:

            results.append(
                format_evidence_record(connection, record)
            )

        return jsonify(results), 200

    except Exception as error:

        print("Evidence retrieval error:", error)

        return jsonify({
            "error": "Unable to retrieve evidence records."
        }), 500

    finally:

        connection.close()


# ==========================================
# DAY 20 + DAY 32:
# ADVANCED EVIDENCE SEARCH AND FILTERING
# ==========================================

@app.route("/api/evidence/search", methods=["GET"])
def search_evidence():

    search_query = request.args.get("q", "").strip()

    evidence_type_filter = request.args.get(
        "evidence_type",
        ""
    ).strip()

    integrity_filter = request.args.get(
        "integrity_status",
        ""
    ).strip()

    sort_order = request.args.get(
        "sort",
        "newest"
    ).strip().lower()

    if len(search_query) > 150:

        return jsonify({
            "error": "Search query cannot exceed 150 characters."
        }), 400

    allowed_types = [
        "Security Log",
        "CSV File",
        "System File",
        "Network Log",
        "Other"
    ]

    if evidence_type_filter and evidence_type_filter not in allowed_types:

        return jsonify({
            "error": "Invalid evidence type filter.",
            "allowed_types": allowed_types
        }), 400

    allowed_integrity_statuses = [
        "Verified",
        "Failed",
        "Pending"
    ]

    if integrity_filter and integrity_filter not in allowed_integrity_statuses:

        return jsonify({
            "error": "Invalid integrity status filter.",
            "allowed_integrity_statuses": allowed_integrity_statuses
        }), 400

    allowed_sort_orders = [
        "newest",
        "oldest",
        "name-asc",
        "name-desc"
    ]

    if sort_order not in allowed_sort_orders:

        return jsonify({
            "error": "Invalid sort order.",
            "allowed_sort_orders": allowed_sort_orders
        }), 400

    connection = get_database()

    try:

        conditions = []
        parameters = []

        if search_query:

            search_pattern = f"%{search_query}%"

            conditions.append("""
                (
                    CAST(e.evidence_id AS TEXT) LIKE ?
                    OR (
                        'EVD-' || printf('%05d', e.evidence_id)
                    ) LIKE ?
                    OR e.evidence_name LIKE ?
                    OR e.evidence_type LIKE ?
                    OR e.stored_path LIKE ?
                )
            """)

            parameters.extend([
                search_pattern,
                search_pattern,
                search_pattern,
                search_pattern,
                search_pattern
            ])

        if evidence_type_filter:

            conditions.append(
                "e.evidence_type = ?"
            )

            parameters.append(evidence_type_filter)

        where_clause = ""

        if conditions:
            where_clause = "WHERE " + " AND ".join(conditions)

        sort_columns = {
            "newest": "e.evidence_id DESC",
            "oldest": "e.evidence_id ASC",
            "name-asc": "e.evidence_name COLLATE NOCASE ASC",
            "name-desc": "e.evidence_name COLLATE NOCASE DESC"
        }

        order_clause = sort_columns[sort_order]

        records = connection.execute(f"""
            SELECT
                e.evidence_id,
                e.evidence_name,
                e.description,
                e.evidence_type,
                e.stored_path,
                e.sha256_hash,
                e.registered_at
            FROM evidence e
            {where_clause}
            ORDER BY {order_clause}
        """, parameters).fetchall()

        results = []

        for record in records:

            item = format_evidence_record(
                connection,
                record
            )

            if integrity_filter:

                if item["integrity_status"] != integrity_filter:
                    continue

            results.append(item)

        return jsonify({

            "message": (
                "Advanced evidence search and filtering completed successfully."
            ),

            "filters": {
                "search": search_query,
                "evidence_type": evidence_type_filter or "All",
                "integrity_status": integrity_filter or "All",
                "sort": sort_order
            },

            "total_results": len(results),
            "results": results

        }), 200

    except Exception as error:

        print("Advanced evidence search error:", error)

        return jsonify({
            "error": "Unable to search and filter evidence records."
        }), 500

    finally:

        connection.close()


# ==========================================
# DAY 23: EVIDENCE INTEGRITY DASHBOARD
# ==========================================

@app.route(
    "/api/evidence/integrity-summary",
    methods=["GET"]
)
def evidence_integrity_summary():

    connection = get_database()

    try:

        records = connection.execute("""
            SELECT
                e.evidence_id,

                (
                    SELECT c.action
                    FROM evidence_custody c
                    WHERE c.evidence_id = e.evidence_id
                    AND c.action IN (
                        'Integrity Verified',
                        'Integrity Check Failed'
                    )
                    ORDER BY c.custody_id DESC
                    LIMIT 1
                ) AS latest_integrity_action

            FROM evidence e
        """).fetchall()

        total = len(records)

        verified = 0
        failed = 0
        pending = 0

        for record in records:

            action = record["latest_integrity_action"]

            if action == "Integrity Verified":
                verified += 1

            elif action == "Integrity Check Failed":
                failed += 1

            else:
                pending += 1

        return jsonify({

            "total_evidence": total,
            "verified_evidence": verified,
            "failed_checks": failed,
            "pending_verification": pending,

            "message": (
                "Evidence integrity statistics retrieved successfully."
            )

        }), 200

    finally:

        connection.close()


# ==========================================
# DAY 24: EVIDENCE INTEGRITY VERIFICATION HISTORY
# ==========================================

@app.route(
    "/api/evidence/<int:evidence_id>/integrity-history",
    methods=["GET"]
)
def view_integrity_verification_history(evidence_id):

    connection = get_database()

    try:

        record = connection.execute("""
            SELECT evidence_id, evidence_name
            FROM evidence
            WHERE evidence_id = ?
        """, (evidence_id,)).fetchone()

        if record is None:

            return jsonify({
                "error": "Evidence record not found."
            }), 404

        history = get_integrity_verification_history(
            connection,
            evidence_id
        )

        return jsonify({

            "message": (
                "Evidence integrity verification history "
                "retrieved successfully."
            ),

            "evidence_id": evidence_id,
            "evidence_code": f"EVD-{evidence_id:05d}",
            "evidence_name": record["evidence_name"],
            "total_verifications": len(history),
            "integrity_history": history

        }), 200

    finally:

        connection.close()


# ==========================================
# DAY 26: EVIDENCE INTEGRITY ANALYTICS
# ==========================================

@app.route(
    "/api/evidence/integrity-analytics",
    methods=["GET"]
)
def evidence_integrity_analytics():

    connection = get_database()

    try:

        verification_counts = connection.execute("""
            SELECT
                COUNT(*) AS total_verifications,

                SUM(
                    CASE WHEN action = 'Integrity Verified'
                    THEN 1 ELSE 0 END
                ) AS successful_verifications,

                SUM(
                    CASE WHEN action = 'Integrity Check Failed'
                    THEN 1 ELSE 0 END
                ) AS failed_verifications

            FROM evidence_custody

            WHERE action IN (
                'Integrity Verified',
                'Integrity Check Failed'
            )
        """).fetchone()

        total_verifications = (
            verification_counts["total_verifications"] or 0
        )

        successful_verifications = (
            verification_counts["successful_verifications"] or 0
        )

        failed_verifications = (
            verification_counts["failed_verifications"] or 0
        )

        success_rate = (
            round(
                (successful_verifications / total_verifications) * 100,
                2
            )
            if total_verifications > 0 else 0.0
        )

        latest_status_records = connection.execute("""
            SELECT
                e.evidence_id,

                (
                    SELECT c.action
                    FROM evidence_custody c
                    WHERE c.evidence_id = e.evidence_id
                    AND c.action IN (
                        'Integrity Verified',
                        'Integrity Check Failed'
                    )
                    ORDER BY c.custody_id DESC
                    LIMIT 1
                ) AS latest_integrity_action

            FROM evidence e
        """).fetchall()

        total_evidence = len(latest_status_records)

        currently_verified = 0
        currently_failed = 0
        pending_verification = 0

        for record in latest_status_records:

            action = record["latest_integrity_action"]

            if action == "Integrity Verified":
                currently_verified += 1

            elif action == "Integrity Check Failed":
                currently_failed += 1

            else:
                pending_verification += 1

        return jsonify({

            "message": (
                "Evidence integrity analytics retrieved successfully."
            ),

            "total_evidence": total_evidence,
            "total_verifications": total_verifications,
            "successful_verifications": successful_verifications,
            "failed_verifications": failed_verifications,
            "success_rate": success_rate,
            "currently_verified": currently_verified,
            "currently_failed": currently_failed,
            "pending_verification": pending_verification

        }), 200

    finally:

        connection.close()


# ==========================================
# DAY 16: VERIFY EVIDENCE INTEGRITY
# ==========================================

@app.route(
    "/api/evidence/<int:evidence_id>/verify",
    methods=["POST"]
)
def verify_evidence(evidence_id):

    connection = get_database()

    try:

        record = connection.execute("""
            SELECT *
            FROM evidence
            WHERE evidence_id = ?
        """, (evidence_id,)).fetchone()

        if record is None:

            return jsonify({
                "error": "Evidence record not found."
            }), 404

        file_path = Path(record["stored_path"])

        if not file_path.is_file():

            return jsonify({
                "verified": False,
                "message": "Stored evidence file is missing."
            }), 404

        result = verify_file_integrity(
            file_path,
            record["sha256_hash"]
        )

        action = (
            "Integrity Verified"
            if result["verified"]
            else "Integrity Check Failed"
        )

        record_custody_event(
            connection,
            evidence_id,
            action,
            result["message"]
        )

        connection.commit()

        return jsonify({

            "evidence_id": evidence_id,
            "evidence_code": f"EVD-{evidence_id:05d}",
            "evidence_name": record["evidence_name"],
            **result

        }), 200

    except Exception as error:

        connection.rollback()

        print("Evidence verification error:", error)

        return jsonify({
            "success": False,
            "error": "Unable to verify evidence integrity."
        }), 500

    finally:

        connection.close()


# ==========================================
# DAY 36: DETAILED EVIDENCE HASH COMPARISON
# ==========================================

@app.route(
    "/api/evidence/<int:evidence_id>/compare",
    methods=["POST"]
)
def compare_evidence(evidence_id):

    connection = get_database()

    try:

        record = connection.execute("""
            SELECT *
            FROM evidence
            WHERE evidence_id = ?
        """, (evidence_id,)).fetchone()

        if record is None:

            return jsonify({
                "success": False,
                "error": "Evidence record not found."
            }), 404

        file_path = Path(record["stored_path"])

        if not file_path.is_file():

            return jsonify({
                "success": False,
                "error": "Stored evidence file is missing."
            }), 404

        result = compare_evidence_hashes(
            file_path,
            record["sha256_hash"]
        )

        if result["evidence_unchanged"]:

            action = "Evidence Hash Comparison Matched"

        else:

            action = "Evidence Hash Comparison Mismatch"

        details = (
            result["message"]
            + " Original SHA-256: "
            + result["original_hash"]
            + " Current SHA-256: "
            + result["current_hash"]
        )

        record_custody_event(
            connection,
            evidence_id,
            action,
            details
        )

        connection.commit()

        return jsonify({

            "success": True,

            "evidence_id": evidence_id,
            "evidence_code": f"EVD-{evidence_id:05d}",
            "evidence_name": record["evidence_name"],

            **result

        }), 200

    except FileNotFoundError as error:

        connection.rollback()

        return jsonify({
            "success": False,
            "error": str(error)
        }), 404

    except ValueError as error:

        connection.rollback()

        return jsonify({
            "success": False,
            "error": str(error)
        }), 400

    except Exception as error:

        connection.rollback()

        print("Evidence comparison error:", error)

        return jsonify({
            "success": False,
            "error": "Unable to compare evidence hashes."
        }), 500

    finally:

        connection.close()


# ==========================================
# DAY 17: ANALYZE DIGITAL EVIDENCE METADATA
# ==========================================

@app.route(
    "/api/evidence/<int:evidence_id>/analyze",
    methods=["GET"]
)
def analyze_registered_evidence(evidence_id):

    connection = get_database()

    try:

        record = connection.execute("""
            SELECT *
            FROM evidence
            WHERE evidence_id = ?
        """, (evidence_id,)).fetchone()

        if record is None:

            return jsonify({
                "error": "Evidence record not found."
            }), 404

        file_path = Path(record["stored_path"])

        if not file_path.is_file():

            return jsonify({
                "error": "Stored evidence file is missing."
            }), 404

        metadata = analyze_evidence(file_path)

        record_custody_event(
            connection,
            evidence_id,
            "Metadata Analyzed",
            "Evidence metadata analysis completed successfully."
        )

        connection.commit()

        return jsonify({

            "evidence_id": evidence_id,
            "evidence_code": f"EVD-{evidence_id:05d}",
            "evidence_name": record["evidence_name"],
            "evidence_type": record["evidence_type"],
            "description": record["description"],
            "metadata": metadata

        }), 200

    except Exception as error:

        connection.rollback()

        print("Evidence analysis error:", error)

        return jsonify({
            "error": "Evidence analysis failed."
        }), 500

    finally:

        connection.close()


# ==========================================
# DAY 18: VIEW EVIDENCE CUSTODY HISTORY
# ==========================================

@app.route(
    "/api/evidence/<int:evidence_id>/history",
    methods=["GET"]
)
def view_evidence_history(evidence_id):

    connection = get_database()

    try:

        record = connection.execute("""
            SELECT evidence_id, evidence_name
            FROM evidence
            WHERE evidence_id = ?
        """, (evidence_id,)).fetchone()

        if record is None:

            return jsonify({
                "error": "Evidence record not found."
            }), 404

        history = get_custody_history(
            connection,
            evidence_id
        )

        return jsonify({

            "message": (
                "Evidence custody history retrieved successfully."
            ),

            "evidence_id": evidence_id,
            "evidence_code": f"EVD-{evidence_id:05d}",
            "evidence_name": record["evidence_name"],
            "total_activities": len(history),
            "custody_history": history

        }), 200

    finally:

        connection.close()


# ==========================================
# DAY 33: ADVANCED EVIDENCE ACTIVITY AUDIT
# ==========================================

@app.route(
    "/api/evidence/<int:evidence_id>/audit",
    methods=["GET"]
)
def view_evidence_activity_audit(evidence_id):

    connection = get_database()

    try:

        record = connection.execute("""
            SELECT evidence_id, evidence_name
            FROM evidence
            WHERE evidence_id = ?
        """, (evidence_id,)).fetchone()

        if record is None:

            return jsonify({
                "success": False,
                "error": "Evidence record not found."
            }), 404

        audit = get_evidence_activity_audit(
            connection,
            evidence_id
        )

        return jsonify({

            "success": True,

            "message": (
                "Evidence activity audit retrieved successfully."
            ),

            "evidence_code": f"EVD-{evidence_id:05d}",
            "evidence_name": record["evidence_name"],

            "total_activities": audit["total_activities"],

            "activities": audit["activities"]

        }), 200

    except Exception as error:

        print("Evidence audit error:", error)

        return jsonify({
            "success": False,
            "error": "Unable to retrieve evidence activity audit."
        }), 500

    finally:

        connection.close()


# ==========================================
# DAY 33: EVIDENCE AUDIT SUMMARY
# ==========================================

@app.route(
    "/api/evidence/<int:evidence_id>/audit-summary",
    methods=["GET"]
)
def view_evidence_audit_summary(evidence_id):

    connection = get_database()

    try:

        record = connection.execute("""
            SELECT evidence_id, evidence_name
            FROM evidence
            WHERE evidence_id = ?
        """, (evidence_id,)).fetchone()

        if record is None:

            return jsonify({
                "success": False,
                "error": "Evidence record not found."
            }), 404

        summary = get_evidence_audit_summary(
            connection,
            evidence_id
        )

        return jsonify({

            "success": True,

            "message": (
                "Evidence audit summary retrieved successfully."
            ),

            "evidence_code": f"EVD-{evidence_id:05d}",
            "evidence_name": record["evidence_name"],

            "total_activities": summary["total_activities"],

            "activity_summary": summary["activity_summary"]

        }), 200

    except Exception as error:

        print("Evidence audit summary error:", error)

        return jsonify({
            "success": False,
            "error": "Unable to retrieve evidence audit summary."
        }), 500

    finally:

        connection.close()


# ==========================================
# DAY 35: DOWNLOAD EVIDENCE AUDIT PDF REPORT
# ==========================================

@app.route(
    "/api/evidence/<int:evidence_id>/audit-report",
    methods=["GET"]
)
def download_evidence_audit_report(evidence_id):

    try:

        report_path = generate_evidence_audit_report(
            evidence_id
        )

        return send_file(
            report_path,
            as_attachment=True,
            download_name=(
                f"CyberSleuth_Evidence_Audit_Report_EVD-{evidence_id:05d}.pdf"
            ),
            mimetype="application/pdf"
        )

    except ValueError as error:

        return jsonify({
            "success": False,
            "error": str(error)
        }), 404

    except Exception as error:

        print("Evidence audit report error:", error)

        return jsonify({
            "success": False,
            "error": "Unable to generate evidence audit report."
        }), 500


# ==========================================
# DAY 19 + DAY 33:
# DOWNLOAD CUSTODY REPORT AND RECORD ACTIVITY
# ==========================================

@app.route(
    "/api/evidence/<int:evidence_id>/custody-report",
    methods=["GET"]
)
def download_custody_report(evidence_id):

    try:

        report_path = generate_custody_report(evidence_id)

        connection = get_database()

        try:

            record = connection.execute("""
                SELECT evidence_id
                FROM evidence
                WHERE evidence_id = ?
            """, (evidence_id,)).fetchone()

            if record is None:

                return jsonify({
                    "success": False,
                    "error": "Evidence record not found."
                }), 404

            record_custody_event(
                connection,
                evidence_id,
                "Custody Report Generated",
                "Evidence chain of custody report generated successfully."
            )

            connection.commit()

        finally:

            connection.close()

        return send_file(
            report_path,
            as_attachment=True,
            download_name=(
                f"CyberSleuth_Custody_Report_EVD-{evidence_id:05d}.pdf"
            ),
            mimetype="application/pdf"
        )

    except ValueError as error:

        return jsonify({
            "success": False,
            "error": str(error)
        }), 404

    except Exception as error:

        print("Custody report error:", error)

        return jsonify({
            "success": False,
            "error": "Unable to generate custody report."
        }), 500


# ==========================================
# HANDLE LARGE FILE ERROR
# ==========================================

@app.errorhandler(413)
def file_too_large(error):

    return jsonify({
        "error": "File is too large. Maximum size is 2 MB."
    }), 413


# ==========================================
# START FLASK SERVER
# ==========================================

if __name__ == "__main__":

    initialize_investigation_database()

    initialize_evidence_database()

    app.run(
        host="127.0.0.1",
        port=5000,
        debug=True
    )
