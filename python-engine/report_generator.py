
import sqlite3
from pathlib import Path
from datetime import datetime, timezone
from xml.sax.saxutils import escape

import pandas as pd

from reportlab.platypus import (
    SimpleDocTemplate,
    Paragraph,
    Spacer,
    Table,
    TableStyle
)

from reportlab.lib import colors
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.pagesizes import A4, landscape
from reportlab.lib.enums import TA_CENTER


# ==========================================
# CYBERSLEUTH - REPORT GENERATOR
# ==========================================

BASE_DIR = Path(__file__).resolve().parent
REPORT_DIR = BASE_DIR.parent / "reports"

DATABASE_PATH = BASE_DIR / "cybersleuth.db"
TIMELINE_PATH = BASE_DIR / "forensic_timeline.csv"
HASH_PATH = BASE_DIR / "security_logs.sha256"

PDF_PATH = REPORT_DIR / "CyberSleuth_Forensic_Report.pdf"

REPORT_DIR.mkdir(parents=True, exist_ok=True)


# ==========================================
# COMMON HELPERS
# ==========================================

def safe_text(value):
    """Safely format values for ReportLab paragraphs."""

    if value is None or str(value).strip() == "":
        return "Not available"

    return escape(str(value))


def get_styles():
    styles = getSampleStyleSheet()

    styles.add(
        ParagraphStyle(
            name="ReportTitle",
            parent=styles["Title"],
            fontSize=19,
            leading=23,
            alignment=TA_CENTER,
            textColor=colors.HexColor("#17365D"),
            spaceAfter=15
        )
    )

    styles.add(
        ParagraphStyle(
            name="SectionHeading",
            parent=styles["Heading2"],
            fontSize=12,
            leading=15,
            textColor=colors.HexColor("#17365D"),
            spaceBefore=12,
            spaceAfter=7
        )
    )

    styles.add(
        ParagraphStyle(
            name="SmallCell",
            parent=styles["BodyText"],
            fontSize=7,
            leading=9,
            wordWrap="CJK"
        )
    )

    return styles


def make_table(data, widths=None):
    table = Table(data, colWidths=widths, repeatRows=1)

    table.setStyle(
        TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#17365D")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("LEFTPADDING", (0, 0), (-1, -1), 6),
            ("RIGHTPADDING", (0, 0), (-1, -1), 6),
            ("TOPPADDING", (0, 0), (-1, -1), 6),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1),
             [colors.whitesmoke, colors.lightgrey])
        ])
    )

    return table


# ==========================================
# GENERAL FORENSIC REPORT
# ==========================================

def generate_report():

    REPORT_DIR.mkdir(parents=True, exist_ok=True)

    styles = get_styles()

    document = SimpleDocTemplate(
        str(PDF_PATH),
        pagesize=A4,
        rightMargin=35,
        leftMargin=35,
        topMargin=40,
        bottomMargin=40
    )

    elements = []

    elements.append(
        Paragraph("CyberSleuth - Digital Forensic Report", styles["ReportTitle"])
    )

    elements.append(
        Paragraph(
            "Generated: " + datetime.now(timezone.utc).astimezone().strftime(
                "%Y-%m-%d %H:%M:%S %Z"
            ),
            styles["Normal"]
        )
    )

    elements.append(Spacer(1, 15))

    if TIMELINE_PATH.exists():

        timeline = pd.read_csv(TIMELINE_PATH)

        elements.append(
            Paragraph("Forensic Event Timeline", styles["SectionHeading"])
        )

        data = [
            [Paragraph(safe_text(column), styles["SmallCell"])
             for column in timeline.columns]
        ]

        for _, row in timeline.iterrows():

            data.append([
                Paragraph(safe_text(value), styles["SmallCell"])
                for value in row.tolist()
            ])

        elements.append(make_table(data))

    else:

        elements.append(
            Paragraph("Forensic timeline file was not found.", styles["Normal"])
        )

    elements.append(Spacer(1, 15))

    elements.append(
        Paragraph("Evidence Integrity", styles["SectionHeading"])
    )

    if HASH_PATH.exists():

        hash_value = HASH_PATH.read_text(encoding="utf-8").strip()

        elements.append(
            Paragraph(
                "SHA-256 baseline: " + safe_text(hash_value),
                styles["Normal"]
            )
        )

    else:

        elements.append(
            Paragraph("SHA-256 baseline file was not found.", styles["Normal"])
        )

    elements.append(Spacer(1, 12))

    elements.append(
        Paragraph(
            "AI anomaly flags indicate events requiring review. "
            "They do not independently establish malicious activity.",
            styles["Normal"]
        )
    )

    document.build(elements)

    return str(PDF_PATH)


# ==========================================
# EVIDENCE CHAIN OF CUSTODY REPORT
# ==========================================

def generate_custody_report(evidence_id):

    connection = sqlite3.connect(DATABASE_PATH)
    connection.row_factory = sqlite3.Row

    try:

        evidence = connection.execute(
            """
            SELECT *
            FROM evidence
            WHERE evidence_id = ?
            """,
            (evidence_id,)
        ).fetchone()

        if evidence is None:
            raise ValueError("Evidence record not found.")

        custody_records = connection.execute(
            """
            SELECT *
            FROM evidence_custody
            WHERE evidence_id = ?
            ORDER BY custody_id ASC
            """,
            (evidence_id,)
        ).fetchall()

    finally:

        connection.close()

    evidence = dict(evidence)
    custody_records = [dict(record) for record in custody_records]

    report_path = REPORT_DIR / (
        f"CyberSleuth_Custody_Report_{evidence_id}.pdf"
    )

    styles = get_styles()

    document = SimpleDocTemplate(
        str(report_path),
        pagesize=A4,
        rightMargin=35,
        leftMargin=35,
        topMargin=40,
        bottomMargin=40
    )

    elements = []

    elements.append(
        Paragraph("CyberSleuth - Evidence Chain of Custody", styles["ReportTitle"])
    )

    elements.append(
        Paragraph(
            "Generated: " + datetime.now(timezone.utc).astimezone().strftime(
                "%Y-%m-%d %H:%M:%S %Z"
            ),
            styles["Normal"]
        )
    )

    elements.append(Spacer(1, 15))

    elements.append(
        Paragraph("Evidence Details", styles["SectionHeading"])
    )

    evidence_fields = [
        ("Evidence ID", evidence.get("evidence_id")),
        ("Evidence Code", evidence.get("evidence_code")),
        ("Evidence Name", evidence.get("evidence_name")),
        ("Evidence Type", evidence.get("evidence_type")),
        ("File Size", evidence.get("file_size")),
        ("MIME Type", evidence.get("mime_type")),
        ("SHA-256 Hash", evidence.get("sha256_hash")),
        ("Registered At", evidence.get("registered_at"))
    ]

    evidence_data = [
        [
            Paragraph("Field", styles["SmallCell"]),
            Paragraph("Value", styles["SmallCell"])
        ]
    ]

    for field, value in evidence_fields:

        evidence_data.append([
            Paragraph(safe_text(field), styles["SmallCell"]),
            Paragraph(safe_text(value), styles["SmallCell"])
        ])

    elements.append(
        make_table(evidence_data, [125, 385])
    )

    elements.append(Spacer(1, 18))

    elements.append(
        Paragraph("Chain of Custody History", styles["SectionHeading"])
    )

    custody_data = [[
        Paragraph("ID", styles["SmallCell"]),
        Paragraph("Action", styles["SmallCell"]),
        Paragraph("Details", styles["SmallCell"]),
        Paragraph("Performed At", styles["SmallCell"])
    ]]

    for record in custody_records:

        custody_data.append([
            Paragraph(safe_text(record.get("custody_id")), styles["SmallCell"]),
            Paragraph(safe_text(record.get("action")), styles["SmallCell"]),
            Paragraph(safe_text(record.get("details")), styles["SmallCell"]),
            Paragraph(safe_text(record.get("performed_at")), styles["SmallCell"])
        ])

    if len(custody_data) == 1:

        custody_data.append([
            Paragraph("-", styles["SmallCell"]),
            Paragraph("No activity", styles["SmallCell"]),
            Paragraph("-", styles["SmallCell"]),
            Paragraph("-", styles["SmallCell"])
        ])

    elements.append(
        make_table(custody_data, [45, 115, 190, 160])
    )

    elements.append(Spacer(1, 12))

    elements.append(
        Paragraph(
            "This report records application-level custody history. "
            "It does not independently establish tamper-proof auditing.",
            styles["Normal"]
        )
    )

    document.build(elements)

    return str(report_path)


# ==========================================
# DAY 30 - INDIVIDUAL INVESTIGATION REPORT
# ==========================================

def generate_investigation_report(event_id):

    connection = sqlite3.connect(DATABASE_PATH)
    connection.row_factory = sqlite3.Row

    try:

        # ----------------------------------
        # Retrieve flagged security event
        # ----------------------------------

        event = connection.execute(
            """
            SELECT *
            FROM security_events
            WHERE event_id = ?
            AND prediction = -1
            """,
            (event_id,)
        ).fetchone()

        if event is None:
            raise ValueError("Flagged security event not found.")

        event = dict(event)

        # ----------------------------------
        # Retrieve current investigation
        # ----------------------------------

        investigation = connection.execute(
            """
            SELECT *
            FROM investigations
            WHERE event_id = ?
            """,
            (event_id,)
        ).fetchone()

        if investigation is None:
            raise ValueError("Investigation record not found.")

        investigation = dict(investigation)

        # ----------------------------------
        # Retrieve investigation history
        # ----------------------------------

        history = connection.execute(
            """
            SELECT *
            FROM investigation_history
            WHERE event_id = ?
            ORDER BY history_id ASC
            """,
            (event_id,)
        ).fetchall()

        history = [dict(record) for record in history]

    finally:

        connection.close()

    # --------------------------------------
    # Create report file
    # --------------------------------------

    REPORT_DIR.mkdir(parents=True, exist_ok=True)

    report_path = REPORT_DIR / (
        f"CyberSleuth_Investigation_Report_Event_{event_id}.pdf"
    )

    styles = get_styles()

    document = SimpleDocTemplate(
        str(report_path),
        pagesize=landscape(A4),
        rightMargin=30,
        leftMargin=30,
        topMargin=35,
        bottomMargin=35
    )

    elements = []

    # --------------------------------------
    # Report heading
    # --------------------------------------

    elements.append(
        Paragraph(
            "CyberSleuth - Investigation Report",
            styles["ReportTitle"]
        )
    )

    elements.append(
        Paragraph(
            "Report generated: "
            + datetime.now(timezone.utc).astimezone().strftime(
                "%Y-%m-%d %H:%M:%S %Z"
            ),
            styles["Normal"]
        )
    )

    elements.append(Spacer(1, 15))

    # --------------------------------------
    # Security event details
    # --------------------------------------

    elements.append(
        Paragraph("1. Security Event Details", styles["SectionHeading"])
    )

    event_fields = [
        ("Event ID", event.get("event_id")),
        ("Username", event.get("username")),
        ("Event Type", event.get("event_type")),
        ("Source IP", event.get("source_ip")),
        ("Timestamp", event.get("timestamp")),
        ("Status", event.get("status")),
        ("Device", event.get("device")),
        ("AI Prediction", event.get("prediction"))
    ]

    event_data = [[
        Paragraph("Field", styles["SmallCell"]),
        Paragraph("Value", styles["SmallCell"])
    ]]

    for field, value in event_fields:

        event_data.append([
            Paragraph(safe_text(field), styles["SmallCell"]),
            Paragraph(safe_text(value), styles["SmallCell"])
        ])

    elements.append(
        make_table(event_data, [150, 600])
    )

    elements.append(Spacer(1, 15))

    # --------------------------------------
    # Investigation details
    # --------------------------------------

    elements.append(
        Paragraph("2. Investigation Details", styles["SectionHeading"])
    )

    investigation_fields = [
        ("Severity", investigation.get("severity")),
        ("Status", investigation.get("status")),
        ("Reason", investigation.get("reason")),
        ("Investigation Notes", investigation.get("notes")),
        ("Updated At", investigation.get("updated_at"))
    ]

    investigation_data = [[
        Paragraph("Field", styles["SmallCell"]),
        Paragraph("Value", styles["SmallCell"])
    ]]

    for field, value in investigation_fields:

        investigation_data.append([
            Paragraph(safe_text(field), styles["SmallCell"]),
            Paragraph(safe_text(value), styles["SmallCell"])
        ])

    elements.append(
        make_table(investigation_data, [150, 600])
    )

    elements.append(Spacer(1, 15))

    # --------------------------------------
    # Investigation activity history
    # --------------------------------------

    elements.append(
        Paragraph("3. Investigation Activity History", styles["SectionHeading"])
    )

    history_data = [[
        Paragraph("History ID", styles["SmallCell"]),
        Paragraph("Changed At", styles["SmallCell"]),
        Paragraph("Previous Status", styles["SmallCell"]),
        Paragraph("New Status", styles["SmallCell"]),
        Paragraph("Previous Severity", styles["SmallCell"]),
        Paragraph("New Severity", styles["SmallCell"]),
        Paragraph("Previous Notes", styles["SmallCell"]),
        Paragraph("New Notes", styles["SmallCell"])
    ]]

    for record in history:

        history_data.append([
            Paragraph(safe_text(record.get("history_id")), styles["SmallCell"]),
            Paragraph(safe_text(record.get("changed_at")), styles["SmallCell"]),
            Paragraph(safe_text(record.get("previous_status")), styles["SmallCell"]),
            Paragraph(safe_text(record.get("new_status")), styles["SmallCell"]),
            Paragraph(safe_text(record.get("previous_severity")), styles["SmallCell"]),
            Paragraph(safe_text(record.get("new_severity")), styles["SmallCell"]),
            Paragraph(safe_text(record.get("previous_notes")), styles["SmallCell"]),
            Paragraph(safe_text(record.get("new_notes")), styles["SmallCell"])
        ])

    if len(history_data) == 1:

        history_data.append([
            Paragraph("-", styles["SmallCell"]),
            Paragraph("No history recorded", styles["SmallCell"]),
            Paragraph("-", styles["SmallCell"]),
            Paragraph("-", styles["SmallCell"]),
            Paragraph("-", styles["SmallCell"]),
            Paragraph("-", styles["SmallCell"]),
            Paragraph("-", styles["SmallCell"]),
            Paragraph("-", styles["SmallCell"])
        ])

    elements.append(
        make_table(
            history_data,
            [55, 105, 85, 85, 85, 85, 135, 135]
        )
    )

    elements.append(Spacer(1, 18))

    # --------------------------------------
    # Report interpretation
    # --------------------------------------

    elements.append(
        Paragraph("4. Report Notes", styles["SectionHeading"])
    )

    elements.append(
        Paragraph(
            "The AI anomaly detection result identifies an event that "
            "requires further review. An anomaly flag does not prove "
            "malicious activity. Investigation conclusions should be "
            "based on appropriate evidence and verification.",
            styles["Normal"]
        )
    )

    elements.append(Spacer(1, 8))

    elements.append(
        Paragraph(
            "The investigation activity history is an application-level "
            "record of changes. It is not independently authenticated "
            "or guaranteed to be tamper-proof.",
            styles["Normal"]
        )
    )

    # --------------------------------------
    # Generate PDF
    # --------------------------------------

    document.build(elements)

    return str(report_path)
# ==========================================
# DAY 35: EVIDENCE ACTIVITY AUDIT PDF REPORT
# ==========================================

def generate_evidence_audit_report(evidence_id):

    connection = sqlite3.connect(DATABASE_PATH)
    connection.row_factory = sqlite3.Row

    try:

        # ----------------------------------
        # Retrieve evidence details
        # ----------------------------------

        evidence = connection.execute("""
            SELECT *
            FROM evidence
            WHERE evidence_id = ?
        """, (evidence_id,)).fetchone()

        if evidence is None:
            raise ValueError("Evidence record not found.")

        evidence = dict(evidence)

        # ----------------------------------
        # Retrieve complete activity history
        # ----------------------------------

        activities = connection.execute("""
            SELECT
                custody_id,
                evidence_id,
                action,
                details,
                performed_at
            FROM evidence_custody
            WHERE evidence_id = ?
            ORDER BY custody_id ASC
        """, (evidence_id,)).fetchall()

        activities = [
            dict(record) for record in activities
        ]

        # ----------------------------------
        # Retrieve latest integrity status
        # ----------------------------------

        latest_integrity = connection.execute("""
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

        if latest_integrity is None:
            integrity_status = "Pending"
        elif latest_integrity["action"] == "Integrity Verified":
            integrity_status = "Verified"
        else:
            integrity_status = "Failed"

    finally:

        connection.close()

    # --------------------------------------
    # Determine original filename
    # --------------------------------------

    stored_name = Path(
        evidence.get("stored_path", "")
    ).name

    original_filename = stored_name

    if (
        len(stored_name) > 33
        and stored_name[32] == "_"
        and all(
            character in "0123456789abcdef"
            for character in stored_name[:32].lower()
        )
    ):
        original_filename = stored_name[33:]

    # --------------------------------------
    # Count activity types
    # --------------------------------------

    activity_counts = {}

    for activity in activities:

        action = activity.get("action", "Unknown")

        activity_counts[action] = (
            activity_counts.get(action, 0) + 1
        )

    # --------------------------------------
    # Create PDF report
    # --------------------------------------

    REPORT_DIR.mkdir(parents=True, exist_ok=True)

    report_path = REPORT_DIR / (
        f"CyberSleuth_Evidence_Audit_Report_EVD-{evidence_id:05d}.pdf"
    )

    styles = get_styles()

    document = SimpleDocTemplate(
        str(report_path),
        pagesize=landscape(A4),
        rightMargin=30,
        leftMargin=30,
        topMargin=35,
        bottomMargin=35
    )

    elements = []

    # --------------------------------------
    # Report heading
    # --------------------------------------

    elements.append(
        Paragraph(
            "CyberSleuth - Evidence Activity Audit Report",
            styles["ReportTitle"]
        )
    )

    elements.append(
        Paragraph(
            "Generated: "
            + datetime.now(timezone.utc).astimezone().strftime(
                "%Y-%m-%d %H:%M:%S %Z"
            ),
            styles["Normal"]
        )
    )

    elements.append(Spacer(1, 15))

    # --------------------------------------
    # Evidence details
    # --------------------------------------

    elements.append(
        Paragraph(
            "1. Digital Evidence Details",
            styles["SectionHeading"]
        )
    )

    evidence_fields = [
        ("Evidence ID", evidence.get("evidence_id")),
        ("Evidence Code", f"EVD-{evidence_id:05d}"),
        ("Evidence Name", evidence.get("evidence_name")),
        ("Original Filename", original_filename),
        ("Evidence Type", evidence.get("evidence_type")),
        ("Description", evidence.get("description")),
        ("SHA-256 Hash", evidence.get("sha256_hash")),
        ("Registered At", evidence.get("registered_at")),
        ("Current Integrity Status", integrity_status)
    ]

    evidence_data = [[
        Paragraph("Field", styles["SmallCell"]),
        Paragraph("Value", styles["SmallCell"])
    ]]

    for field, value in evidence_fields:

        evidence_data.append([
            Paragraph(safe_text(field), styles["SmallCell"]),
            Paragraph(safe_text(value), styles["SmallCell"])
        ])

    elements.append(
        make_table(evidence_data, [155, 565])
    )

    elements.append(Spacer(1, 15))

    # --------------------------------------
    # Activity summary
    # --------------------------------------

    elements.append(
        Paragraph(
            "2. Evidence Activity Summary",
            styles["SectionHeading"]
        )
    )

    summary_data = [[
        Paragraph("Activity", styles["SmallCell"]),
        Paragraph("Total Occurrences", styles["SmallCell"])
    ]]

    for action, total in sorted(activity_counts.items()):

        summary_data.append([
            Paragraph(safe_text(action), styles["SmallCell"]),
            Paragraph(safe_text(total), styles["SmallCell"])
        ])

    if not activity_counts:

        summary_data.append([
            Paragraph("No activities recorded", styles["SmallCell"]),
            Paragraph("0", styles["SmallCell"])
        ])

    summary_data.append([
        Paragraph("Total Activities", styles["SmallCell"]),
        Paragraph(
            safe_text(len(activities)),
            styles["SmallCell"]
        )
    ])

    elements.append(
        make_table(summary_data, [500, 220])
    )

    elements.append(Spacer(1, 15))

    # --------------------------------------
    # Complete activity history
    # --------------------------------------

    elements.append(
        Paragraph(
            "3. Complete Evidence Activity History",
            styles["SectionHeading"]
        )
    )

    activity_data = [[
        Paragraph("Activity ID", styles["SmallCell"]),
        Paragraph("Evidence ID", styles["SmallCell"]),
        Paragraph("Action", styles["SmallCell"]),
        Paragraph("Details", styles["SmallCell"]),
        Paragraph("Performed At", styles["SmallCell"])
    ]]

    for activity in activities:

        activity_data.append([
            Paragraph(
                safe_text(activity.get("custody_id")),
                styles["SmallCell"]
            ),
            Paragraph(
                safe_text(activity.get("evidence_id")),
                styles["SmallCell"]
            ),
            Paragraph(
                safe_text(activity.get("action")),
                styles["SmallCell"]
            ),
            Paragraph(
                safe_text(activity.get("details")),
                styles["SmallCell"]
            ),
            Paragraph(
                safe_text(activity.get("performed_at")),
                styles["SmallCell"]
            )
        ])

    if not activities:

        activity_data.append([
            Paragraph("-", styles["SmallCell"]),
            Paragraph("-", styles["SmallCell"]),
            Paragraph("No activity recorded", styles["SmallCell"]),
            Paragraph("-", styles["SmallCell"]),
            Paragraph("-", styles["SmallCell"])
        ])

    elements.append(
        make_table(
            activity_data,
            [65, 75, 145, 245, 190]
        )
    )

    elements.append(Spacer(1, 18))

    # --------------------------------------
    # Report notes
    # --------------------------------------

    elements.append(
        Paragraph(
            "4. Audit Report Notes",
            styles["SectionHeading"]
        )
    )

    elements.append(
        Paragraph(
            "This report summarizes the evidence details, recorded "
            "application activities and integrity verification history "
            "available in the CyberSleuth database at the time of "
            "generation. The SHA-256 value is the registered baseline "
            "used by the application for integrity verification.",
            styles["Normal"]
        )
    )

    elements.append(Spacer(1, 8))

    elements.append(
        Paragraph(
            "The activity history is an application-level audit record. "
            "This report does not independently establish that the "
            "records are tamper-proof or externally authenticated.",
            styles["Normal"]
        )
    )

    # --------------------------------------
    # Generate PDF
    # --------------------------------------

    document.build(elements)

    return str(report_path)