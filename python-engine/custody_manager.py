
from datetime import datetime, timezone


# ==========================================
# CYBERSLEUTH - EVIDENCE CHAIN OF CUSTODY
# ==========================================


# ==========================================
# RECORD CUSTODY EVENT
# ==========================================

def record_custody_event(
    connection,
    evidence_id,
    action,
    details=""
):
    """
    Record an activity performed on registered evidence.
    """

    allowed_actions = [
        "Evidence Registered",
        "Integrity Verified",
        "Integrity Check Failed",
        "Metadata Analyzed",
        "Custody Report Generated",

        # DAY 36: HASH COMPARISON
        "Evidence Hash Comparison Matched",
        "Evidence Hash Comparison Mismatch"
    ]

    if action not in allowed_actions:
        raise ValueError("Invalid custody action.")

    timestamp = datetime.now(
        timezone.utc
    ).isoformat()

    connection.execute("""
        INSERT INTO evidence_custody (
            evidence_id,
            action,
            details,
            performed_at
        )
        VALUES (?, ?, ?, ?)
    """, (
        evidence_id,
        action,
        details,
        timestamp
    ))

    return {
        "evidence_id": evidence_id,
        "action": action,
        "details": details,
        "performed_at": timestamp
    }


# ==========================================
# RETRIEVE COMPLETE CUSTODY HISTORY
# ==========================================

def get_custody_history(
    connection,
    evidence_id
):
    records = connection.execute("""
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

    return [
        dict(record)
        for record in records
    ]


# ==========================================
# DAY 24: INTEGRITY VERIFICATION HISTORY
# ==========================================

def get_integrity_verification_history(
    connection,
    evidence_id
):
    records = connection.execute("""
        SELECT
            custody_id,
            evidence_id,
            action,
            details,
            performed_at
        FROM evidence_custody
        WHERE evidence_id = ?
        AND action IN (
            'Integrity Verified',
            'Integrity Check Failed'
        )
        ORDER BY custody_id DESC
    """, (evidence_id,)).fetchall()

    return [
        dict(record)
        for record in records
    ]


# ==========================================
# DAY 33: EVIDENCE ACTIVITY AUDIT
# ==========================================

def get_evidence_activity_audit(
    connection,
    evidence_id
):
    records = connection.execute("""
        SELECT
            custody_id,
            evidence_id,
            action,
            details,
            performed_at
        FROM evidence_custody
        WHERE evidence_id = ?
        ORDER BY custody_id DESC
    """, (evidence_id,)).fetchall()

    activities = [
        dict(record)
        for record in records
    ]

    return {
        "evidence_id": evidence_id,
        "total_activities": len(activities),
        "activities": activities
    }


# ==========================================
# DAY 33: EVIDENCE AUDIT SUMMARY
# ==========================================

def get_evidence_audit_summary(
    connection,
    evidence_id
):
    records = connection.execute("""
        SELECT
            action,
            COUNT(*) AS total
        FROM evidence_custody
        WHERE evidence_id = ?
        GROUP BY action
        ORDER BY total DESC, action ASC
    """, (evidence_id,)).fetchall()

    activity_summary = [
        dict(record)
        for record in records
    ]

    total_activities = sum(
        item["total"]
        for item in activity_summary
    )

    return {
        "evidence_id": evidence_id,
        "total_activities": total_activities,
        "activity_summary": activity_summary
    }
