
import hashlib
from pathlib import Path
from datetime import datetime, timezone


# =====================================
# DAY 1: SHA-256 EVIDENCE HASH
# =====================================

def calculate_file_hash(file_path):

    file_path = Path(file_path)

    if not file_path.is_file():
        raise FileNotFoundError("Evidence file not found.")

    sha256 = hashlib.sha256()

    with open(file_path, "rb") as file:

        while True:

            chunk = file.read(4096)

            if not chunk:
                break

            sha256.update(chunk)

    return sha256.hexdigest()


# =====================================
# DAY 1: VERIFY EVIDENCE INTEGRITY
# =====================================

def verify_file_integrity(file_path, original_hash):

    current_hash = calculate_file_hash(file_path)

    if current_hash == original_hash:

        return {
            "verified": True,
            "message": "Evidence integrity verified successfully.",
            "original_hash": original_hash,
            "current_hash": current_hash
        }

    return {
        "verified": False,
        "message": (
            "Evidence integrity check failed. "
            "File contents may have changed."
        ),
        "original_hash": original_hash,
        "current_hash": current_hash
    }


# =============================================
# DAY 36: DETAILED EVIDENCE HASH COMPARISON
# =============================================

def compare_evidence_hashes(file_path, original_hash):

    if not isinstance(original_hash, str) or not original_hash.strip():

        raise ValueError("Original evidence hash is missing.")

    original_hash = original_hash.strip().lower()

    if len(original_hash) != 64:

        raise ValueError("Invalid SHA-256 hash format.")

    try:

        int(original_hash, 16)

    except ValueError:

        raise ValueError("Invalid SHA-256 hash format.")

    current_hash = calculate_file_hash(file_path)

    is_identical = current_hash == original_hash

    return {

        "success": True,

        "evidence_unchanged": is_identical,

        "integrity_status": (
            "Verified" if is_identical else "Modified"
        ),

        "message": (
            "Evidence file is unchanged. SHA-256 hashes match."
            if is_identical
            else "Evidence file has changed. SHA-256 hashes do not match."
        ),

        "original_hash": original_hash,

        "current_hash": current_hash,

        "comparison_algorithm": "SHA-256",

        "comparison_time": datetime.now(
            timezone.utc
        ).isoformat()

    }
