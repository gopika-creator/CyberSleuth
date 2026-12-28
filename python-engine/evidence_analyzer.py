
import mimetypes
from pathlib import Path
from datetime import datetime, timezone

from evidence_manager import calculate_file_hash


# ==========================================
# CYBERSLEUTH - EVIDENCE METADATA ANALYZER
# ==========================================

def analyze_evidence(file_path):

    file_path = Path(file_path)

    if not file_path.is_file():
        raise FileNotFoundError("Evidence file not found.")

    # File information
    filename = file_path.name

    extension = file_path.suffix.lower()

    file_size = file_path.stat().st_size

    # Convert file size into readable format
    if file_size < 1024:
        readable_size = f"{file_size} Bytes"

    elif file_size < 1024 * 1024:
        readable_size = f"{file_size / 1024:.2f} KB"

    else:
        readable_size = f"{file_size / (1024 * 1024):.2f} MB"

    # Identify file type
    mime_type, encoding = mimetypes.guess_type(filename)

    if mime_type is None:
        mime_type = "Unknown"

    # Calculate SHA-256 hash
    sha256_hash = calculate_file_hash(file_path)

    # Analysis timestamp
    analyzed_at = datetime.now(
        timezone.utc
    ).isoformat()

    # Return evidence metadata
    return {

        "filename": filename,

        "extension": extension or "No extension",

        "file_size_bytes": file_size,

        "readable_size": readable_size,

        "mime_type": mime_type,

        "sha256_hash": sha256_hash,

        "analyzed_at": analyzed_at,

        "analysis_status": "Completed"

    }
