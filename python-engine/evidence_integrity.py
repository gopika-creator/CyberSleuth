
import hashlib
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
EVIDENCE_DIR = BASE_DIR.parent / "sample-data"

FILE_PATH = EVIDENCE_DIR / "security_logs.csv"
HASH_PATH = BASE_DIR / "security_logs.sha256"


def calculate_sha256(file_path):
    sha256_hash = hashlib.sha256()

    with open(file_path, "rb") as file:
        for chunk in iter(lambda: file.read(4096), b""):
            sha256_hash.update(chunk)

    return sha256_hash.hexdigest()


def verify_evidence():
    print("CyberSleuth Evidence Integrity Verification")

    if not FILE_PATH.exists():
        print("Evidence file not found!")
        return

    current_hash = calculate_sha256(FILE_PATH)

    if not HASH_PATH.exists():
        HASH_PATH.write_text(current_hash)
        print("\nOriginal hash saved successfully!")
        print("SHA-256:", current_hash)
        print("Run again to verify the evidence.")
        return

    original_hash = HASH_PATH.read_text().strip()

    print("\nOriginal Hash:", original_hash)
    print("Current Hash: ", current_hash)

    if original_hash == current_hash:
        print("\nEvidence integrity verified!")
        print("No changes detected.")
    else:
        print("\nWARNING: Hash mismatch!")
        print("The file differs from the saved baseline.")


if __name__ == "__main__":
    verify_evidence()
