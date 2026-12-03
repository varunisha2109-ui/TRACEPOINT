import os
from pathlib import Path
from typing import Dict, List
from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent.parent.parent
load_dotenv(BASE_DIR / ".env")

APP_NAME = "TRACEPOINT"
APP_FULL_NAME = "TRACEPOINT — Digital Forensics & Cyber Triage Intelligence Platform"
APP_VERSION = "1.0.0"

STORAGE_DIR = Path(os.getenv("TRACEPOINT_STORAGE_DIR", str(BASE_DIR / "backend" / "storage"))).resolve()
VAULT_DIR = STORAGE_DIR / "vault"
WORKING_DIR = STORAGE_DIR / "working"
REPORTS_DIR = STORAGE_DIR / "reports"
SAMPLE_EVIDENCE_DIR = BASE_DIR / "sample_evidence"

DB_URL = os.getenv("TRACEPOINT_DB_URL", f"sqlite:///{(BASE_DIR / 'backend' / 'tracepoint.db').as_posix()}")

MAX_UPLOAD_MB = int(os.getenv("TRACEPOINT_MAX_UPLOAD_MB", "50"))
MAX_UPLOAD_BYTES = MAX_UPLOAD_MB * 1024 * 1024

# Archive extraction safety bounds (zip bomb protection)
MAX_ARCHIVE_FILES = 100
MAX_ARCHIVE_UNCOMPRESSED_BYTES = 100 * 1024 * 1024  # 100 MB
MAX_ARCHIVE_COMPRESSION_RATIO = 100

CORS_ORIGINS: List[str] = [
    origin.strip()
    for origin in os.getenv("TRACEPOINT_CORS_ORIGINS", "http://localhost:5173,http://127.0.0.1:5173").split(",")
    if origin.strip()
]

# Official RAALE #16 Explainable Scoring Model defaults
OFFICIAL_SCORING_WEIGHTS: Dict[str, int] = {
    "known_ioc_match": 40,
    "persistence_related": 20,
    "unusual_frequency": 15,
    "corroborating_evidence": 15,
    "rare_location": 10,
}

FACTOR_DESCRIPTIONS: Dict[str, str] = {
    "known_ioc_match": "Exact match to a documented IOC indicator in the local intelligence repository.",
    "persistence_related": "Artifact exhibits persistence-related mechanisms (e.g., Run keys, services, scheduled tasks, startup scripts).",
    "unusual_frequency": "Repeated or burst-like activity exceeding baseline thresholds (e.g., repeated failed logins or connection bursts).",
    "corroborating_evidence": "Independent artifact from another category or evidence source supports the same investigative hypothesis.",
    "rare_location": "Artifact appears in an uncommon execution path or unexpected directory/context (e.g., Temp, AppData, /tmp, /dev/shm).",
}

# Supported evidence formats (strict allowlist; never claim unsupported formats)
SUPPORTED_EXTENSIONS: Dict[str, str] = {
    ".csv": "Structured CSV export (file metadata, network connections, or auth/system logs)",
    ".json": "Structured JSON export (EVTX JSON, network records, registry JSON, or system logs)",
    ".log": "Plaintext system, authentication, or process activity log",
    ".txt": "Plaintext log or forensic text export",
    ".reg": "Windows Registry (.reg) text export",
    ".xml": "Windows Event Log (.evtx XML) export",
    ".raw": "RAW forensic disk/memory image (read-only header, partition & bounded string triage)",
    ".dd": "DD forensic image (read-only header, partition & bounded string triage)",
    ".img": "IMG forensic image (read-only header, partition & bounded string triage)",
    ".zip": "ZIP evidence package (validated against zip-slip and zip-bomb; inner supported files parsed)",
}

# Explicit blocklist of executable/script/unsupported types for clear user feedback
REJECTED_EXECUTABLE_EXTENSIONS = {
    ".exe", ".dll", ".sys", ".scr", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".msi", ".elf", ".so", ".dylib", ".sh", ".bin"
}

for d in (STORAGE_DIR, VAULT_DIR, WORKING_DIR, REPORTS_DIR):
    d.mkdir(parents=True, exist_ok=True)
