import json
import uuid
from pathlib import Path
from sqlalchemy.orm import Session

from app.config import SAMPLE_EVIDENCE_DIR
from app.engine.ioc_engine import normalize_ioc_value
from app.engine.pipeline import run_case_analysis_pipeline
from app.evidence_vault import preserve_evidence_in_vault
from app.models import (
    AnalysisJob,
    Case,
    DetectionRule,
    Evidence,
    IocIndicator,
)
from app.parsers import parser_registry
from app.audit import record_audit_event


DEFAULT_RULES = [
    {
        "rule_code": "RULE-AUTH-001",
        "name": "Repeated Failed Authentication Burst",
        "category": "Authentication",
        "description": "Detects 5 or more failed login attempts from the same IP or targeting the same account.",
        "severity": "MEDIUM",
        "rule_format": "deterministic",
        "rule_definition": {"match_type": "failed_auth_burst", "threshold": 5},
    },
    {
        "rule_code": "RULE-PERS-001",
        "name": "Persistence Mechanism Indicator",
        "category": "Persistence",
        "description": "Detects Windows Run/RunOnce keys, service installations (EventID 7045), or scheduled task persistence entries.",
        "severity": "MEDIUM",
        "rule_format": "deterministic",
        "rule_definition": {"match_type": "persistence_key"},
    },
    {
        "rule_code": "RULE-LOC-001",
        "name": "Execution or Staging in Rare/Temp Path",
        "category": "Filesystem",
        "description": "Flags processes, files, or persistence entries referencing uncommon staging directories (Temp, Public, /tmp, /dev/shm).",
        "severity": "MEDIUM",
        "rule_format": "deterministic",
        "rule_definition": {"match_type": "rare_location_exec"},
    },
    {
        "rule_code": "RULE-NET-001",
        "name": "Outbound Network / DNS Burst",
        "category": "Network",
        "description": "Flags repeated connections or DNS queries (>= 4) to the same remote IP or domain.",
        "severity": "MEDIUM",
        "rule_format": "deterministic",
        "rule_definition": {"match_type": "network_burst", "threshold": 4},
    },
    {
        "rule_code": "SIGMA-PROC-001",
        "name": "Encoded PowerShell or Living-off-the-Land Command",
        "category": "Process",
        "description": "Sigma-style keyword rule matching encoded PowerShell, certutil URL cache, mshta, or shadow copy deletion.",
        "severity": "HIGH",
        "rule_format": "sigma_style",
        "rule_definition": {
            "match_type": "sigma_style",
            "categories": ["Process", "Windows EVTX", "Authentication", "System"],
            "patterns": ["powershell -enc", "encodedcommand", "certutil -urlcache", "vssadmin delete shadows", "mshta"],
            "require_all": False,
        },
    },
    {
        "rule_code": "YARA-STR-001",
        "name": "Suspicious Beacon / Dropper String Pattern",
        "category": "RAW Image",
        "description": "Local YARA-style string signature matching synthetic test C2 beacons or staging paths in parsed text/RAW strings.",
        "severity": "MEDIUM",
        "rule_format": "yara_style",
        "rule_definition": {
            "match_type": "yara_style",
            "patterns": ["stage2.bin", "c2-test-telemetry", "svchost_upd.exe"],
            "require_all": False,
        },
    },
]

SYNTHETIC_IOCS = [
    {
        "ioc_code": "IOC-SYN-001",
        "indicator_type": "ipv4",
        "value": "203.0.113.99",
        "source": "RAALE #16 Synthetic Test Threat Feed (RFC 5737 TEST-NET-3)",
        "confidence": "HIGH",
        "description": "Synthetic C2 test IPv4 indicator reserved for TRACEPOINT demonstration.",
        "tags": ["synthetic", "c2-test", "demo"],
    },
    {
        "ioc_code": "IOC-SYN-002",
        "indicator_type": "ipv4",
        "value": "198.51.100.42",
        "source": "RAALE #16 Synthetic Test Threat Feed (RFC 5737 TEST-NET-2)",
        "confidence": "HIGH",
        "description": "Synthetic brute-force source IPv4 indicator for demonstration.",
        "tags": ["synthetic", "bruteforce-test", "demo"],
    },
    {
        "ioc_code": "IOC-SYN-003",
        "indicator_type": "domain",
        "value": "c2-test-telemetry.example.invalid",
        "source": "RAALE #16 Synthetic Test Threat Feed (RFC 2606 .invalid)",
        "confidence": "HIGH",
        "description": "Synthetic malicious-simulation domain indicator (.invalid TLD).",
        "tags": ["synthetic", "dns-test", "demo"],
    },
    {
        "ioc_code": "IOC-SYN-004",
        "indicator_type": "url",
        "value": "http://c2-test-telemetry.example.invalid/stage2.bin",
        "source": "RAALE #16 Synthetic Test Threat Feed",
        "confidence": "HIGH",
        "description": "Synthetic payload staging URL for demonstration.",
        "tags": ["synthetic", "url-test", "demo"],
    },
    {
        "ioc_code": "IOC-SYN-005",
        "indicator_type": "hash",
        "value": "deadbeefcafebabe000102030405060708090a0b0c0d0e0f1011121314151617",
        "source": "RAALE #16 Synthetic Test Hash List",
        "confidence": "HIGH",
        "description": "Synthetic test SHA-256 hash representing a staged test artifact.",
        "tags": ["synthetic", "hash-test", "demo"],
    },
    {
        "ioc_code": "IOC-SYN-006",
        "indicator_type": "process_name",
        "value": "svchost_upd.exe",
        "source": "RAALE #16 Synthetic Process Indicator",
        "confidence": "MEDIUM",
        "description": "Synthetic masquerading process name mimicking Windows svchost.exe.",
        "tags": ["synthetic", "masquerading", "demo"],
    },
    {
        "ioc_code": "IOC-SYN-007",
        "indicator_type": "file_path",
        "value": "C:\\Users\\Public\\Temp\\svchost_upd.exe",
        "source": "RAALE #16 Synthetic File Path Indicator",
        "confidence": "HIGH",
        "description": "Synthetic staging path inside Public Temp directory.",
        "tags": ["synthetic", "staging-path", "demo"],
    },
]


def ensure_sample_evidence_files() -> None:
    """Create deterministic synthetic evidence files in sample_evidence/ if not already present."""
    SAMPLE_EVIDENCE_DIR.mkdir(parents=True, exist_ok=True)

    auth_log = """# SYNTHETIC DEMO EVIDENCE - NOT REAL SYSTEM LOGS
2026-12-03T08:10:02Z sshd[1012]: Accepted publickey for alice from 10.10.2.15 port 51234 ssh2
2026-12-03T08:14:19Z systemd[1]: Started Daily Backup Verification Service service=backup-check
2026-12-03T08:22:01Z sshd[1104]: Failed password for invalid user admin from 198.51.100.42 port 44101 ssh2
2026-12-03T08:22:04Z sshd[1105]: Failed password for invalid user admin from 198.51.100.42 port 44102 ssh2
2026-12-03T08:22:07Z sshd[1106]: Failed password for invalid user admin from 198.51.100.42 port 44103 ssh2
2026-12-03T08:22:10Z sshd[1107]: Failed password for invalid user admin from 198.51.100.42 port 44104 ssh2
2026-12-03T08:22:13Z sshd[1108]: Failed password for invalid user admin from 198.51.100.42 port 44105 ssh2
2026-12-03T08:22:16Z sshd[1109]: Failed password for invalid user admin from 198.51.100.42 port 44106 ssh2
2026-12-03T08:23:05Z sshd[1120]: Accepted password for svc_deploy from 198.51.100.42 port 44180 ssh2
2026-12-03T08:24:11Z audit[1201]: process=C:\\Users\\Public\\Temp\\svchost_upd.exe user=svc_deploy cmd=powershell -enc SQBFAFgA
2026-12-03T08:30:00Z sshd[1300]: Accepted publickey for bob from 10.10.2.22 port 53012 ssh2
"""
    (SAMPLE_EVIDENCE_DIR / "synthetic_auth_logs.log").write_text(auth_log, encoding="utf-8")

    net_json = [
        {
            "timestamp": "2026-12-03T08:11:00Z",
            "src_ip": "10.10.4.55",
            "dst_ip": "142.250.185.14",
            "dst_port": 443,
            "protocol": "TCP",
            "domain": "update.googleapis.com",
            "process_name": "chrome.exe",
            "bytes_sent": 1420,
            "bytes_recv": 18240,
            "username": "alice",
        },
        {
            "timestamp": "2026-12-03T08:24:30Z",
            "src_ip": "10.10.4.55",
            "dst_ip": "203.0.113.99",
            "dst_port": 4444,
            "protocol": "TCP",
            "domain": "c2-test-telemetry.example.invalid",
            "url": "http://c2-test-telemetry.example.invalid/stage2.bin",
            "process_name": "svchost_upd.exe",
            "bytes_sent": 248500,
            "bytes_recv": 65536,
            "username": "svc_deploy",
        },
        {
            "timestamp": "2026-12-03T08:25:15Z",
            "src_ip": "10.10.4.55",
            "dst_ip": "203.0.113.99",
            "dst_port": 4444,
            "protocol": "TCP",
            "domain": "c2-test-telemetry.example.invalid",
            "process_name": "svchost_upd.exe",
            "bytes_sent": 18200,
            "bytes_recv": 4096,
            "username": "svc_deploy",
        },
        {
            "timestamp": "2026-12-03T08:26:00Z",
            "src_ip": "10.10.4.55",
            "dst_ip": "203.0.113.99",
            "dst_port": 4444,
            "protocol": "TCP",
            "domain": "c2-test-telemetry.example.invalid",
            "process_name": "svchost_upd.exe",
            "bytes_sent": 19400,
            "bytes_recv": 4096,
            "username": "svc_deploy",
        },
        {
            "timestamp": "2026-12-03T08:26:45Z",
            "src_ip": "10.10.4.55",
            "dst_ip": "203.0.113.99",
            "dst_port": 4444,
            "protocol": "TCP",
            "domain": "c2-test-telemetry.example.invalid",
            "process_name": "svchost_upd.exe",
            "bytes_sent": 21100,
            "bytes_recv": 4096,
            "username": "svc_deploy",
        },
    ]
    (SAMPLE_EVIDENCE_DIR / "synthetic_network_activity.json").write_text(json.dumps(net_json, indent=2), encoding="utf-8")

    fs_csv = """file_path,size,extension,modified_time,sha256,owner
C:\\Windows\\System32\\notepad.exe,201728,.exe,2026-11-10T10:00:00Z,1111111111111111111111111111111111111111111111111111111111111111,SYSTEM
C:\\Users\\Public\\Temp\\svchost_upd.exe,94208,.exe,2026-12-03T08:24:05Z,deadbeefcafebabe000102030405060708090a0b0c0d0e0f1011121314151617,svc_deploy
C:\\Program Files\\CorpAgent\\agent.exe,512000,.exe,2026-10-01T09:30:00Z,2222222222222222222222222222222222222222222222222222222222222222,SYSTEM
"""
    (SAMPLE_EVIDENCE_DIR / "synthetic_filesystem_metadata.csv").write_text(fs_csv, encoding="utf-8")

    reg_txt = """Windows Registry Editor Version 5.00

[HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Run]
"OneDrive"="C:\\Program Files\\Microsoft OneDrive\\OneDrive.exe /background"
"SysHealthUpdater"="C:\\Users\\Public\\Temp\\svchost_upd.exe"

[HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon]
"Shell"="explorer.exe"
"""
    (SAMPLE_EVIDENCE_DIR / "synthetic_registry_export.reg").write_text(reg_txt, encoding="utf-8")

    evtx_json = [
        {
            "EventID": 4624,
            "EventRecordID": 9001,
            "Channel": "Security",
            "TimeCreated": "2026-12-03T08:10:02+05:30",
            "TargetUserName": "alice",
            "IpAddress": "10.10.2.15",
            "Computer": "WS-FINANCE-04",
        },
        {
            "EventID": 4688,
            "EventRecordID": 9012,
            "Channel": "Security",
            "TimeCreated": "2026-12-03T08:24:12Z",
            "TargetUserName": "svc_deploy",
            "NewProcessName": "C:\\Users\\Public\\Temp\\svchost_upd.exe",
            "CommandLine": "powershell -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAKQ==",
            "Computer": "WS-FINANCE-04",
        },
        {
            "EventID": 7045,
            "EventRecordID": 9018,
            "Channel": "System",
            "TimeCreated": "2026-12-03T08:24:50Z",
            "ServiceName": "SysHealthUpdaterSvc",
            "ImagePath": "C:\\Users\\Public\\Temp\\svchost_upd.exe",
            "Computer": "WS-FINANCE-04",
        },
    ]
    (SAMPLE_EVIDENCE_DIR / "synthetic_evtx_export.json").write_text(json.dumps(evtx_json, indent=2), encoding="utf-8")

    benign_log = """# SYNTHETIC BENIGN BASELINE LOG
2026-12-03T09:00:00Z sshd[2001]: Accepted publickey for alice from 10.10.2.15 port 51000 ssh2
2026-12-03T09:05:12Z cron[2010]: Executed routine logrotate maintenance job
2026-12-03T09:10:44Z sshd[2022]: Accepted publickey for carol from 10.10.2.30 port 51900 ssh2
"""
    (SAMPLE_EVIDENCE_DIR / "synthetic_benign_activity.log").write_text(benign_log, encoding="utf-8")

    # Small synthetic RAW image with MBR signature 0x55AA at 510..512 and embedded test strings
    raw_buf = bytearray(2048)
    raw_buf[510:512] = b"\x55\xaa"
    payload_str = (
        b"TRACEPOINT_SYNTHETIC_RAW_IMAGE  "
        b"http://c2-test-telemetry.example.invalid/stage2.bin  "
        b"203.0.113.99  "
        b"C:\\Users\\Public\\Temp\\svchost_upd.exe  "
    )
    raw_buf[700 : 700 + len(payload_str)] = payload_str
    (SAMPLE_EVIDENCE_DIR / "synthetic_raw_triage.raw").write_bytes(bytes(raw_buf))


def seed_defaults(db: Session) -> None:
    """Seed local detection rules and clearly labelled synthetic IOC test indicators."""
    ensure_sample_evidence_files()

    for r_data in DEFAULT_RULES:
        exists = db.query(DetectionRule).filter(DetectionRule.rule_code == r_data["rule_code"]).first()
        if not exists:
            db.add(
                DetectionRule(
                    rule_code=r_data["rule_code"],
                    name=r_data["name"],
                    category=r_data["category"],
                    description=r_data["description"],
                    severity=r_data["severity"],
                    rule_format=r_data["rule_format"],
                    rule_definition=r_data["rule_definition"],
                    version="1.0.0",
                    active=True,
                    version_history=[{"version": "1.0.0", "note": "Initial RAALE #16 local rule baseline"}],
                )
            )

    for i_data in SYNTHETIC_IOCS:
        norm = normalize_ioc_value(i_data["indicator_type"], i_data["value"])
        exists = (
            db.query(IocIndicator)
            .filter(IocIndicator.indicator_type == i_data["indicator_type"], IocIndicator.normalized_value == norm)
            .first()
        )
        if not exists:
            db.add(
                IocIndicator(
                    ioc_code=i_data["ioc_code"],
                    indicator_type=i_data["indicator_type"],
                    value=i_data["value"],
                    normalized_value=norm,
                    source=i_data["source"],
                    confidence=i_data["confidence"],
                    description=i_data["description"],
                    tags=i_data["tags"],
                    is_synthetic=True,
                    active=True,
                )
            )
    db.commit()


def load_synthetic_demo_case(db: Session, examiner: str = "Demo Examiner") -> Case:
    """
    Create and analyze a clearly labelled synthetic demonstration investigation
    using the files in sample_evidence/. Never mixes with user-created cases.
    """
    seed_defaults(db)
    existing = db.query(Case).filter(Case.is_demo.is_(True)).first()
    if existing:
        return existing

    case_code = f"TP-DEMO-{uuid.uuid4().hex[:4].upper()}"
    demo_case = Case(
        case_code=case_code,
        title="[DEMO] Workstation WS-FINANCE-04 Triage (Synthetic Dataset)",
        description=(
            "Clearly labelled synthetic forensic demonstration case showing end-to-end evidence preservation, "
            "SHA-256 hashing, multi-source parsing (auth logs, network JSON, filesystem CSV, Windows registry, EVTX JSON), "
            "IOC matching, explainable RAALE #16 scoring, timeline correlation, and IsolationForest anomaly ranking."
        ),
        examiner=examiner,
        team=[examiner, "SOC Triage Lead (Demo)"],
        status="Active",
        notes="SYNTHETIC DEMO DATA ONLY — All IPs (198.51.100.42, 203.0.113.99), domains (.example.invalid), and hashes are non-malicious test artifacts.",
        is_demo=True,
    )
    db.add(demo_case)
    db.flush()

    record_audit_event(
        db,
        action="CASE_CREATED",
        user=examiner,
        case_id=demo_case.id,
        details={"case_code": case_code, "is_demo": True},
        commit=True,
    )

    demo_files = [
        ("synthetic_auth_logs.log", ".log", "WS-FINANCE-04 /var/log/auth.log (Synthetic)"),
        ("synthetic_network_activity.json", ".json", "Firewall / EDR Netflow Export (Synthetic)"),
        ("synthetic_filesystem_metadata.csv", ".csv", "MFT / File Metadata Export (Synthetic)"),
        ("synthetic_registry_export.reg", ".reg", "NTUSER.DAT Run Key Export (Synthetic)"),
        ("synthetic_evtx_export.json", ".json", "Security & System EVTX JSON (Synthetic)"),
    ]

    for fname, ext, source_desc in demo_files:
        fpath = SAMPLE_EVIDENCE_DIR / fname
        raw_bytes = fpath.read_bytes()
        ev_code = f"EVD-{uuid.uuid4().hex[:6].upper()}"
        compat = parser_registry.compatible_parser_ids(fpath, ext)
        vault_info = preserve_evidence_in_vault(
            case_code=case_code,
            evidence_code=ev_code,
            sanitized_filename=fname,
            raw_bytes=raw_bytes,
            source=source_desc,
            examiner=examiner,
            file_type=ext,
            parser_compatibility=compat,
        )
        ev = Evidence(
            evidence_code=ev_code,
            case_id=demo_case.id,
            filename=fname,
            sanitized_filename=fname,
            file_size=len(raw_bytes),
            file_type=ext,
            mime_type=vault_info["mime_type"],
            source=source_desc,
            examiner=examiner,
            sha256_import=vault_info["sha256_import"],
            sha256_working=vault_info["sha256_working"],
            integrity_status=vault_info["integrity_status"],
            processing_status="IMPORTED",
            parser_compatibility=compat,
            vault_path=vault_info["vault_path"],
            working_path=vault_info["working_path"],
            evidence_dna=vault_info["evidence_dna"],
            is_demo=True,
        )
        db.add(ev)
        db.flush()
        record_audit_event(
            db,
            action="EVIDENCE_IMPORTED",
            user=examiner,
            case_id=demo_case.id,
            evidence_id=ev.id,
            details={"evidence_code": ev_code, "filename": fname, "sha256": vault_info["sha256_import"], "is_demo": True},
        )

    job = AnalysisJob(
        job_code=f"JOB-{uuid.uuid4().hex[:8].upper()}",
        case_id=demo_case.id,
        status="PENDING",
        progress_pct=0,
        current_stage="Queued",
    )
    db.add(job)
    db.commit()
    db.refresh(job)

    run_case_analysis_pipeline(db, case_id=demo_case.id, job_id=job.id, run_ml_anomaly=True, examiner=examiner)
    db.refresh(demo_case)
    return demo_case
