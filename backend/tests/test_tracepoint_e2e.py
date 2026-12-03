import csv
import hashlib
import io
import json
import os
import shutil
import stat
import tempfile
import zipfile
from pathlib import Path
import asyncio

import httpx
import pytest

# Isolate test DB & storage before importing app modules
TEST_TMP = Path(tempfile.mkdtemp(prefix="tracepoint_pytest_"))
os.environ["TRACEPOINT_STORAGE_DIR"] = str(TEST_TMP / "storage")
os.environ["TRACEPOINT_DB_URL"] = f"sqlite:///{(TEST_TMP / 'test_tracepoint.db').as_posix()}"

from app.main import app, on_startup  # noqa: E402
from app.database import SessionLocal  # noqa: E402
from app.models import Evidence  # noqa: E402
from app.engine.scoring_engine import compute_explainable_score  # noqa: E402


@pytest.fixture(scope="module", autouse=True)
def setup_module():
    on_startup()
    yield
    shutil.rmtree(TEST_TMP, ignore_errors=True)


def req(method: str, url: str, **kwargs) -> httpx.Response:
    async def _do():
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://testserver"
        ) as client:
            return await client.request(method, url, **kwargs)

    return asyncio.run(_do())


def _create_case(title: str = "Unit Test Investigation") -> dict:
    r = req(
        "POST",
        "/api/cases",
        json={
            "title": title,
            "description": "Automated verification case",
            "examiner": "QA Examiner",
            "team": ["QA Examiner", "DFIR Lead"],
            "status": "Active",
            "notes": "Initial test notes",
        },
    )
    assert r.status_code == 201, r.text
    return r.json()


def test_health_and_zero_initial_dashboard():
    r = req("GET", "/api/health")
    assert r.status_code == 200
    assert r.json()["app"] == "TRACEPOINT"

    d = req("GET", "/api/dashboard")
    assert d.status_code == 200
    assert d.json()["metrics"]["total_investigations"] == 0


def test_t1_t2_t12_valid_import_sha256_and_source_preservation():
    case = _create_case("T1/T2/T12 Integrity Case")
    payload = (
        b"2026-12-03T08:22:01Z sshd[1104]: Failed password for invalid user admin from 198.51.100.42 port 44101 ssh2\n"
        b"2026-12-03T08:22:04Z sshd[1105]: Failed password for invalid user admin from 198.51.100.42 port 44102 ssh2\n"
        b"2026-12-03T08:22:07Z sshd[1106]: Failed password for invalid user admin from 198.51.100.42 port 44103 ssh2\n"
        b"2026-12-03T08:22:10Z sshd[1107]: Failed password for invalid user admin from 198.51.100.42 port 44104 ssh2\n"
        b"2026-12-03T08:22:13Z sshd[1108]: Failed password for invalid user admin from 198.51.100.42 port 44105 ssh2\n"
    )
    expected_sha = hashlib.sha256(payload).hexdigest()

    r = req(
        "POST",
        "/api/evidence/import",
        data={"case_id": str(case["id"]), "source": "Host A /var/log/auth.log", "examiner": "QA Examiner"},
        files={"file": ("auth_sample.log", payload, "text/plain")},
    )
    assert r.status_code == 201, r.text
    ev = r.json()
    assert ev["sha256_import"] == expected_sha
    assert ev["sha256_working"] == expected_sha
    assert ev["integrity_status"] == "VERIFIED"

    # Check read-only permissions (0o444) on original vault file
    db = SessionLocal()
    try:
        ev_db = db.query(Evidence).filter(Evidence.id == ev["id"]).first()
        assert ev_db is not None
        mode = stat.S_IMODE(Path(ev_db.vault_path).stat().st_mode)
        assert mode & stat.S_IWUSR == 0, "Original vault evidence file must be read-only!"
    finally:
        db.close()

    # Run synchronous analysis and verify post-analysis original SHA-256 unchanged (T12)
    run_r = req(
        "POST",
        f"/api/analysis/cases/{case['id']}/run?sync=true",
        json={"evidence_id": ev["id"], "run_ml_anomaly": True, "examiner": "QA Examiner"},
    )
    assert run_r.status_code == 200, run_r.text
    job = run_r.json()
    assert job["status"] == "COMPLETED"
    assert job["artifacts_extracted"] >= 5

    ver_r = req("POST", f"/api/evidence/{ev['id']}/verify?examiner=QA")
    assert ver_r.status_code == 200
    ver = ver_r.json()
    assert ver["original_unchanged"] is True
    assert ver["vault_sha256"] == expected_sha
    assert ver["integrity_status"] == "VERIFIED"


def test_t3_unsupported_format_and_security_rejections():
    case = _create_case("T3 Security Rejection Case")

    # Unsupported executable format
    r_exe = req(
        "POST",
        "/api/evidence/import",
        data={"case_id": str(case["id"]), "source": "Malware Drop", "examiner": "QA"},
        files={"file": ("payload.exe", b"MZ\x90\x00", "application/octet-stream")},
    )
    assert r_exe.status_code == 415

    # Empty 0-byte file
    r_empty = req(
        "POST",
        "/api/evidence/import",
        data={"case_id": str(case["id"]), "source": "Empty", "examiner": "QA"},
        files={"file": ("empty.log", b"", "text/plain")},
    )
    assert r_empty.status_code == 400

    # Path traversal filename attempt
    r_trav = req(
        "POST",
        "/api/evidence/import",
        data={"case_id": str(case["id"]), "source": "Traversal", "examiner": "QA"},
        files={"file": ("../../etc/passwd.log", b"root:x:0:0", "text/plain")},
    )
    assert r_trav.status_code == 400

    # Zip-slip archive rejection during analysis
    zip_buf = io.BytesIO()
    with zipfile.ZipFile(zip_buf, "w") as zf:
        zf.writestr("../escape.log", "malicious traversal entry")
    r_zip = req(
        "POST",
        "/api/evidence/import",
        data={"case_id": str(case["id"]), "source": "ZipSlip Test", "examiner": "QA"},
        files={"file": ("slip.zip", zip_buf.getvalue(), "application/zip")},
    )
    assert r_zip.status_code == 201
    run_zip = req(
        "POST",
        f"/api/analysis/cases/{case['id']}/run?sync=true",
        json={"evidence_id": r_zip.json()["id"], "run_ml_anomaly": False, "examiner": "QA"},
    )
    assert run_zip.status_code == 200
    assert run_zip.json()["status"] == "FAILED"
    assert "traversal" in run_zip.json()["error_message"].lower()


def test_t4_corrupt_malformed_input_safe_error():
    case = _create_case("T4 Corrupt Input Case")
    malformed_json = b"{broken_json: [1, 2, 3"
    r = req(
        "POST",
        "/api/evidence/import",
        data={"case_id": str(case["id"]), "source": "Corrupt Export", "examiner": "QA"},
        files={"file": ("corrupt_network.json", malformed_json, "application/json")},
    )
    assert r.status_code == 201
    ev_id = r.json()["id"]

    run_r = req(
        "POST",
        f"/api/analysis/cases/{case['id']}/run?sync=true",
        json={"evidence_id": ev_id, "run_ml_anomaly": False, "examiner": "QA"},
    )
    assert run_r.status_code == 200
    assert run_r.json()["status"] == "FAILED"

    # App remains responsive
    assert req("GET", "/api/health").status_code == 200


def test_t5_ioc_match_duplicate_prevention_and_reviews():
    case = _create_case("T5 IOC & Review Case")
    net_payload = json.dumps([
        {
            "timestamp": "2026-12-03T08:24:30Z",
            "src_ip": "10.10.4.55",
            "dst_ip": "203.0.113.99",
            "dst_port": 4444,
            "domain": "c2-test-telemetry.example.invalid",
            "process_name": "svchost_upd.exe",
            "bytes_sent": 12000,
        }
    ]).encode("utf-8")

    r = req(
        "POST",
        "/api/evidence/import",
        data={"case_id": str(case["id"]), "source": "EDR Netflow", "examiner": "QA"},
        files={"file": ("net.json", net_payload, "application/json")},
    )
    assert r.status_code == 201
    ev_id = r.json()["id"]

    # First run
    run1 = req(
        "POST",
        f"/api/analysis/cases/{case['id']}/run?sync=true",
        json={"evidence_id": ev_id, "run_ml_anomaly": True, "examiner": "QA"},
    ).json()
    assert run1["status"] == "COMPLETED"
    assert run1["findings_generated"] >= 1

    # Duplicate analysis prevention on second run
    run2 = req(
        "POST",
        f"/api/analysis/cases/{case['id']}/run?sync=true",
        json={"evidence_id": ev_id, "run_ml_anomaly": False, "examiner": "QA"},
    ).json()
    assert run2["artifacts_extracted"] == 0
    assert run2["findings_generated"] == 0

    f_res = req("GET", f"/api/findings?case_id={case['id']}").json()
    assert f_res["total"] >= 1
    top_f = f_res["items"][0]
    assert top_f["ioc_match_value"] in {"203.0.113.99", "c2-test-telemetry.example.invalid"}
    assert "applied_factors" in top_f["score_breakdown"]

    # Review validation: False Positive requires reason
    bad_rev = req(
        "POST",
        f"/api/findings/{top_f['id']}/review",
        json={"review_status": "False Positive", "reviewer": "QA", "reason": ""},
    )
    assert bad_rev.status_code == 400

    # Valid review
    ok_rev = req(
        "POST",
        f"/api/findings/{top_f['id']}/review",
        json={"review_status": "Confirmed", "reviewer": "QA", "reason": "Verified test IOC in EDR flow."},
    )
    assert ok_rev.status_code == 200
    assert ok_rev.json()["review_status"] == "Confirmed"


def test_t6_benign_evidence_handling():
    case = _create_case("T6 Benign Evidence Case")
    benign = (
        b"2026-12-03T09:00:00Z sshd[2001]: Accepted publickey for alice from 10.10.2.15 port 51000 ssh2\n"
        b"2026-12-03T09:05:12Z cron[2010]: Executed routine logrotate maintenance job\n"
    )
    r = req(
        "POST",
        "/api/evidence/import",
        data={"case_id": str(case["id"]), "source": "Normal Workstation", "examiner": "QA"},
        files={"file": ("benign.log", benign, "text/plain")},
    )
    assert r.status_code == 201
    run_r = req(
        "POST",
        f"/api/analysis/cases/{case['id']}/run?sync=true",
        json={"evidence_id": r.json()["id"], "run_ml_anomaly": True, "examiner": "QA"},
    )
    assert run_r.status_code == 200
    assert run_r.json()["artifacts_extracted"] == 2
    assert run_r.json()["findings_generated"] == 0


def test_t7_explainable_scoring_math():
    # All 5 official factors applied -> 40 + 20 + 15 + 15 + 10 = 100 (HIGH)
    res_full = compute_explainable_score(
        {
            "known_ioc_match": "IOC hit",
            "persistence_related": "Run key",
            "unusual_frequency": "Burst",
            "corroborating_evidence": "Cross-source",
            "rare_location": "Temp dir",
        }
    )
    assert res_full["total_score"] == 100
    assert res_full["priority_band"] == "HIGH"
    assert len(res_full["applied_factors"]) == 5

    # Medium band: 40 + 10 = 50 -> MEDIUM
    res_med = compute_explainable_score({"known_ioc_match": "IOC", "rare_location": "Temp"})
    assert res_med["total_score"] == 50
    assert res_med["priority_band"] == "MEDIUM"

    # Low band: 20 -> LOW
    res_low = compute_explainable_score({"persistence_related": "Run key"})
    assert res_low["total_score"] == 20
    assert res_low["priority_band"] == "LOW"


def test_t8_t9_t10_t11_timeline_reports_privacy_and_audit():
    # Load full synthetic demo case (covers multi-source correlation, timeline, reg, evtx)
    demo_r = req("POST", "/api/demo/load?examiner=QA")
    assert demo_r.status_code == 200
    case_id = demo_r.json()["case_id"]

    # T8: Timeline ordering & timezone preservation
    tl = req("GET", f"/api/timeline?case_id={case_id}").json()
    assert tl["total"] > 0
    sorts = [e["event_time_sort"] for e in tl["events"] if e["event_time_sort"] is not None]
    assert sorts == sorted(sorts)
    # Registry entries lack timestamps -> TZ UNSPECIFIED
    assert any(e["timezone_info"] == "UNSPECIFIED" for e in tl["events"])

    # T9: PDF report generation & download
    pdf_r = req(
        "POST",
        "/api/reports/generate",
        json={"case_id": case_id, "format": "PDF", "examiner": "QA", "redact_sensitive": False, "redaction_fields": []},
    )
    assert pdf_r.status_code == 201
    pdf_dl = req("GET", pdf_r.json()["download_url"])
    assert pdf_dl.status_code == 200
    assert pdf_dl.content.startswith(b"%PDF-")

    # T10: JSON & CSV exports + Privacy Shield redaction
    json_r = req(
        "POST",
        "/api/reports/generate",
        json={"case_id": case_id, "format": "JSON", "examiner": "QA", "redact_sensitive": True, "redaction_fields": ["ipv4"]},
    )
    assert json_r.status_code == 201
    json_dl = req("GET", json_r.json()["download_url"])
    parsed_json = json.loads(json_dl.content.decode("utf-8"))
    assert parsed_json["report_metadata"]["redacted"] is True
    assert "[REDACTED-IP]" in json.dumps(parsed_json["findings"])

    csv_r = req(
        "POST",
        "/api/reports/generate",
        json={"case_id": case_id, "format": "CSV", "examiner": "QA", "redact_sensitive": False, "redaction_fields": []},
    )
    assert csv_r.status_code == 201
    csv_dl = req("GET", csv_r.json()["download_url"])
    rows = list(csv.reader(io.StringIO(csv_dl.content.decode("utf-8"))))
    assert len(rows) > 1
    assert "score_explanation" in rows[0]

    # T11: Audit history & Investigation Replay
    aud = req("GET", f"/api/audit?case_id={case_id}").json()
    actions = {e["action"] for e in aud["events"]}
    assert {"CASE_CREATED", "EVIDENCE_IMPORTED", "ANALYSIS_COMPLETED", "REPORT_GENERATED"}.issubset(actions)

    rep = req("GET", f"/api/audit/replay/{case_id}").json()
    assert rep["total_steps"] >= 5

    # Copilot grounded QA
    cop = req("POST", "/api/copilot/query", json={"case_id": case_id, "question": "Summarize the current investigation"})
    assert cop.status_code == 200
    assert "ADVISORY" in cop.json()["advisory_label"]
    assert len(cop.json()["citations"]) > 0


def test_duplicate_evidence_rejection_rule_validation_and_case_delete():
    """Verify duplicate SHA-256 rejection (409), rule syntax validation (400), and case deletion."""
    case = _create_case("Delete & Duplicate Test Case")
    payload = b"2026-12-03T10:00:00Z sshd[3000]: Accepted publickey for alice from 10.10.2.15 port 51001 ssh2\n"

    r1 = req(
        "POST",
        "/api/evidence/import",
        data={"case_id": str(case["id"]), "source": "QA Source", "examiner": "QA"},
        files={"file": ("dup_test.log", payload, "text/plain")},
    )
    assert r1.status_code == 201

    # Duplicate upload in same case must return 409
    r2 = req(
        "POST",
        "/api/evidence/import",
        data={"case_id": str(case["id"]), "source": "QA Source", "examiner": "QA"},
        files={"file": ("dup_test_copy.log", payload, "text/plain")},
    )
    assert r2.status_code == 409
    assert "Duplicate evidence" in r2.json()["detail"]

    # Rule syntax validation: empty patterns rejected with 400
    bad_rule = req(
        "POST",
        "/api/rules",
        json={
            "rule_code": "YARA-EMPTY-01",
            "name": "Invalid Empty Rule",
            "category": "Process",
            "description": "Should fail validation",
            "severity": "LOW",
            "rule_format": "yara_style",
            "rule_definition": {"match_type": "yara_style", "patterns": []},
        },
    )
    assert bad_rule.status_code == 400

    # Delete case
    del_r = req("DELETE", f"/api/cases/{case['id']}?examiner=QA")
    assert del_r.status_code == 200
    assert del_r.json()["status"] == "deleted"

    get_r = req("GET", f"/api/cases/{case['id']}")
    assert get_r.status_code == 404
