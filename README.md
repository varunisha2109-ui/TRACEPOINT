# TRACEPOINT — Digital Forensics & Cyber Triage Intelligence Platform

> *"Preserve Evidence. Investigate Intelligently. Prioritize Explainably. Report Reproducibly."*

Built for **IT HAPPENS @ RAALE #16 — Cyber Triage Tool for Digital Forensic Investigation**.

TRACEPOINT is a local-first digital forensics investigation workbench that converts authorized digital evidence into traceable, explainable, and reproducible investigative findings—without modifying original evidence.

---

## Verified Installation Commands

### Prerequisites
- **Python 3.10+** (verified on Python 3.14.3)
- **Node.js 18+** & **npm** (verified on Node v24.14.1, npm 11.11.0)

### 1. Backend Dependencies
```bash
cd backend
python3 -m pip install -r requirements.txt
```

### 2. Frontend Dependencies
```bash
cd frontend
npm install
```

### 3. Environment Configuration (Optional)
```bash
cp .env.example .env
```
By default, TRACEPOINT runs locally with SQLite (`backend/tracepoint.db`) and stores preserved read-only evidence originals in `backend/storage/vault/`.

---

## Startup Commands

Run the backend and frontend in two terminals:

### Terminal 1 — FastAPI Backend (`http://127.0.0.1:8000`)
```bash
cd backend
python3 -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```
Interactive OpenAPI documentation is available at `http://127.0.0.1:8000/docs`.

### Terminal 2 — Vite React Frontend (`http://127.0.0.1:5173`)
```bash
cd frontend
npm run dev -- --host 127.0.0.1 --port 5173
```
Open `http://127.0.0.1:5173/` in your browser. Vite proxies `/api/*` requests directly to `http://127.0.0.1:8000`.

---

## Automated Tests

### Backend End-to-End Forensic Pipeline Tests (`pytest`)
```bash
cd backend
python3 -m pytest -v tests/test_tracepoint_e2e.py
```
Covers T1–T12: valid evidence import, SHA-256 hashing & read-only (`0o444`) vault preservation, unsupported format rejection, path traversal / Zip-Slip blocking, corrupt JSON handling, IOC matching, benign baseline handling (zero false alerts), explainable scoring math, duplicate analysis prevention, timeline ordering & timezone preservation, PDF/JSON/CSV report generation, Privacy Shield redaction, and Chain of Custody audit logs.

### Frontend Tests & Production Build (`vitest` + `tsc` + `vite build`)
```bash
cd frontend
npm test
npm run build
```

---

## Implemented Features (15 Investigation Modules)

1. **Command Center (`/`)** — Live persisted KPI metrics, severity distribution, artifact categories, activity charts, hash verification status, and clearly labelled **Load Synthetic Demo** controls.
2. **Investigations (`/investigations`)** — Create, edit, open, archive (with confirmation), add examiner notes, and compare two investigations.
3. **Evidence Manager (`/evidence`)** — 8-step evidence acquisition, SHA-256 hashing, `0o444` read-only vault preservation, verified working copies, **Evidence Integrity Guardian**, and **Evidence DNA** provenance panel.
4. **Analysis Center (`/analysis`)** — Modular Parser Registry, synchronous/background job tracking, and **Scikit-learn IsolationForest** statistical anomaly layer (explicitly separated from deterministic rules).
5. **Artifact Explorer (`/artifacts`)** — Searchable, sortable TanStack Table with source file, line/record offset, parser provenance, and preserved timezone metadata.
6. **IOC Intelligence (`/ioc`)** — Local offline watchlist for file hashes, IPv4/IPv6, domains, URLs, file paths, and process names (with clearly labelled synthetic test IOCs).
7. **Findings & Alerts (`/findings`)** — Official RAALE #16 5-factor explainable scoring (`+40 / +20 / +15 / +15 / +10`, max 100), factor breakdown, review workflow (`Confirmed`, `Needs Review`, `Dismissed`, `False Positive` requiring rationale), and **False Positive Intelligence**.
8. **Timeline Reconstruction (`/timeline`)** — Chronological event timeline, temporal density chart, timezone preservation (`UNSPECIFIED` when missing), and **Attack Storyline Builder** (`OBSERVED EVENT`, `RULE-BASED ALERT`, `CORRELATED OBSERVATION`, `ANALYST HYPOTHESIS`).
9. **Relationship Explorer (`/graph`)** — Interactive **Cytoscape.js** graph linking files, hashes, IPs, domains, URLs, processes, accounts, evidence sources, and findings with evidence-backed explanations.
10. **Forensic AI Copilot (`/copilot`)** — Retrieval-grounded Q&A assistant citing Finding IDs, Artifact IDs, Evidence IDs, timestamps, and source locations (advisory only).
11. **Report Studio (`/reports`)** — Downloadable **PDF** (ReportLab), **JSON**, and **CSV** forensic reports with **Privacy Shield** redaction controls.
12. **Chain of Custody (`/custody`)** — Timestamped operator & system audit trail.
13. **Detection Rule Lab (`/rules`)** — Deterministic, Sigma-style, and YARA-style local pattern rules with version history and safe read-only sandbox testing.
14. **Investigation Replay (`/replay`)** — Step-by-step chronological playback of recorded investigation activities.
15. **Settings (`/settings`)** — Investigator identity configuration and customizable scoring weights (with 1-click restore to Official RAALE #16 Defaults).

---

## Synthetic Demonstration Dataset

Located in `sample_evidence/`:
- `synthetic_auth_logs.log` — SSH/auth logs with benign logins, brute-force failures (`198.51.100.42`), and suspicious process execution.
- `synthetic_network_activity.json` — Network flows & DNS queries including synthetic C2 test IP `203.0.113.99` and `.example.invalid` domain.
- `synthetic_filesystem_metadata.csv` — File metadata snapshot with synthetic test SHA-256 hash.
- `synthetic_registry_export.reg` — Windows `.reg` export with `CurrentVersion\Run` persistence entry.
- `synthetic_evtx_export.json` — Windows EVTX JSON export (EventIDs 4624, 4688, 7045).
- `synthetic_benign_activity.log` — Clean baseline log for false-positive verification.
- `synthetic_raw_triage.raw` — Small synthetic RAW image with MBR `0x55AA` signature and embedded test indicators.

All synthetic indicators use RFC 5737 test IP ranges (`198.51.100.0/24`, `203.0.113.0/24`) and `.invalid` domains, and are explicitly flagged `is_demo = True` / `SYNTHETIC`.

---

## Known Limitations

- **Supported Formats Boundary**: Supports `.log`, `.txt`, `.csv`, `.json`, `.reg`, `.xml` (EVTX XML), `.zip` (validated), and `.raw`/`.dd`/`.img` (read-only header & bounded ASCII string triage). Binary `.evtx`, raw binary registry hives, `.pcap`, and executables (`.exe`, `.dll`, `.ps1`, `.bat`) are not parsed/executed directly; EVTX/network data should be exported to JSON/XML/CSV.
- **Hash Semantics**: SHA-256 verifies byte-level identity at measurement time; it does not independently prove external authenticity or maliciousness.
- **Audit Log Tamper-Evidence**: Audit logs are append-only in application logic on local SQLite/PostgreSQL; hardware tamper-proofing requires external WORM storage or cryptographic signing.
- **ML Anomaly Layer**: `IsolationForest` ranks statistical outliers across numeric features as advisory signals only; fewer than 5 artifacts automatically fall back to a clearly labelled rule-based statistical baseline.
