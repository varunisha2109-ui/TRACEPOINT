# TRACEPOINT Architecture & Data Flow

## System Architecture

```
React + TypeScript + Vite UI (Port 5173)
        |  (HTTP/JSON via /api proxy)
        v
FastAPI Backend + Pydantic Schemas (Port 8000)
        |
        +---> Case & Evidence Manager (SQLAlchemy ORM: SQLite / PostgreSQL)
        |       |-- Validate file extension, size, & zip-slip/zip-bomb safety
        |       |-- Calculate SHA-256 at import
        |       |-- Preserve original in storage/vault/ with chmod 0o444
        |       +-- Create verified working copy in storage/working/
        |
        +---> Modular Forensic Parser Engine (ParserRegistry)
        |       |-- PARSER-FS-01   (Filesystem CSV/JSON metadata)
        |       |-- PARSER-AUTH-01 (Auth, SSH, Process & System logs)
        |       |-- PARSER-NET-01  (Network flows & DNS records)
        |       |-- PARSER-EVTX-01 (Windows EVTX JSON/XML exports)
        |       |-- PARSER-REG-01  (Windows .reg & Registry JSON exports)
        |       |-- PARSER-RAW-01  (RAW/DD/IMG MBR/GPT & bounded ASCII triage)
        |       +-- PARSER-ZIP-01  (Safe ZIP package inspector)
        |
        +---> IOC & Deterministic Rule Engine
        |       |-- Exact normalized IOC matching (hash, IPv4/IPv6, domain, url, path, process)
        |       |-- Deterministic + Sigma-style + YARA-style local pattern rules
        |       +-- Deduplication via SHA-256 dedup_hash / dedup_key
        |
        +---> Explainable Threat Scoring Engine (Official RAALE #16 Model)
        |       |-- Known IOC match:           +40
        |       |-- Persistence-related:       +20
        |       |-- Unusual event frequency:   +15
        |       |-- Corroborating evidence:    +15
        |       |-- Rare/unexpected location:  +10
        |       +-- Capped at 100 | Bands: HIGH (70-100), MEDIUM (40-69), LOW (0-39)
        |
        +---> Optional AI/ML Intelligence Layer (Strictly Advisory)
        |       |-- Scikit-learn IsolationForest (8 numeric event features)
        |       +-- Retrieval-grounded Forensic Copilot (cites stored IDs & offsets)
        |
        +---> Reporting, Privacy Shield & Chain of Custody
                |-- ReportLab PDF, structured JSON, & flat CSV exports
                |-- Privacy Shield report-only redaction (originals untouched)
                +-- Append-only AuditEvent trail & Investigation Replay
```

## Epistemological Separation

TRACEPOINT enforces strict separation between:
1. **Observed Forensic Facts** (`Artifact` records with exact `source_path`, `record_offset`, and preserved `timezone_info`).
2. **Deterministic Rule & IOC Detections** (`Finding` records with transparent `score_breakdown`).
3. **Statistical ML Suggestions** (`ModelExecutionRecord` from `IsolationForest` with explicit `limitations`).
4. **Human Investigator Conclusions** (`ReviewHistory`, `ExaminerNote`, and `InvestigatorFeedback`).
