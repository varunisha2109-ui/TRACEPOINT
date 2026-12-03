from datetime import datetime, timezone
from typing import List
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app.audit import record_audit_event
from app.database import get_db
from app.engine.rule_engine import build_frequency_counters, evaluate_rule_on_artifact
from app.models import Artifact, DetectionRule
from app.schemas import RuleCreate, RuleOut, RuleTestRequest

router = APIRouter(prefix="/api/rules", tags=["Detection Rules"])


@router.get("", response_model=List[RuleOut])
def list_rules(db: Session = Depends(get_db)):
    return db.query(DetectionRule).order_by(DetectionRule.id.asc()).all()


@router.post("", response_model=RuleOut, status_code=201)
def create_rule(payload: RuleCreate, db: Session = Depends(get_db)):
    existing = db.query(DetectionRule).filter(DetectionRule.rule_code == payload.rule_code).first()
    if existing:
        raise HTTPException(status_code=409, detail=f"Rule {payload.rule_code} already exists.")

    defn = payload.rule_definition or {}
    if payload.rule_format in {"yara_style", "sigma_style", "keywords"}:
        patterns = defn.get("patterns")
        if not isinstance(patterns, list) or not [p for p in patterns if str(p).strip()]:
            raise HTTPException(
                status_code=400,
                detail="Rule syntax error: 'patterns' must contain at least one non-empty string pattern.",
            )

    rule = DetectionRule(
        rule_code=payload.rule_code.strip(),
        name=payload.name.strip(),
        category=payload.category.strip(),
        description=payload.description.strip(),
        severity=payload.severity.upper(),
        rule_format=payload.rule_format,
        rule_definition=payload.rule_definition,
        version="1.0.0",
        active=payload.active,
        version_history=[{"version": "1.0.0", "timestamp": datetime.now(timezone.utc).isoformat(), "note": "Created in Detection Rule Lab"}],
    )
    db.add(rule)
    db.flush()
    record_audit_event(
        db,
        action="RULE_CREATED",
        user="examiner",
        details={"rule_code": rule.rule_code, "format": rule.rule_format},
        commit=True,
    )
    db.refresh(rule)
    return rule


@router.post("/{rule_id}/toggle", response_model=RuleOut)
def toggle_rule(rule_id: int, db: Session = Depends(get_db)):
    rule = db.query(DetectionRule).filter(DetectionRule.id == rule_id).first()
    if not rule:
        raise HTTPException(status_code=404, detail="Rule not found")
    rule.active = not rule.active
    hist = list(rule.version_history or [])
    major, minor, patch = (rule.version.split(".") + ["0", "0", "0"])[:3]
    new_ver = f"{major}.{minor}.{int(patch) + 1}"
    rule.version = new_ver
    hist.append({
        "version": new_ver,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "note": f"Rule {'activated' if rule.active else 'deactivated'}",
    })
    rule.version_history = hist
    db.flush()
    record_audit_event(
        db,
        action="RULE_TOGGLED",
        user="examiner",
        details={"rule_code": rule.rule_code, "active": rule.active, "version": new_ver},
        commit=True,
    )
    db.refresh(rule)
    return rule


@router.post("/test")
def test_rule_against_case(payload: RuleTestRequest, db: Session = Depends(get_db)):
    defn = payload.rule_definition or {}
    patterns = defn.get("patterns")
    if not isinstance(patterns, list) or not [p for p in patterns if str(p).strip()]:
        raise HTTPException(
            status_code=400,
            detail="Rule syntax error: provide at least one non-empty pattern to test.",
        )
    artifacts = db.query(Artifact).filter(Artifact.case_id == payload.case_id).all()
    if not artifacts:
        return {"matched_count": 0, "matches": [], "note": "No artifacts in selected case."}

    freq = build_frequency_counters(artifacts)
    temp_rule = DetectionRule(
        rule_code="TEST-LAB-RULE",
        name="Sandbox Rule Test",
        category="Test",
        description="Safe read-only rule test",
        severity="MEDIUM",
        rule_format=payload.rule_definition.get("match_type", "keywords"),
        rule_definition=payload.rule_definition,
        version="test",
        active=True,
    )
    matches = []
    for art in artifacts:
        hit, reason = evaluate_rule_on_artifact(temp_rule, art, freq)
        if hit:
            matches.append(
                {
                    "artifact_id": art.id,
                    "artifact_code": art.artifact_code,
                    "category": art.category,
                    "value": art.value[:180],
                    "source_reference": f"{art.source_path} ({art.record_offset})",
                    "reason": reason,
                }
            )
    return {"matched_count": len(matches), "matches": matches[:50]}
