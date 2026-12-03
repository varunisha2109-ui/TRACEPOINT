from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.audit import record_audit_event
from app.config import (
    APP_NAME,
    APP_VERSION,
    MAX_UPLOAD_MB,
    OFFICIAL_SCORING_WEIGHTS,
    SUPPORTED_EXTENSIONS,
)
from app.database import get_db
from app.engine.scoring_engine import (
    SCORING_WEIGHTS_KEY,
    get_active_scoring_weights,
    is_official_default_weights,
)
from app.models import AppSetting, Case
from app.schemas import ScoringWeightsUpdate
from app.seed_data import load_synthetic_demo_case

router = APIRouter(prefix="/api", tags=["Settings & Demo"])


@router.get("/settings")
def get_settings(db: Session = Depends(get_db)):
    weights = get_active_scoring_weights(db)
    return {
        "app_name": APP_NAME,
        "version": APP_VERSION,
        "max_upload_mb": MAX_UPLOAD_MB,
        "supported_extensions": SUPPORTED_EXTENSIONS,
        "scoring_weights": weights,
        "official_default_weights": OFFICIAL_SCORING_WEIGHTS,
        "is_official_default": is_official_default_weights(weights),
        "security_guarantees": [
            "Original evidence is saved with 0o444 read-only permissions and never modified.",
            "Parsing executes exclusively on verified SHA-256 working copies.",
            "Unknown binaries and scripts (.exe, .dll, .ps1, .sh, .bat) are rejected and never executed.",
            "ZIP archives are validated against Zip-Slip path traversal and zip-bomb thresholds.",
            "External network scanning is disabled by design.",
        ],
    }


@router.put("/settings/scoring-weights")
def update_scoring_weights(payload: ScoringWeightsUpdate, db: Session = Depends(get_db)):
    new_weights = {
        "known_ioc_match": payload.known_ioc_match,
        "persistence_related": payload.persistence_related,
        "unusual_frequency": payload.unusual_frequency,
        "corroborating_evidence": payload.corroborating_evidence,
        "rare_location": payload.rare_location,
    }
    setting = db.query(AppSetting).filter(AppSetting.key == SCORING_WEIGHTS_KEY).first()
    if not setting:
        setting = AppSetting(key=SCORING_WEIGHTS_KEY, value=new_weights)
        db.add(setting)
    else:
        setting.value = new_weights
    db.flush()
    record_audit_event(
        db,
        action="SCORING_WEIGHTS_UPDATED",
        user=payload.examiner,
        details={"weights": new_weights},
        commit=True,
    )
    return {"scoring_weights": new_weights, "is_official_default": is_official_default_weights(new_weights)}


@router.post("/settings/scoring-weights/reset")
def reset_scoring_weights(examiner: str = "examiner", db: Session = Depends(get_db)):
    setting = db.query(AppSetting).filter(AppSetting.key == SCORING_WEIGHTS_KEY).first()
    if setting:
        setting.value = dict(OFFICIAL_SCORING_WEIGHTS)
    else:
        db.add(AppSetting(key=SCORING_WEIGHTS_KEY, value=dict(OFFICIAL_SCORING_WEIGHTS)))
    db.flush()
    record_audit_event(
        db,
        action="SCORING_WEIGHTS_RESET",
        user=examiner,
        details={"weights": OFFICIAL_SCORING_WEIGHTS},
        commit=True,
    )
    return {"scoring_weights": OFFICIAL_SCORING_WEIGHTS, "is_official_default": True}


@router.post("/demo/load")
def load_demo(examiner: str = "Demo Examiner", db: Session = Depends(get_db)):
    case = load_synthetic_demo_case(db, examiner=examiner)
    return {
        "status": "loaded",
        "is_demo": True,
        "case_id": case.id,
        "case_code": case.case_code,
        "title": case.title,
        "notice": "Synthetic demonstration investigation loaded. Clearly labelled as demo data.",
    }


@router.delete("/demo/clear")
def clear_demo(db: Session = Depends(get_db)):
    demo_cases = db.query(Case).filter(Case.is_demo.is_(True)).all()
    count = len(demo_cases)
    for c in demo_cases:
        db.delete(c)
    db.commit()
    return {"status": "cleared", "removed_demo_cases": count}
