from typing import Any, Dict, List, Optional
from sqlalchemy.orm import Session

from app.config import FACTOR_DESCRIPTIONS, OFFICIAL_SCORING_WEIGHTS
from app.models import AppSetting

SCORING_WEIGHTS_KEY = "scoring_weights"


def get_active_scoring_weights(db: Session) -> Dict[str, int]:
    setting = db.query(AppSetting).filter(AppSetting.key == SCORING_WEIGHTS_KEY).first()
    if setting and isinstance(setting.value, dict):
        weights = dict(OFFICIAL_SCORING_WEIGHTS)
        for k in weights:
            if k in setting.value and isinstance(setting.value[k], (int, float)):
                weights[k] = max(0, min(100, int(setting.value[k])))
        return weights
    return dict(OFFICIAL_SCORING_WEIGHTS)


def is_official_default_weights(weights: Dict[str, int]) -> bool:
    return all(weights.get(k) == OFFICIAL_SCORING_WEIGHTS[k] for k in OFFICIAL_SCORING_WEIGHTS)


def compute_explainable_score(
    factors_triggered: Dict[str, str],
    weights: Optional[Dict[str, int]] = None,
) -> Dict[str, Any]:
    """
    Official RAALE #16 Explainable Prioritization Score:
    - known_ioc_match: +40
    - persistence_related: +20
    - unusual_frequency: +15
    - corroborating_evidence: +15
    - rare_location: +10
    Each factor contributes at most once per finding.
    Total score is strictly capped at 100.
    Priority bands:
      70-100: HIGH
      40-69:  MEDIUM
      0-39:   LOW
    """
    weights = weights or OFFICIAL_SCORING_WEIGHTS
    applied_factors: List[Dict[str, Any]] = []
    unapplied_factors: List[Dict[str, Any]] = []
    raw_total = 0

    for factor_key, default_weight in OFFICIAL_SCORING_WEIGHTS.items():
        w = int(weights.get(factor_key, default_weight))
        if factor_key in factors_triggered and factors_triggered[factor_key]:
            raw_total += w
            applied_factors.append(
                {
                    "factor": factor_key,
                    "label": factor_key.replace("_", " ").title(),
                    "points": w,
                    "reason": factors_triggered[factor_key],
                    "definition": FACTOR_DESCRIPTIONS[factor_key],
                }
            )
        else:
            unapplied_factors.append(
                {
                    "factor": factor_key,
                    "label": factor_key.replace("_", " ").title(),
                    "points": w,
                    "definition": FACTOR_DESCRIPTIONS[factor_key],
                }
            )

    total_score = min(100, max(0, raw_total))
    if total_score >= 70:
        severity = "HIGH"
        handling = "Review promptly; verify evidence and corroborating artifacts."
    elif total_score >= 40:
        severity = "MEDIUM"
        handling = "Inspect in context; check related events."
    else:
        severity = "LOW"
        handling = "Retain for search and timeline correlation."

    return {
        "total_score": total_score,
        "raw_sum_before_cap": raw_total,
        "capped_at_100": raw_total > 100,
        "priority_band": severity,
        "handling_guidance": handling,
        "official_default_model": is_official_default_weights(weights),
        "weights_used": weights,
        "applied_factors": applied_factors,
        "unapplied_factors": unapplied_factors,
    }
