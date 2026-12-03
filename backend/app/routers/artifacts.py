from typing import Optional
from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import Artifact

router = APIRouter(prefix="/api/artifacts", tags=["Artifacts"])


@router.get("")
def list_artifacts(
    case_id: Optional[int] = Query(None),
    evidence_id: Optional[int] = Query(None),
    category: Optional[str] = Query(None),
    artifact_type: Optional[str] = Query(None),
    q: Optional[str] = Query(None),
    limit: int = Query(100, ge=1, le=500),
    offset: int = Query(0, ge=0),
    db: Session = Depends(get_db),
):
    query = db.query(Artifact)
    if case_id is not None:
        query = query.filter(Artifact.case_id == case_id)
    if evidence_id is not None:
        query = query.filter(Artifact.evidence_id == evidence_id)
    if category and category != "ALL":
        query = query.filter(Artifact.category == category)
    if artifact_type and artifact_type != "ALL":
        query = query.filter(Artifact.artifact_type == artifact_type)
    if q:
        like = f"%{q.strip()}%"
        query = query.filter(
            (Artifact.value.ilike(like))
            | (Artifact.source_path.ilike(like))
            | (Artifact.artifact_code.ilike(like))
        )

    total = query.count()
    items = (
        query.order_by(Artifact.event_time_sort.asc().nullslast(), Artifact.id.asc())
        .offset(offset)
        .limit(limit)
        .all()
    )
    return {
        "total": total,
        "limit": limit,
        "offset": offset,
        "items": [
            {
                "id": a.id,
                "artifact_code": a.artifact_code,
                "case_id": a.case_id,
                "evidence_id": a.evidence_id,
                "artifact_type": a.artifact_type,
                "category": a.category,
                "value": a.value,
                "normalized_value": a.normalized_value,
                "metadata_json": a.metadata_json,
                "source_path": a.source_path,
                "record_offset": a.record_offset,
                "event_time": a.event_time,
                "timezone_info": a.timezone_info,
                "parser_id": a.parser_id,
                "parser_version": a.parser_version,
                "is_demo": a.is_demo,
                "created_at": a.created_at,
            }
            for a in items
        ],
    }
