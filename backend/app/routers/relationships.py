from typing import Optional
from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import ArtifactRelationship

router = APIRouter(prefix="/api/relationships", tags=["Relationships"])


@router.get("")
def get_case_relationships(
    case_id: int = Query(...),
    node_type: Optional[str] = Query(None),
    q: Optional[str] = Query(None),
    db: Session = Depends(get_db),
):
    rels = db.query(ArtifactRelationship).filter(ArtifactRelationship.case_id == case_id).all()

    nodes_map = {}
    edges = []

    for r in rels:
        if node_type and node_type != "ALL":
            if r.source_node_type != node_type and r.target_node_type != node_type:
                continue
        if q:
            like = q.strip().lower()
            if like not in r.source_label.lower() and like not in r.target_label.lower() and like not in r.explanation.lower():
                continue

        if r.source_node_id not in nodes_map:
            nodes_map[r.source_node_id] = {
                "id": r.source_node_id,
                "type": r.source_node_type,
                "label": r.source_label,
            }
        if r.target_node_id not in nodes_map:
            nodes_map[r.target_node_id] = {
                "id": r.target_node_id,
                "type": r.target_node_type,
                "label": r.target_label,
            }
        edges.append(
            {
                "id": f"edge-{r.id}",
                "source": r.source_node_id,
                "target": r.target_node_id,
                "edge_type": r.edge_type,
                "evidence_id": r.evidence_id,
                "finding_id": r.finding_id,
                "explanation": r.explanation,
            }
        )

    return {
        "case_id": case_id,
        "nodes": list(nodes_map.values()),
        "edges": edges,
    }
