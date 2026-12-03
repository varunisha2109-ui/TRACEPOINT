from datetime import datetime
from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field, validator


class CaseCreate(BaseModel):
    title: str = Field(..., min_length=2, max_length=255)
    description: str = ""
    examiner: str = Field(..., min_length=1, max_length=128)
    team: List[str] = Field(default_factory=list)
    status: str = "Active"
    notes: str = ""

    @validator("status")
    def validate_status(cls, v):
        allowed = {"Active", "In Review", "Closed", "Archived"}
        if v not in allowed:
            raise ValueError(f"Status must be one of {sorted(allowed)}")
        return v


class CaseUpdate(BaseModel):
    title: Optional[str] = Field(None, min_length=2, max_length=255)
    description: Optional[str] = None
    examiner: Optional[str] = Field(None, min_length=1, max_length=128)
    team: Optional[List[str]] = None
    status: Optional[str] = None
    notes: Optional[str] = None

    @validator("status")
    def validate_status(cls, v):
        if v is None:
            return v
        allowed = {"Active", "In Review", "Closed", "Archived"}
        if v not in allowed:
            raise ValueError(f"Status must be one of {sorted(allowed)}")
        return v


class CaseOut(BaseModel):
    id: int
    case_code: str
    title: str
    description: str
    examiner: str
    team: List[str]
    status: str
    notes: str
    is_demo: bool
    created_at: datetime
    updated_at: datetime
    evidence_count: int = 0
    artifact_count: int = 0
    finding_count: int = 0

    class Config:
        orm_mode = True


class EvidenceOut(BaseModel):
    id: int
    evidence_code: str
    case_id: int
    filename: str
    sanitized_filename: str
    file_size: int
    file_type: str
    mime_type: str
    source: str
    examiner: str
    sha256_import: str
    sha256_working: str
    sha256_post_analysis: Optional[str]
    integrity_status: str
    processing_status: str
    parser_compatibility: List[str]
    evidence_dna: Dict[str, Any]
    error_details: Optional[str]
    is_demo: bool
    imported_at: datetime
    verified_at: datetime

    class Config:
        orm_mode = True


class EvidenceVerifyResult(BaseModel):
    evidence_id: int
    evidence_code: str
    expected_sha256: str
    vault_sha256: str
    working_sha256: str
    integrity_status: str
    verified_at: datetime
    original_unchanged: bool
    message: str


class AnalysisStartRequest(BaseModel):
    evidence_id: Optional[int] = None
    run_ml_anomaly: bool = True
    examiner: str = "examiner"


class AnalysisJobOut(BaseModel):
    id: int
    job_code: str
    case_id: int
    evidence_id: Optional[int]
    status: str
    progress_pct: int
    current_stage: str
    parsers_executed: List[Dict[str, Any]]
    artifacts_extracted: int
    findings_generated: int
    error_message: Optional[str]
    started_at: Optional[datetime]
    completed_at: Optional[datetime]
    created_at: datetime

    class Config:
        orm_mode = True


class ArtifactOut(BaseModel):
    id: int
    artifact_code: str
    case_id: int
    evidence_id: int
    artifact_type: str
    category: str
    value: str
    normalized_value: str
    metadata_json: Dict[str, Any]
    source_path: str
    record_offset: str
    event_time: Optional[str]
    timezone_info: str
    parser_id: str
    parser_version: str
    is_demo: bool
    created_at: datetime

    class Config:
        orm_mode = True


class IocCreate(BaseModel):
    indicator_type: str
    value: str = Field(..., min_length=1, max_length=512)
    source: str = "Local Investigator Intel"
    confidence: str = "HIGH"
    description: str = ""
    tags: List[str] = Field(default_factory=list)
    is_synthetic: bool = False

    @validator("indicator_type")
    def validate_type(cls, v):
        allowed = {"hash", "ipv4", "ipv6", "domain", "url", "file_path", "process_name"}
        if v not in allowed:
            raise ValueError(f"indicator_type must be one of {sorted(allowed)}")
        return v

    @validator("confidence")
    def validate_conf(cls, v):
        allowed = {"HIGH", "MEDIUM", "LOW"}
        if v.upper() not in allowed:
            raise ValueError("confidence must be HIGH, MEDIUM, or LOW")
        return v.upper()


class IocOut(BaseModel):
    id: int
    ioc_code: str
    indicator_type: str
    value: str
    normalized_value: str
    source: str
    confidence: str
    description: str
    tags: List[str]
    is_synthetic: bool
    active: bool
    created_at: datetime

    class Config:
        orm_mode = True


class FindingReviewRequest(BaseModel):
    review_status: str
    reviewer: str = "examiner"
    reason: str = ""
    context: str = ""
    suggested_refinement: str = ""

    @validator("review_status")
    def validate_review_status(cls, v):
        allowed = {"Confirmed", "Needs Review", "Dismissed", "False Positive"}
        if v not in allowed:
            raise ValueError(f"review_status must be one of {sorted(allowed)}")
        return v


class NoteCreate(BaseModel):
    finding_id: Optional[int] = None
    evidence_id: Optional[int] = None
    author: str = "examiner"
    note_type: str = "general"
    content: str = Field(..., min_length=1)


class NoteOut(BaseModel):
    id: int
    case_id: int
    finding_id: Optional[int]
    evidence_id: Optional[int]
    author: str
    note_type: str
    content: str
    created_at: datetime

    class Config:
        orm_mode = True


class FindingOut(BaseModel):
    id: int
    finding_code: str
    case_id: int
    evidence_id: int
    artifact_id: int
    rule_id: Optional[int]
    ioc_id: Optional[int]
    title: str
    description: str
    artifact_category: str
    event_time: Optional[str]
    source_reference: str
    ioc_match_value: Optional[str]
    ioc_match_reason: Optional[str]
    score: int
    severity: str
    confidence: str
    score_breakdown: Dict[str, Any]
    review_status: str
    reviewed_by: Optional[str]
    reviewed_at: Optional[datetime]
    is_demo: bool
    created_at: datetime
    updated_at: datetime

    class Config:
        orm_mode = True


class RuleCreate(BaseModel):
    rule_code: str = Field(..., min_length=3, max_length=64)
    name: str = Field(..., min_length=2, max_length=255)
    category: str = Field(..., min_length=2, max_length=64)
    description: str
    severity: str = "MEDIUM"
    rule_format: str = "deterministic"
    rule_definition: Dict[str, Any]
    active: bool = True


class RuleTestRequest(BaseModel):
    case_id: int
    rule_definition: Dict[str, Any]


class RuleOut(BaseModel):
    id: int
    rule_code: str
    name: str
    category: str
    description: str
    severity: str
    rule_format: str
    rule_definition: Dict[str, Any]
    version: str
    active: bool
    version_history: List[Dict[str, Any]]
    created_at: datetime
    updated_at: datetime

    class Config:
        orm_mode = True


class CopilotQueryRequest(BaseModel):
    case_id: int
    question: str = Field(..., min_length=2, max_length=2000)
    compare_evidence_a_id: Optional[int] = None
    compare_evidence_b_id: Optional[int] = None


class ReportGenerateRequest(BaseModel):
    case_id: int
    format: str = "PDF"
    examiner: str = "examiner"
    title: Optional[str] = None
    redact_sensitive: bool = False
    redaction_fields: List[str] = Field(default_factory=list)
    finding_ids: Optional[List[int]] = None

    @validator("format")
    def validate_format(cls, v):
        fmt = v.upper()
        if fmt not in {"PDF", "JSON", "CSV"}:
            raise ValueError("Report format must be PDF, JSON, or CSV")
        return fmt


class ScoringWeightsUpdate(BaseModel):
    known_ioc_match: int = Field(..., ge=0, le=100)
    persistence_related: int = Field(..., ge=0, le=100)
    unusual_frequency: int = Field(..., ge=0, le=100)
    corroborating_evidence: int = Field(..., ge=0, le=100)
    rare_location: int = Field(..., ge=0, le=100)
    examiner: str = "examiner"
