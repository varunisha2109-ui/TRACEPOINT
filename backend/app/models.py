from datetime import datetime, timezone
from sqlalchemy import (
    Boolean,
    Column,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    JSON,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import relationship
from app.database import Base


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class Case(Base):
    __tablename__ = "cases"

    id = Column(Integer, primary_key=True, index=True)
    case_code = Column(String(32), unique=True, nullable=False, index=True)
    title = Column(String(255), nullable=False)
    description = Column(Text, default="", nullable=False)
    examiner = Column(String(128), nullable=False)
    team = Column(JSON, default=list, nullable=False)
    status = Column(String(32), default="Active", nullable=False, index=True)
    notes = Column(Text, default="", nullable=False)
    is_demo = Column(Boolean, default=False, nullable=False, index=True)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)
    updated_at = Column(DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False)

    evidences = relationship("Evidence", back_populates="case", cascade="all, delete-orphan")
    findings = relationship("Finding", back_populates="case", cascade="all, delete-orphan")
    audit_events = relationship("AuditEvent", back_populates="case")


class Evidence(Base):
    __tablename__ = "evidences"

    id = Column(Integer, primary_key=True, index=True)
    evidence_code = Column(String(32), unique=True, nullable=False, index=True)
    case_id = Column(Integer, ForeignKey("cases.id", ondelete="CASCADE"), nullable=False, index=True)
    filename = Column(String(255), nullable=False)
    sanitized_filename = Column(String(255), nullable=False)
    file_size = Column(Integer, nullable=False)
    file_type = Column(String(32), nullable=False)
    mime_type = Column(String(128), default="application/octet-stream", nullable=False)
    source = Column(String(255), nullable=False)
    examiner = Column(String(128), nullable=False)
    sha256_import = Column(String(64), nullable=False, index=True)
    sha256_working = Column(String(64), nullable=False)
    sha256_post_analysis = Column(String(64), nullable=True)
    integrity_status = Column(String(32), default="VERIFIED", nullable=False, index=True)
    processing_status = Column(String(32), default="IMPORTED", nullable=False, index=True)
    parser_compatibility = Column(JSON, default=list, nullable=False)
    vault_path = Column(String(512), nullable=False)
    working_path = Column(String(512), nullable=False)
    evidence_dna = Column(JSON, default=dict, nullable=False)
    error_details = Column(Text, nullable=True)
    is_demo = Column(Boolean, default=False, nullable=False, index=True)
    imported_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)
    verified_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)

    case = relationship("Case", back_populates="evidences")
    artifacts = relationship("Artifact", back_populates="evidence", cascade="all, delete-orphan")
    findings = relationship("Finding", back_populates="evidence", cascade="all, delete-orphan")


class Artifact(Base):
    __tablename__ = "artifacts"

    id = Column(Integer, primary_key=True, index=True)
    artifact_code = Column(String(40), unique=True, nullable=False, index=True)
    case_id = Column(Integer, ForeignKey("cases.id", ondelete="CASCADE"), nullable=False, index=True)
    evidence_id = Column(Integer, ForeignKey("evidences.id", ondelete="CASCADE"), nullable=False, index=True)
    artifact_type = Column(String(64), nullable=False, index=True)
    category = Column(String(64), nullable=False, index=True)
    value = Column(Text, nullable=False)
    normalized_value = Column(String(512), nullable=False, index=True)
    metadata_json = Column(JSON, default=dict, nullable=False)
    source_path = Column(String(512), nullable=False)
    record_offset = Column(String(128), nullable=False)
    event_time = Column(String(64), nullable=True, index=True)
    event_time_sort = Column(Float, nullable=True, index=True)
    timezone_info = Column(String(64), default="UNSPECIFIED", nullable=False)
    parser_id = Column(String(64), nullable=False)
    parser_version = Column(String(32), nullable=False)
    dedup_hash = Column(String(64), nullable=False)
    is_demo = Column(Boolean, default=False, nullable=False)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)

    evidence = relationship("Evidence", back_populates="artifacts")

    __table_args__ = (
        UniqueConstraint("evidence_id", "dedup_hash", name="uq_artifact_evidence_dedup"),
        Index("ix_artifact_case_category", "case_id", "category"),
    )


class IocIndicator(Base):
    __tablename__ = "ioc_indicators"

    id = Column(Integer, primary_key=True, index=True)
    ioc_code = Column(String(32), unique=True, nullable=False, index=True)
    indicator_type = Column(String(32), nullable=False, index=True)
    value = Column(String(512), nullable=False)
    normalized_value = Column(String(512), nullable=False, index=True)
    source = Column(String(255), nullable=False)
    confidence = Column(String(16), default="HIGH", nullable=False)
    description = Column(Text, default="", nullable=False)
    tags = Column(JSON, default=list, nullable=False)
    is_synthetic = Column(Boolean, default=True, nullable=False)
    active = Column(Boolean, default=True, nullable=False)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)

    __table_args__ = (
        UniqueConstraint("indicator_type", "normalized_value", name="uq_ioc_type_value"),
    )


class DetectionRule(Base):
    __tablename__ = "detection_rules"

    id = Column(Integer, primary_key=True, index=True)
    rule_code = Column(String(64), unique=True, nullable=False, index=True)
    name = Column(String(255), nullable=False)
    category = Column(String(64), nullable=False, index=True)
    description = Column(Text, nullable=False)
    severity = Column(String(16), default="MEDIUM", nullable=False)
    rule_format = Column(String(32), default="deterministic", nullable=False)
    rule_definition = Column(JSON, default=dict, nullable=False)
    version = Column(String(32), default="1.0.0", nullable=False)
    active = Column(Boolean, default=True, nullable=False, index=True)
    version_history = Column(JSON, default=list, nullable=False)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)
    updated_at = Column(DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False)


class AnalysisJob(Base):
    __tablename__ = "analysis_jobs"

    id = Column(Integer, primary_key=True, index=True)
    job_code = Column(String(32), unique=True, nullable=False, index=True)
    case_id = Column(Integer, ForeignKey("cases.id", ondelete="CASCADE"), nullable=False, index=True)
    evidence_id = Column(Integer, ForeignKey("evidences.id", ondelete="CASCADE"), nullable=True, index=True)
    status = Column(String(32), default="PENDING", nullable=False, index=True)
    progress_pct = Column(Integer, default=0, nullable=False)
    current_stage = Column(String(128), default="Queued", nullable=False)
    parsers_executed = Column(JSON, default=list, nullable=False)
    artifacts_extracted = Column(Integer, default=0, nullable=False)
    findings_generated = Column(Integer, default=0, nullable=False)
    error_message = Column(Text, nullable=True)
    started_at = Column(DateTime(timezone=True), nullable=True)
    completed_at = Column(DateTime(timezone=True), nullable=True)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)


class Finding(Base):
    __tablename__ = "findings"

    id = Column(Integer, primary_key=True, index=True)
    finding_code = Column(String(32), unique=True, nullable=False, index=True)
    case_id = Column(Integer, ForeignKey("cases.id", ondelete="CASCADE"), nullable=False, index=True)
    evidence_id = Column(Integer, ForeignKey("evidences.id", ondelete="CASCADE"), nullable=False, index=True)
    artifact_id = Column(Integer, ForeignKey("artifacts.id", ondelete="CASCADE"), nullable=False, index=True)
    rule_id = Column(Integer, ForeignKey("detection_rules.id", ondelete="SET NULL"), nullable=True)
    ioc_id = Column(Integer, ForeignKey("ioc_indicators.id", ondelete="SET NULL"), nullable=True)
    title = Column(String(255), nullable=False)
    description = Column(Text, nullable=False)
    artifact_category = Column(String(64), nullable=False, index=True)
    event_time = Column(String(64), nullable=True, index=True)
    source_reference = Column(String(512), nullable=False)
    ioc_match_value = Column(String(512), nullable=True)
    ioc_match_reason = Column(Text, nullable=True)
    score = Column(Integer, nullable=False, index=True)
    severity = Column(String(16), nullable=False, index=True)
    confidence = Column(String(16), default="MEDIUM", nullable=False)
    score_breakdown = Column(JSON, default=dict, nullable=False)
    review_status = Column(String(32), default="Needs Review", nullable=False, index=True)
    reviewed_by = Column(String(128), nullable=True)
    reviewed_at = Column(DateTime(timezone=True), nullable=True)
    dedup_key = Column(String(128), nullable=False)
    is_demo = Column(Boolean, default=False, nullable=False)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)
    updated_at = Column(DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False)

    case = relationship("Case", back_populates="findings")
    evidence = relationship("Evidence", back_populates="findings")
    artifact = relationship("Artifact")
    rule = relationship("DetectionRule")
    ioc = relationship("IocIndicator")

    __table_args__ = (
        UniqueConstraint("case_id", "dedup_key", name="uq_finding_case_dedup"),
    )


class ExaminerNote(Base):
    __tablename__ = "examiner_notes"

    id = Column(Integer, primary_key=True, index=True)
    case_id = Column(Integer, ForeignKey("cases.id", ondelete="CASCADE"), nullable=False, index=True)
    finding_id = Column(Integer, ForeignKey("findings.id", ondelete="CASCADE"), nullable=True, index=True)
    evidence_id = Column(Integer, ForeignKey("evidences.id", ondelete="CASCADE"), nullable=True, index=True)
    author = Column(String(128), nullable=False)
    note_type = Column(String(32), default="general", nullable=False)
    content = Column(Text, nullable=False)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)


class ReviewHistory(Base):
    __tablename__ = "review_history"

    id = Column(Integer, primary_key=True, index=True)
    finding_id = Column(Integer, ForeignKey("findings.id", ondelete="CASCADE"), nullable=False, index=True)
    case_id = Column(Integer, ForeignKey("cases.id", ondelete="CASCADE"), nullable=False, index=True)
    previous_status = Column(String(32), nullable=False)
    new_status = Column(String(32), nullable=False)
    reviewer = Column(String(128), nullable=False)
    reason = Column(Text, default="", nullable=False)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)


class InvestigatorFeedback(Base):
    __tablename__ = "investigator_feedback"

    id = Column(Integer, primary_key=True, index=True)
    finding_id = Column(Integer, ForeignKey("findings.id", ondelete="CASCADE"), nullable=False, index=True)
    case_id = Column(Integer, ForeignKey("cases.id", ondelete="CASCADE"), nullable=False, index=True)
    rule_code = Column(String(64), nullable=True, index=True)
    feedback_type = Column(String(32), nullable=False)
    reason = Column(Text, nullable=False)
    context = Column(Text, default="", nullable=False)
    suggested_refinement = Column(Text, default="", nullable=False)
    examiner = Column(String(128), nullable=False)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)


class ArtifactRelationship(Base):
    __tablename__ = "artifact_relationships"

    id = Column(Integer, primary_key=True, index=True)
    case_id = Column(Integer, ForeignKey("cases.id", ondelete="CASCADE"), nullable=False, index=True)
    source_node_id = Column(String(128), nullable=False, index=True)
    source_node_type = Column(String(64), nullable=False)
    source_label = Column(String(255), nullable=False)
    target_node_id = Column(String(128), nullable=False, index=True)
    target_node_type = Column(String(64), nullable=False)
    target_label = Column(String(255), nullable=False)
    edge_type = Column(String(64), nullable=False)
    evidence_id = Column(Integer, ForeignKey("evidences.id", ondelete="CASCADE"), nullable=True)
    finding_id = Column(Integer, ForeignKey("findings.id", ondelete="SET NULL"), nullable=True)
    explanation = Column(Text, nullable=False)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)

    __table_args__ = (
        UniqueConstraint("case_id", "source_node_id", "target_node_id", "edge_type", name="uq_rel_case_edge"),
    )


class ModelExecutionRecord(Base):
    __tablename__ = "model_execution_records"

    id = Column(Integer, primary_key=True, index=True)
    case_id = Column(Integer, ForeignKey("cases.id", ondelete="CASCADE"), nullable=False, index=True)
    job_id = Column(Integer, ForeignKey("analysis_jobs.id", ondelete="SET NULL"), nullable=True)
    model_name = Column(String(128), nullable=False)
    model_version = Column(String(32), nullable=False)
    input_features = Column(JSON, default=list, nullable=False)
    threshold = Column(Float, nullable=False)
    samples_evaluated = Column(Integer, nullable=False)
    anomalies_flagged = Column(Integer, nullable=False)
    results_summary = Column(JSON, default=list, nullable=False)
    limitations = Column(Text, nullable=False)
    executed_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)


class Report(Base):
    __tablename__ = "reports"

    id = Column(Integer, primary_key=True, index=True)
    report_code = Column(String(32), unique=True, nullable=False, index=True)
    case_id = Column(Integer, ForeignKey("cases.id", ondelete="CASCADE"), nullable=False, index=True)
    title = Column(String(255), nullable=False)
    format = Column(String(16), nullable=False)
    examiner = Column(String(128), nullable=False)
    redacted = Column(Boolean, default=False, nullable=False)
    redaction_rules = Column(JSON, default=list, nullable=False)
    file_path = Column(String(512), nullable=False)
    file_size = Column(Integer, nullable=False)
    sha256 = Column(String(64), nullable=False)
    metadata_json = Column(JSON, default=dict, nullable=False)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)


class AuditEvent(Base):
    __tablename__ = "audit_events"

    id = Column(Integer, primary_key=True, index=True)
    event_code = Column(String(32), unique=True, nullable=False, index=True)
    case_id = Column(Integer, ForeignKey("cases.id", ondelete="SET NULL"), nullable=True, index=True)
    evidence_id = Column(Integer, ForeignKey("evidences.id", ondelete="SET NULL"), nullable=True, index=True)
    finding_id = Column(Integer, ForeignKey("findings.id", ondelete="SET NULL"), nullable=True, index=True)
    user = Column(String(128), nullable=False)
    action = Column(String(64), nullable=False, index=True)
    details = Column(JSON, default=dict, nullable=False)
    timestamp = Column(DateTime(timezone=True), default=utcnow, nullable=False, index=True)

    case = relationship("Case", back_populates="audit_events")


class AppSetting(Base):
    __tablename__ = "app_settings"

    key = Column(String(128), primary_key=True)
    value = Column(JSON, nullable=False)
    updated_at = Column(DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False)
