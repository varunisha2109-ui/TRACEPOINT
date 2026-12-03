export interface CaseItem {
  id: number;
  case_code: string;
  title: string;
  description: string;
  examiner: string;
  team: string[];
  status: "Active" | "In Review" | "Closed" | "Archived";
  notes: string;
  is_demo: boolean;
  created_at: string;
  updated_at: string;
  evidence_count: number;
  artifact_count: number;
  finding_count: number;
}

export interface EvidenceItem {
  id: number;
  evidence_code: string;
  case_id: number;
  filename: string;
  sanitized_filename: string;
  file_size: number;
  file_type: string;
  mime_type: string;
  source: string;
  examiner: string;
  sha256_import: string;
  sha256_working: string;
  sha256_post_analysis: string | null;
  integrity_status: string;
  processing_status: string;
  parser_compatibility: string[];
  evidence_dna: Record<string, any>;
  error_details: string | null;
  is_demo: boolean;
  imported_at: string;
  verified_at: string;
}

export interface ArtifactItem {
  id: number;
  artifact_code: string;
  case_id: number;
  evidence_id: number;
  artifact_type: string;
  category: string;
  value: string;
  normalized_value: string;
  metadata_json: Record<string, any>;
  source_path: string;
  record_offset: string;
  event_time: string | null;
  timezone_info: string;
  parser_id: string;
  parser_version: string;
  is_demo: boolean;
  created_at: string;
}

export interface ScoreFactor {
  factor: string;
  label: string;
  points: number;
  max_points?: number;
  reason: string;
}

export interface FindingItem {
  id: number;
  finding_code: string;
  case_id: number;
  evidence_id: number;
  artifact_id: number;
  rule_id: number | null;
  ioc_id: number | null;
  title: string;
  description: string;
  artifact_category: string;
  event_time: string | null;
  source_reference: string;
  ioc_match_value: string | null;
  ioc_match_reason: string | null;
  score: number;
  severity: "HIGH" | "MEDIUM" | "LOW";
  confidence: string;
  score_breakdown: {
    total_score: number;
    priority_band: string;
    applied_factors: ScoreFactor[];
    unapplied_factors: ScoreFactor[];
    matched_rules?: Array<{ rule_code: string; name: string; version: string; reason: string }>;
  };
  review_status: "Needs Review" | "Confirmed" | "Dismissed" | "False Positive";
  reviewed_by: string | null;
  reviewed_at: string | null;
  is_demo: boolean;
  created_at: string;
  updated_at: string;
}

export interface IocItem {
  id: number;
  ioc_code: string;
  indicator_type: string;
  value: string;
  normalized_value: string;
  source: string;
  confidence: string;
  description: string;
  tags: string[];
  is_synthetic: boolean;
  active: boolean;
  created_at: string;
}

export interface AnalysisJobItem {
  id: number;
  job_code: string;
  case_id: number;
  evidence_id: number | null;
  status: string;
  progress_pct: number;
  current_stage: string;
  parsers_executed: Array<{ parser_id: string; name: string; version: string }>;
  artifacts_extracted: number;
  findings_generated: number;
  error_message: string | null;
  started_at: string | null;
  completed_at: string | null;
  created_at: string;
}

export interface TimelineEvent {
  artifact_id: number;
  artifact_code: string;
  event_time: string | null;
  event_time_sort: number | null;
  timezone_info: string;
  category: string;
  artifact_type: string;
  evidence_id: number;
  evidence_code: string | null;
  evidence_name: string;
  source_reference: string;
  description: string;
  finding_id: number | null;
  finding_code: string | null;
  score: number | null;
  severity: string;
  review_status: string;
}

export interface DetectionRuleItem {
  id: number;
  rule_code: string;
  name: string;
  category: string;
  description: string;
  severity: string;
  rule_format: string;
  rule_definition: Record<string, any>;
  version: string;
  active: boolean;
  version_history: Array<{ version: string; timestamp?: string; note: string }>;
  created_at: string;
  updated_at: string;
}

export interface AuditEventItem {
  id: number;
  event_code: string;
  case_id: number | null;
  evidence_id: number | null;
  finding_id: number | null;
  user: string;
  action: string;
  details: Record<string, any>;
  timestamp: string;
}

export type AuditItem = AuditEventItem;
export type RuleItem = DetectionRuleItem;

export interface ReportItem {
  id: number;
  report_code: string;
  case_id: number;
  title: string;
  format: "PDF" | "JSON" | "CSV";
  examiner: string;
  redacted: boolean;
  redaction_rules: string[];
  file_size: number;
  sha256: string;
  created_at: string;
  download_url?: string;
}

export interface SearchHit {
  entity_type: string;
  id: number;
  code: string;
  title: string;
  subtitle: string;
  route: string;
  case_id: number | null;
}
