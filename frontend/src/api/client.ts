import type {
  AnalysisJobItem,
  CaseItem,
  DetectionRuleItem,
  EvidenceItem,
  IocItem,
  ReportItem,
} from "../types";

async function request<T>(url: string, options?: RequestInit): Promise<T> {
  const res = await fetch(url, {
    headers: {
      "Content-Type": "application/json",
      ...(options?.headers || {}),
    },
    ...options,
  });

  if (!res.ok) {
    let message = `HTTP ${res.status}`;
    try {
      const err = await res.json();
      message = err.detail || JSON.stringify(err);
    } catch {
      message = await res.text();
    }
    throw new Error(message || `Request failed (${res.status})`);
  }
  return res.json();
}

export const api = {
  health: () => request<{ status: string; app: string; version: string }>("/api/health"),

  dashboard: (caseId?: number | null, includeDemo = true) => {
    const params = new URLSearchParams();
    if (caseId) params.set("case_id", String(caseId));
    params.set("include_demo", String(includeDemo));
    return request<any>(`/api/dashboard?${params.toString()}`);
  },

  loadDemo: (examiner = "Demo Examiner") =>
    request<any>(`/api/demo/load?examiner=${encodeURIComponent(examiner)}`, { method: "POST" }),
  clearDemo: () => request<any>("/api/demo/clear", { method: "DELETE" }),

  listCases: (status?: string, q?: string) => {
    const p = new URLSearchParams();
    if (status && status !== "ALL") p.set("status", status);
    if (q) p.set("q", q);
    return request<CaseItem[]>(`/api/cases?${p.toString()}`);
  },
  createCase: (body: { title: string; description: string; examiner: string; team: string[]; status: string; notes: string }) =>
    request<CaseItem>("/api/cases", { method: "POST", body: JSON.stringify(body) }),
  updateCase: (id: number, body: Partial<CaseItem>) =>
    request<CaseItem>(`/api/cases/${id}`, { method: "PATCH", body: JSON.stringify(body) }),
  archiveCase: (id: number, examiner: string) =>
    request<CaseItem>(`/api/cases/${id}/archive?examiner=${encodeURIComponent(examiner)}`, { method: "POST" }),
  deleteCase: (id: number, examiner: string) =>
    request<{ status: string; case_id: number; case_code: string }>(
      `/api/cases/${id}?examiner=${encodeURIComponent(examiner)}`,
      { method: "DELETE" }
    ),
  compareCases: (caseAId: number, caseBId: number) =>
    request<any>(`/api/cases/compare?case_a_id=${caseAId}&case_b_id=${caseBId}`),
  listCaseNotes: (caseId: number) => request<any[]>(`/api/cases/${caseId}/notes`),
  addCaseNote: (caseId: number, body: { finding_id?: number; evidence_id?: number; author: string; note_type: string; content: string }) =>
    request<any>(`/api/cases/${caseId}/notes`, { method: "POST", body: JSON.stringify(body) }),

  supportedFormats: () => request<any>("/api/evidence/supported-formats"),
  listEvidence: (caseId?: number | null) =>
    request<EvidenceItem[]>(caseId ? `/api/evidence?case_id=${caseId}` : "/api/evidence"),
  importEvidence: (
    caseId: number,
    source: string,
    examiner: string,
    file: File,
    onProgress?: (pct: number) => void
  ): Promise<EvidenceItem> => {
    return new Promise((resolve, reject) => {
      const fd = new FormData();
      fd.append("case_id", String(caseId));
      fd.append("source", source);
      fd.append("examiner", examiner);
      fd.append("file", file);

      const xhr = new XMLHttpRequest();
      xhr.open("POST", "/api/evidence/import");
      xhr.upload.onprogress = (ev) => {
        if (ev.lengthComputable && onProgress) {
          onProgress(Math.round((ev.loaded / ev.total) * 100));
        }
      };
      xhr.onload = () => {
        if (xhr.status >= 200 && xhr.status < 300) {
          try {
            resolve(JSON.parse(xhr.responseText));
          } catch {
            reject(new Error("Invalid server response"));
          }
        } else {
          let msg = `HTTP ${xhr.status}`;
          try {
            const err = JSON.parse(xhr.responseText);
            msg = err.detail || msg;
          } catch {
            // ignore
          }
          reject(new Error(msg));
        }
      };
      xhr.onerror = () => reject(new Error("Network error during evidence upload."));
      xhr.send(fd);
    });
  },
  verifyEvidence: (evidenceId: number, examiner: string) =>
    request<any>(`/api/evidence/${evidenceId}/verify?examiner=${encodeURIComponent(examiner)}`, { method: "POST" }),
  compareEvidence: (evAId: number, evBId: number) =>
    request<any>(`/api/evidence/compare?evidence_a_id=${evAId}&evidence_b_id=${evBId}`),

  listParsers: () => request<any[]>("/api/analysis/parsers"),
  runAnalysis: (caseId: number, body: { evidence_id?: number | null; run_ml_anomaly: boolean; examiner: string }, sync = false) =>
    request<AnalysisJobItem>(`/api/analysis/cases/${caseId}/run?sync=${sync}`, {
      method: "POST",
      body: JSON.stringify(body),
    }),
  listJobs: (caseId?: number | null) =>
    request<AnalysisJobItem[]>(caseId ? `/api/analysis/jobs?case_id=${caseId}` : "/api/analysis/jobs"),
  getJob: (jobId: number) => request<AnalysisJobItem>(`/api/analysis/jobs/${jobId}`),
  getCaseMl: (caseId: number) => request<any[]>(`/api/analysis/cases/${caseId}/ml`),
  getCaseStoryline: (caseId: number) => request<any>(`/api/analysis/cases/${caseId}/storyline`),

  listArtifacts: (params: Record<string, string | number | undefined>) => {
    const p = new URLSearchParams();
    Object.entries(params).forEach(([k, v]) => {
      if (v !== undefined && v !== "" && v !== "ALL") p.set(k, String(v));
    });
    return request<{ total: number; items: any[] }>(`/api/artifacts?${p.toString()}`);
  },

  listIocs: (type?: string, q?: string) => {
    const p = new URLSearchParams();
    if (type && type !== "ALL") p.set("indicator_type", type);
    if (q) p.set("q", q);
    return request<IocItem[]>(`/api/iocs?${p.toString()}`);
  },
  createIoc: (body: { indicator_type: string; value: string; source: string; confidence: string; description: string; tags: string[]; is_synthetic: boolean }) =>
    request<IocItem>("/api/iocs", { method: "POST", body: JSON.stringify(body) }),
  listIocMatches: (caseId?: number | null) =>
    request<any[]>(caseId ? `/api/iocs/matches?case_id=${caseId}` : "/api/iocs/matches"),

  listFindings: (params: Record<string, string | number | undefined>) => {
    const p = new URLSearchParams();
    Object.entries(params).forEach(([k, v]) => {
      if (v !== undefined && v !== "" && v !== "ALL") p.set(k, String(v));
    });
    return request<{ total: number; items: any[] }>(`/api/findings?${p.toString()}`);
  },
  getFindingDetail: (findingId: number) => request<any>(`/api/findings/${findingId}`),
  reviewFinding: (findingId: number, body: { review_status: string; reviewer: string; reason: string; context?: string; suggested_refinement?: string }) =>
    request<any>(`/api/findings/${findingId}/review`, { method: "POST", body: JSON.stringify(body) }),
  getFalsePositiveIntel: (caseId?: number | null) =>
    request<any>(caseId ? `/api/findings/false-positive-intelligence?case_id=${caseId}` : "/api/findings/false-positive-intelligence"),

  getTimeline: (params: Record<string, string | number | undefined>) => {
    const p = new URLSearchParams();
    Object.entries(params).forEach(([k, v]) => {
      if (v !== undefined && v !== "" && v !== "ALL") p.set(k, String(v));
    });
    return request<{ case_id: number; total: number; events: any[] }>(`/api/timeline?${p.toString()}`);
  },

  getRelationships: (caseId: number, nodeType?: string, q?: string) => {
    const p = new URLSearchParams({ case_id: String(caseId) });
    if (nodeType && nodeType !== "ALL") p.set("node_type", nodeType);
    if (q) p.set("q", q);
    return request<{ case_id: number; nodes: any[]; edges: any[] }>(`/api/relationships?${p.toString()}`);
  },

  queryCopilot: (body: { case_id: number; question: string; compare_evidence_a_id?: number; compare_evidence_b_id?: number }) =>
    request<any>("/api/copilot/query", { method: "POST", body: JSON.stringify(body) }),

  listRules: () => request<DetectionRuleItem[]>("/api/rules"),
  createRule: (body: any) => request<DetectionRuleItem>("/api/rules", { method: "POST", body: JSON.stringify(body) }),
  toggleRule: (ruleId: number) => request<DetectionRuleItem>(`/api/rules/${ruleId}/toggle`, { method: "POST" }),
  testRule: (caseId: number, ruleDefinition: Record<string, any>) =>
    request<any>("/api/rules/test", { method: "POST", body: JSON.stringify({ case_id: caseId, rule_definition: ruleDefinition }) }),

  listReports: (caseId?: number | null) =>
    request<ReportItem[]>(caseId ? `/api/reports?case_id=${caseId}` : "/api/reports"),
  privacyScan: (caseId: number) => request<any>(`/api/reports/cases/${caseId}/privacy-scan`),
  generateReport: (body: { case_id: number; format: "PDF" | "JSON" | "CSV"; examiner: string; title?: string; redact_sensitive: boolean; redaction_fields: string[] }) =>
    request<ReportItem>("/api/reports/generate", { method: "POST", body: JSON.stringify(body) }),

  search: (q: string, caseId?: number | null, category?: string) => {
    const p = new URLSearchParams({ q });
    if (caseId) p.set("case_id", String(caseId));
    if (category && category !== "ALL") p.set("category", category);
    return request<{ query: string; total: number; results: any[] }>(`/api/search?${p.toString()}`);
  },

  listAudit: (caseId?: number | null, action?: string) => {
    const p = new URLSearchParams();
    if (caseId) p.set("case_id", String(caseId));
    if (action && action !== "ALL") p.set("action", action);
    return request<{ integrity_disclosure: string; events: any[] }>(`/api/audit?${p.toString()}`);
  },
  getReplay: (caseId: number) => request<any>(`/api/audit/replay/${caseId}`),

  getSettings: () => request<any>("/api/settings"),
  updateScoringWeights: (body: any) =>
    request<any>("/api/settings/scoring-weights", { method: "PUT", body: JSON.stringify(body) }),
  resetScoringWeights: (examiner: string) =>
    request<any>(`/api/settings/scoring-weights/reset?examiner=${encodeURIComponent(examiner)}`, { method: "POST" }),
};
