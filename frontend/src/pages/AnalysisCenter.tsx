import React, { useCallback, useEffect, useState } from "react";
import { useNavigate } from "react-router-dom";
import { Brain, CheckCircle2, Cpu, Play, RefreshCw, ShieldAlert } from "lucide-react";
import { api } from "../api/client";
import { useWorkspace } from "../context/WorkspaceContext";
import { EmptyState } from "../components/EmptyState";
import type { AnalysisJobItem, EvidenceItem } from "../types";

export const AnalysisCenter: React.FC = () => {
  const navigate = useNavigate();
  const { activeCaseId, activeCase, examiner, refreshCases, refreshJobs, showToast } = useWorkspace();

  const [parsers, setParsers] = useState<any[]>([]);
  const [evidences, setEvidences] = useState<EvidenceItem[]>([]);
  const [jobs, setJobs] = useState<AnalysisJobItem[]>([]);
  const [mlRecords, setMlRecords] = useState<any[]>([]);
  const [selectedEvidenceId, setSelectedEvidenceId] = useState<string>("");
  const [runMl, setRunMl] = useState(true);
  const [running, setRunning] = useState(false);

  const loadAll = useCallback(async () => {
    try {
      const pList = await api.listParsers();
      setParsers(pList);
      if (activeCaseId) {
        const [evList, jList, mlList] = await Promise.all([
          api.listEvidence(activeCaseId),
          api.listJobs(activeCaseId),
          api.getCaseMl(activeCaseId),
        ]);
        setEvidences(evList);
        setJobs(jList);
        setMlRecords(mlList);
      } else {
        setEvidences([]);
        setJobs([]);
        setMlRecords([]);
      }
    } catch (err: any) {
      showToast(err.message, "error");
    }
  }, [activeCaseId, showToast]);

  useEffect(() => {
    loadAll();
  }, [loadAll]);

  const handleRunAnalysis = async () => {
    if (!activeCaseId) {
      showToast("Select an investigation in the top bar first.", "error");
      return;
    }
    setRunning(true);
    try {
      const job = await api.runAnalysis(
        activeCaseId,
        {
          evidence_id: selectedEvidenceId ? Number(selectedEvidenceId) : null,
          run_ml_anomaly: runMl,
          examiner,
        },
        true
      );
      await refreshCases();
      await refreshJobs();
      await loadAll();
      if (job.status === "FAILED") {
        showToast(`Analysis failed: ${job.error_message}`, "error");
      } else {
        showToast(
          `Analysis completed: ${job.artifacts_extracted} new artifacts, ${job.findings_generated} new findings.`,
          "success"
        );
      }
    } catch (err: any) {
      showToast(err.message, "error");
    } finally {
      setRunning(false);
    }
  };

  if (!activeCaseId) {
    return (
      <EmptyState
        icon={Cpu}
        title="Select an Investigation"
        description="Choose an active investigation from the top case selector to run modular forensic parsers, IOC detection, explainable scoring, and IsolationForest anomaly analysis."
      />
    );
  }

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-lg font-semibold text-[#172033]">Analysis Center</h1>
          <p className="text-xs text-[#64748B]">
            Modular forensic parser execution, deterministic IOC/rule scoring, and advisory Scikit-learn IsolationForest anomaly detection for{" "}
            <span className="font-mono font-semibold text-[#2563EB]">{activeCase?.case_code}</span>.
          </p>
        </div>
        <button
          type="button"
          onClick={() => navigate("/findings")}
          className="px-3 py-1.5 rounded bg-[#FFFFFF] hover:bg-[#F1F5F9] border border-[#2563EB]/40 text-[#2563EB] text-xs font-medium"
        >
          Inspect Findings &amp; Alerts →
        </button>
      </div>

      {/* Launch Analysis Panel */}
      <div className="tp-panel p-4 flex flex-wrap items-end justify-between gap-4">
        <div className="flex flex-wrap items-end gap-3 flex-1">
          <div className="min-w-[240px]">
            <label className="block text-xs text-[#64748B] mb-1">Evidence Scope</label>
            <select
              value={selectedEvidenceId}
              onChange={(e) => setSelectedEvidenceId(e.target.value)}
              className="tp-input w-full px-2.5 py-1.5 text-xs"
            >
              <option value="">All Imported Evidence ({evidences.length})</option>
              {evidences.map((ev) => (
                <option key={ev.id} value={ev.id}>
                  {ev.evidence_code} — {ev.filename}
                </option>
              ))}
            </select>
          </div>

          <label className="flex items-center gap-2 px-3 py-1.5 rounded bg-[#F8FAFC] border border-[#E2E8F0] text-xs text-[#172033] cursor-pointer">
            <input type="checkbox" checked={runMl} onChange={(e) => setRunMl(e.target.checked)} className="accent-[#2563EB]" />
            <span>Enable IsolationForest ML Anomaly Layer (Advisory)</span>
          </label>
        </div>

        <div className="flex items-center gap-2">
          <button
            type="button"
            disabled={running || evidences.length === 0}
            onClick={handleRunAnalysis}
            className="inline-flex items-center gap-1.5 px-4 py-2 rounded bg-[#2563EB] hover:bg-[#1D4ED8] disabled:opacity-50 text-white text-xs font-semibold"
          >
            <Play className="w-3.5 h-3.5" />
            {running ? "Executing Pipeline..." : "Start Forensic Analysis"}
          </button>
          <button
            type="button"
            onClick={loadAll}
            className="p-2 rounded bg-[#FFFFFF] border border-[#E2E8F0] text-[#64748B] hover:text-[#172033] hover:bg-[#F1F5F9]"
            title="Refresh Jobs"
          >
            <RefreshCw className="w-4 h-4" />
          </button>
        </div>
      </div>

      {/* Job History + Parser Registry */}
      <div className="grid grid-cols-1 xl:grid-cols-2 gap-4">
        <div className="tp-panel p-4 space-y-3">
          <h2 className="text-xs font-semibold uppercase tracking-wider text-[#64748B]">
            Analysis Jobs &amp; Progress
          </h2>
          {jobs.length === 0 ? (
            <div className="text-xs text-[#64748B] py-4">No analysis jobs executed yet for this investigation.</div>
          ) : (
            <div className="space-y-2.5 max-h-80 overflow-y-auto">
              {jobs.map((j) => (
                <div key={j.id} className="p-3 rounded bg-[#F8FAFC] border border-[#E2E8F0] text-xs space-y-1.5">
                  <div className="flex items-center justify-between">
                    <span className="font-mono text-[#2563EB] font-semibold">{j.job_code}</span>
                    <span
                      className={`font-mono text-[11px] font-semibold ${
                        j.status === "COMPLETED"
                          ? "text-[#16A34A]"
                          : j.status === "FAILED"
                          ? "text-[#DC2626]"
                          : "text-[#D97706]"
                      }`}
                    >
                      {j.status} · {j.progress_pct}%
                    </span>
                  </div>
                  <div className="w-full h-1.5 rounded bg-[#E2E8F0] overflow-hidden">
                    <div
                      className={`h-full ${j.status === "FAILED" ? "bg-[#DC2626]" : "bg-[#16A34A]"}`}
                      style={{ width: `${j.progress_pct}%` }}
                    />
                  </div>
                  <div className="flex justify-between text-[11px] text-[#64748B]">
                    <span>Stage: {j.current_stage}</span>
                    <span className="font-mono">
                      +{j.artifacts_extracted} artifacts · +{j.findings_generated} findings
                    </span>
                  </div>
                  {j.error_message && (
                    <div className="p-2 rounded bg-[#FEF2F2] border border-[#FECACA] text-[#DC2626] text-[11px]">
                      {j.error_message}
                    </div>
                  )}
                </div>
              ))}
            </div>
          )}
        </div>

        <div className="tp-panel p-4 space-y-3">
          <h2 className="text-xs font-semibold uppercase tracking-wider text-[#64748B]">
            Modular Forensic Parser Registry
          </h2>
          <div className="space-y-2 max-h-80 overflow-y-auto">
            {parsers.map((p) => (
              <div key={p.parser_id} className="p-3 rounded bg-[#F8FAFC] border border-[#E2E8F0] text-xs">
                <div className="flex items-center justify-between">
                  <span className="font-semibold text-[#172033]">{p.name}</span>
                  <span className="font-mono text-[11px] text-[#0891B2] font-medium">
                    {p.parser_id} v{p.version}
                  </span>
                </div>
                <p className="text-[11px] text-[#64748B] mt-1">{p.description}</p>
                <div className="mt-1.5 flex flex-wrap gap-1">
                  {(p.supported_extensions || []).map((ext: string) => (
                    <span key={ext} className="px-1.5 py-0.5 rounded bg-[#FFFFFF] border border-[#E2E8F0] font-mono text-[10px] text-[#2563EB]">
                      {ext}
                    </span>
                  ))}
                </div>
              </div>
            ))}
          </div>
        </div>
      </div>

      {/* Separate AI/ML Intelligence Layer Panel */}
      <div className="tp-panel p-4 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#E2E8F0] pb-2">
          <div className="flex items-center gap-2">
            <Brain className="w-4 h-4 text-[#0891B2]" />
            <h2 className="text-xs font-semibold uppercase tracking-wider text-[#172033]">
              AI/ML Statistical Anomaly Layer (Strictly Separated from Deterministic Rules)
            </h2>
          </div>
          <span className="px-2 py-0.5 rounded bg-[#FFFBEB] border border-[#FDE68A] text-[#D97706] text-[10px] font-mono font-medium">
            ADVISORY RANKING ONLY — NOT A MALICIOUSNESS VERDICT
          </span>
        </div>

        {mlRecords.length === 0 ? (
          <div className="text-xs text-[#64748B] py-3">
            No ML anomaly execution recorded yet. Enable IsolationForest when running analysis.
          </div>
        ) : (
          mlRecords.slice(0, 1).map((ml) => (
            <div key={ml.id} className="space-y-3 text-xs">
              <div className="grid grid-cols-2 md:grid-cols-4 gap-3">
                <div className="p-2.5 rounded bg-[#F8FAFC] border border-[#E2E8F0]">
                  <div className="text-[10px] text-[#64748B]">Model</div>
                  <div className="font-semibold text-[#172033]">{ml.model_name}</div>
                </div>
                <div className="p-2.5 rounded bg-[#F8FAFC] border border-[#E2E8F0]">
                  <div className="text-[10px] text-[#64748B]">Samples Evaluated</div>
                  <div className="font-mono text-base font-bold text-[#172033]">{ml.samples_evaluated}</div>
                </div>
                <div className="p-2.5 rounded bg-[#F8FAFC] border border-[#E2E8F0]">
                  <div className="text-[10px] text-[#64748B]">Outliers Flagged</div>
                  <div className="font-mono text-base font-bold text-[#D97706]">{ml.anomalies_flagged}</div>
                </div>
                <div className="p-2.5 rounded bg-[#F8FAFC] border border-[#E2E8F0]">
                  <div className="text-[10px] text-[#64748B]">Decision Threshold</div>
                  <div className="font-mono text-base font-bold text-[#172033]">{ml.threshold}</div>
                </div>
              </div>

              <div className="p-2.5 rounded bg-[#F8FAFC] border border-[#E2E8F0] text-[11px] text-[#64748B]">
                <strong className="text-[#172033]">Input Features:</strong> {(ml.input_features || []).join(", ")}
                <div className="mt-1">
                  <ShieldAlert className="w-3.5 h-3.5 text-[#D97706] inline mr-1" />
                  <strong className="text-[#172033]">Model Limitations:</strong> {ml.limitations}
                </div>
              </div>

              <div className="overflow-x-auto">
                <table className="w-full text-xs">
                  <thead className="bg-[#F8FAFC] text-left text-[#64748B] border-b border-[#E2E8F0]">
                    <tr>
                      <th className="p-2">Artifact</th>
                      <th className="p-2">Observed Value</th>
                      <th className="p-2">Anomaly Score</th>
                      <th className="p-2">Advisory Explanation</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#E2E8F0]">
                    {(ml.results_summary || []).map((r: any) => (
                      <tr key={r.artifact_code} className="hover:bg-[#F1F5F9]">
                        <td className="p-2 font-mono text-[#2563EB] font-medium">{r.artifact_code}</td>
                        <td className="p-2 font-mono text-[11px] text-[#172033] max-w-xs truncate">{r.value}</td>
                        <td className="p-2 font-mono text-[#D97706] font-semibold">{r.anomaly_score}</td>
                        <td className="p-2 text-[11px] text-[#64748B]">{r.explanation}</td>
                      </tr>
                    ))}
                    {(ml.results_summary || []).length === 0 && (
                      <tr>
                        <td colSpan={4} className="p-3 text-center text-[#64748B]">
                          <CheckCircle2 className="w-4 h-4 inline mr-1 text-[#16A34A]" />
                          No statistical outliers flagged above threshold.
                        </td>
                      </tr>
                    )}
                  </tbody>
                </table>
              </div>
            </div>
          ))
        )}
      </div>
    </div>
  );
};
