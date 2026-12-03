import React, { useCallback, useEffect, useState } from "react";
import { Download, EyeOff, FileText, GitCompare, ShieldCheck } from "lucide-react";
import { api } from "../api/client";
import { useWorkspace } from "../context/WorkspaceContext";
import { EmptyState } from "../components/EmptyState";
import type { ReportItem } from "../types";

export const ReportStudio: React.FC = () => {
  const { cases, activeCaseId, activeCase, examiner, showToast } = useWorkspace();

  const [reports, setReports] = useState<ReportItem[]>([]);
  const [privacyScan, setPrivacyScan] = useState<any>(null);
  const [redactSensitive, setRedactSensitive] = useState(false);
  const [selectedRedactions, setSelectedRedactions] = useState<string[]>(["email", "ipv4"]);
  const [generating, setGenerating] = useState<string | null>(null);

  // Investigation Comparison state
  const [compareA, setCompareA] = useState<string>("");
  const [compareB, setCompareB] = useState<string>("");
  const [compareResult, setCompareResult] = useState<any>(null);

  const loadData = useCallback(async () => {
    try {
      const rList = await api.listReports(activeCaseId);
      setReports(rList);
      if (activeCaseId) {
        const ps = await api.privacyScan(activeCaseId);
        setPrivacyScan(ps);
      } else {
        setPrivacyScan(null);
      }
    } catch (err: any) {
      showToast(err.message, "error");
    }
  }, [activeCaseId, showToast]);

  useEffect(() => {
    loadData();
  }, [loadData]);

  const handleGenerate = async (format: "PDF" | "JSON" | "CSV") => {
    if (!activeCaseId) {
      showToast("Select an investigation in the top bar first.", "error");
      return;
    }
    setGenerating(format);
    try {
      const rpt = await api.generateReport({
        case_id: activeCaseId,
        format,
        examiner,
        redact_sensitive: redactSensitive,
        redaction_fields: redactSensitive ? selectedRedactions : [],
      });
      await loadData();
      showToast(`Generated ${format} report ${rpt.report_code}`, "success");
    } catch (err: any) {
      showToast(err.message, "error");
    } finally {
      setGenerating(null);
    }
  };

  const toggleRedactionField = (key: string) => {
    setSelectedRedactions((prev) =>
      prev.includes(key) ? prev.filter((k) => k !== key) : [...prev, key]
    );
  };

  const handleCompareCases = async () => {
    if (!compareA || !compareB || compareA === compareB) {
      showToast("Select two distinct investigations to compare.", "error");
      return;
    }
    try {
      const res = await api.compareCases(Number(compareA), Number(compareB));
      setCompareResult(res);
    } catch (err: any) {
      showToast(err.message, "error");
    }
  };

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-lg font-semibold">Forensic Report Studio &amp; Privacy Shield</h1>
          <p className="text-xs text-[#64748B]">
            Generate reproducible PDF, JSON, and CSV reports from persisted case records, apply Privacy Shield redactions, and compare investigations.
          </p>
        </div>
      </div>

      {!activeCaseId ? (
        <EmptyState
          icon={FileText}
          title="Select an Investigation"
          description="Select an investigation from the top Case Selector to generate forensic PDF, JSON, or CSV reports."
        />
      ) : (
        <div className="grid grid-cols-1 xl:grid-cols-3 gap-4">
          {/* Export Controls */}
          <div className="tp-panel p-4 xl:col-span-2 space-y-4">
            <div className="flex items-center justify-between border-b border-[#E2E8F0] pb-2">
              <div>
                <div className="text-xs font-semibold uppercase tracking-wider text-[#2563EB]">
                  Export Investigation Report — {activeCase?.case_code}
                </div>
                <div className="text-[11px] text-[#64748B] mt-0.5">
                  Includes cover page, SHA-256 hashes, parser/rule versions, scoring breakdown, timeline snapshot, audit trail, and limitations.
                </div>
              </div>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
              {(["PDF", "JSON", "CSV"] as const).map((fmt) => (
                <div key={fmt} className="p-3 rounded bg-[#F8FAFC] border border-[#E2E8F0] flex flex-col justify-between gap-3">
                  <div>
                    <div className="font-mono text-sm font-bold text-[#172033]">{fmt} Report</div>
                    <div className="text-[11px] text-[#64748B] mt-1">
                      {fmt === "PDF" && "Multi-section ReportLab court/triage report with cover, inventory, findings & audit history."}
                      {fmt === "JSON" && "Structured case, evidence, artifacts, findings, scores, timestamps & provenance."}
                      {fmt === "CSV" && "Flat findings table with source references, hashes & score explanations."}
                    </div>
                  </div>
                  <button
                    type="button"
                    disabled={generating !== null}
                    onClick={() => handleGenerate(fmt)}
                    className="w-full py-1.5 rounded bg-[#2563EB] hover:bg-[#2563EB]/90 disabled:opacity-50 text-white text-xs font-semibold"
                  >
                    {generating === fmt ? `Generating ${fmt}...` : `Generate ${fmt}`}
                  </button>
                </div>
              ))}
            </div>

            {/* Generated Reports History */}
            <div className="space-y-2 pt-2">
              <div className="text-xs font-semibold text-[#64748B]">Generated Reports ({reports.length})</div>
              {reports.length === 0 ? (
                <div className="text-xs text-[#64748B] py-3">No reports generated for this case yet.</div>
              ) : (
                <div className="overflow-x-auto">
                  <table className="w-full text-xs">
                    <thead className="bg-[#F8FAFC] border-b border-[#E2E8F0] text-left text-[#64748B]">
                      <tr>
                        <th className="p-2.5">Report ID</th>
                        <th className="p-2.5">Format</th>
                        <th className="p-2.5">Privacy</th>
                        <th className="p-2.5">SHA-256</th>
                        <th className="p-2.5 text-right">Download</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-[#E2E8F0]/60">
                      {reports.map((r) => (
                        <tr key={r.id}>
                          <td className="p-2.5 font-mono text-[#2563EB]">{r.report_code}</td>
                          <td className="p-2.5 font-mono">{r.format}</td>
                          <td className="p-2.5">
                            {r.redacted ? (
                              <span className="px-1.5 py-0.5 rounded bg-[#D97706]/15 text-[#D97706] text-[10px] font-mono">
                                REDACTED ({(r.redaction_rules || []).join(",")})
                              </span>
                            ) : (
                              <span className="text-[11px] text-[#64748B]">Unredacted</span>
                            )}
                          </td>
                          <td className="p-2.5 font-mono text-[11px] text-[#64748B]">{r.sha256.slice(0, 16)}...</td>
                          <td className="p-2.5 text-right">
                            <a
                              href={`/api/reports/${r.id}/download`}
                              download
                              className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-[#F8FAFC] hover:bg-[#EFF6FF] border border-[#0891B2]/50 text-[#0891B2] text-[11px]"
                            >
                              <Download className="w-3 h-3" /> Download
                            </a>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </div>
          </div>

          {/* Privacy Shield Panel */}
          <div className="tp-panel p-4 space-y-3">
            <div className="flex items-center gap-2 border-b border-[#E2E8F0] pb-2">
              <EyeOff className="w-4 h-4 text-[#D97706]" />
              <h2 className="text-xs font-semibold uppercase tracking-wider">Privacy Shield Controls</h2>
            </div>

            <label className="flex items-center gap-2 p-2.5 rounded bg-[#F8FAFC] border border-[#E2E8F0] text-xs cursor-pointer">
              <input
                type="checkbox"
                checked={redactSensitive}
                onChange={(e) => setRedactSensitive(e.target.checked)}
                className="accent-[#D97706]"
              />
              <span>Export Redacted Copy (Preserves Original)</span>
            </label>

            <div className="space-y-1.5 text-xs">
              <div className="text-[11px] text-[#64748B]">Detected Sensitive Fields in Case Text:</div>
              {(privacyScan?.available_redaction_keys || ["email", "ipv4", "username_field", "token_secret"]).map((k: string) => {
                const count = (privacyScan?.detected_sensitive_fields?.[k] || []).length;
                return (
                  <label key={k} className="flex items-center justify-between p-2 rounded bg-[#F8FAFC] border border-[#E2E8F0] cursor-pointer">
                    <span className="flex items-center gap-2 font-mono text-[11px]">
                      <input
                        type="checkbox"
                        checked={selectedRedactions.includes(k)}
                        onChange={() => toggleRedactionField(k)}
                        className="accent-[#2563EB]"
                      />
                      {k}
                    </span>
                    <span className="font-mono text-[10px] text-[#64748B]">{count} detected</span>
                  </label>
                );
              })}
            </div>

            <div className="p-2.5 rounded bg-[#F8FAFC] border border-[#E2E8F0] text-[11px] text-[#64748B]">
              <ShieldCheck className="w-3.5 h-3.5 text-[#0891B2] inline mr-1" />
              Privacy Shield masks only generated report outputs. Original vault evidence and database records are never altered.
            </div>
          </div>
        </div>
      )}

      {/* Investigation Comparison Module */}
      <div className="tp-panel p-4 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#E2E8F0] pb-2">
          <div className="flex items-center gap-2">
            <GitCompare className="w-4 h-4 text-[#2563EB]" />
            <h2 className="text-xs font-semibold uppercase tracking-wider">Investigation Comparison</h2>
          </div>
          <div className="flex flex-wrap items-center gap-2 text-xs">
            <select value={compareA} onChange={(e) => setCompareA(e.target.value)} className="tp-input px-2.5 py-1 text-xs">
              <option value="">Select Case A...</option>
              {cases.map((c) => (
                <option key={c.id} value={c.id}>{c.case_code} — {c.title.slice(0, 28)}</option>
              ))}
            </select>
            <span className="text-[#64748B]">vs</span>
            <select value={compareB} onChange={(e) => setCompareB(e.target.value)} className="tp-input px-2.5 py-1 text-xs">
              <option value="">Select Case B...</option>
              {cases.map((c) => (
                <option key={c.id} value={c.id}>{c.case_code} — {c.title.slice(0, 28)}</option>
              ))}
            </select>
            <button
              type="button"
              onClick={handleCompareCases}
              className="px-3 py-1 rounded bg-[#2563EB] text-white font-semibold"
            >
              Compare Cases
            </button>
          </div>
        </div>

        {compareResult ? (
          <div className="grid grid-cols-1 md:grid-cols-3 gap-3 text-xs">
            <div className="p-3 rounded bg-[#F8FAFC] border border-[#E2E8F0]">
              <div className="text-[#64748B] text-[11px]">Shared IP Addresses ({compareResult.shared_ips.length})</div>
              <div className="font-mono text-[#172033] mt-1">{compareResult.shared_ips.join(", ") || "None"}</div>
            </div>
            <div className="p-3 rounded bg-[#F8FAFC] border border-[#E2E8F0]">
              <div className="text-[#64748B] text-[11px]">Shared Domains ({compareResult.shared_domains.length})</div>
              <div className="font-mono text-[#172033] mt-1">{compareResult.shared_domains.join(", ") || "None"}</div>
            </div>
            <div className="p-3 rounded bg-[#F8FAFC] border border-[#E2E8F0]">
              <div className="text-[#64748B] text-[11px]">Matching File Hashes ({compareResult.matching_hashes.length})</div>
              <div className="font-mono text-[#172033] mt-1">{compareResult.matching_hashes.join(", ") || "None"}</div>
            </div>
          </div>
        ) : (
          <div className="text-xs text-[#64748B]">
            Select two investigations above to compare shared IPs, domains, matching hashes, unique artifacts, and timeline bounds.
          </div>
        )}
      </div>
    </div>
  );
};
