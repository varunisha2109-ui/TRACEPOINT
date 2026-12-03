import React, { useCallback, useEffect, useState } from "react";
import { useNavigate } from "react-router-dom";
import {
  CheckCircle2,
  Cpu,
  Dna,
  FileWarning,
  HardDrive,
  Lock,
  RefreshCw,
  ShieldCheck,
  Upload,
} from "lucide-react";
import { api } from "../api/client";
import { useWorkspace } from "../context/WorkspaceContext";
import { DemoBadge, IntegrityBadge } from "../components/Badge";
import { EmptyState } from "../components/EmptyState";
import type { EvidenceItem } from "../types";

export const EvidenceManager: React.FC = () => {
  const navigate = useNavigate();
  const { cases, activeCaseId, setActiveCaseId, examiner, refreshCases, openInspector, showToast } = useWorkspace();

  const [evidences, setEvidences] = useState<EvidenceItem[]>([]);
  const [formatsInfo, setFormatsInfo] = useState<any>(null);
  const [selectedEv, setSelectedEv] = useState<EvidenceItem | null>(null);
  const [verifyResult, setVerifyResult] = useState<any>(null);

  const [targetCaseId, setTargetCaseId] = useState<number | "">(activeCaseId ?? "");
  const [sourceDesc, setSourceDesc] = useState("Authorized Endpoint Triage Acquisition");
  const [file, setFile] = useState<File | null>(null);
  const [uploading, setUploading] = useState(false);
  const [uploadPct, setUploadPct] = useState(0);
  const [uploadError, setUploadError] = useState<string | null>(null);

  useEffect(() => {
    if (activeCaseId) setTargetCaseId(activeCaseId);
  }, [activeCaseId]);

  const loadEvidence = useCallback(async () => {
    try {
      const [list, fmt] = await Promise.all([
        api.listEvidence(activeCaseId),
        api.supportedFormats(),
      ]);
      setEvidences(list);
      setFormatsInfo(fmt);
      setSelectedEv((prev) => (prev && list.find((x) => x.id === prev.id)) || list[0] || null);
    } catch (err: any) {
      showToast(err.message, "error");
    }
  }, [activeCaseId, showToast]);

  useEffect(() => {
    loadEvidence();
  }, [loadEvidence]);

  const handleImport = async (e: React.FormEvent) => {
    e.preventDefault();
    setUploadError(null);
    if (!targetCaseId) {
      setUploadError("Step 1: Select a target investigation before importing evidence.");
      return;
    }
    if (!file) {
      setUploadError("Step 2: Choose an authorized evidence file to import.");
      return;
    }
    setUploading(true);
    setUploadPct(0);
    try {
      const imported = await api.importEvidence(
        Number(targetCaseId),
        sourceDesc.trim() || "Authorized Acquisition",
        examiner,
        file,
        (pct) => setUploadPct(pct)
      );
      setFile(null);
      setActiveCaseId(Number(targetCaseId));
      await refreshCases();
      await loadEvidence();
      setSelectedEv(imported);
      showToast(`Preserved ${imported.evidence_code} (SHA-256 verified & locked read-only).`, "success");
    } catch (err: any) {
      setUploadError(err.message || "Evidence validation failed.");
      showToast(err.message, "error");
    } finally {
      setUploading(false);
      setUploadPct(0);
    }
  };

  const handleVerify = async (ev: EvidenceItem) => {
    try {
      const res = await api.verifyEvidence(ev.id, examiner);
      setVerifyResult(res);
      await loadEvidence();
      showToast(res.message, res.integrity_status === "VERIFIED" ? "success" : "error");
    } catch (err: any) {
      showToast(err.message, "error");
    }
  };

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-lg font-semibold text-[#172033]">Evidence Manager &amp; Integrity Guardian</h1>
          <p className="text-xs text-[#64748B]">
            Acquire authorized evidence, compute SHA-256 digests, lock originals read-only (0o444), and verify working copies.
          </p>
        </div>
        <button
          type="button"
          onClick={() => navigate("/analysis")}
          className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded bg-[#FFFFFF] hover:bg-[#F1F5F9] border border-[#2563EB]/40 text-[#2563EB] text-xs font-medium"
        >
          <Cpu className="w-3.5 h-3.5" />
          Proceed to Analysis Center →
        </button>
      </div>

      {/* Acquisition Workflow Form + Supported Formats */}
      <div className="grid grid-cols-1 xl:grid-cols-3 gap-4">
        <form onSubmit={handleImport} className="tp-panel p-4 xl:col-span-2 space-y-3">
          <div className="flex items-center justify-between border-b border-[#E2E8F0] pb-2">
            <h2 className="text-xs font-semibold uppercase tracking-wider text-[#2563EB]">
              8-Step Authorized Evidence Acquisition Workflow
            </h2>
            <span className="inline-flex items-center gap-1 text-[11px] font-mono text-[#16A34A] font-medium">
              <Lock className="w-3 h-3" /> Read-Only Vault Preserved
            </span>
          </div>

          {uploadError && (
            <div className="p-2.5 rounded bg-[#FEF2F2] border border-[#FECACA] text-xs text-[#DC2626] flex items-start gap-2">
              <FileWarning className="w-4 h-4 shrink-0 mt-0.5" />
              <span>{uploadError}</span>
            </div>
          )}

          <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
            <div>
              <label className="block text-xs text-[#64748B] mb-1">1. Target Investigation *</label>
              <select
                value={targetCaseId}
                onChange={(e) => setTargetCaseId(e.target.value ? Number(e.target.value) : "")}
                className="tp-input w-full px-2.5 py-1.5 text-xs"
              >
                <option value="">Select Investigation...</option>
                {cases.map((c) => (
                  <option key={c.id} value={c.id}>
                    {c.case_code} — {c.title}
                  </option>
                ))}
              </select>
            </div>
            <div>
              <label className="block text-xs text-[#64748B] mb-1">2. Original Evidence Source *</label>
              <input
                required
                value={sourceDesc}
                onChange={(e) => setSourceDesc(e.target.value)}
                className="tp-input w-full px-2.5 py-1.5 text-xs"
                placeholder="e.g., WS-04 /var/log/auth.log"
              />
            </div>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-3 gap-3 items-end">
            <div className="md:col-span-2">
              <label className="block text-xs text-[#64748B] mb-1">
                3. Select Authorized Evidence File (Max {formatsInfo?.max_upload_mb || 100} MB) *
              </label>
              <input
                type="file"
                onChange={(e) => setFile(e.target.files?.[0] || null)}
                className="tp-input w-full px-2.5 py-1.5 text-xs file:mr-3 file:px-2.5 file:py-1 file:rounded file:border file:border-[#E2E8F0] file:bg-[#F8FAFC] file:text-[#2563EB] file:text-xs file:font-medium"
              />
            </div>
            <button
              type="submit"
              disabled={uploading}
              className="inline-flex items-center justify-center gap-1.5 px-4 py-2 rounded bg-[#2563EB] hover:bg-[#1D4ED8] disabled:opacity-50 text-white text-xs font-semibold"
            >
              <Upload className="w-3.5 h-3.5" />
              {uploading ? `Uploading (${uploadPct}%)...` : "Import & Hash SHA-256"}
            </button>
          </div>

          {uploading && (
            <div className="space-y-1">
              <div className="flex justify-between text-[11px] font-mono text-[#64748B]">
                <span>Uploading &amp; computing SHA-256...</span>
                <span>{uploadPct}%</span>
              </div>
              <div className="w-full h-1.5 rounded bg-[#E2E8F0] overflow-hidden">
                <div className="h-full bg-[#2563EB] transition-all" style={{ width: `${uploadPct}%` }} />
              </div>
            </div>
          )}

          <div className="grid grid-cols-2 sm:grid-cols-4 gap-2 pt-1 text-[10px] font-mono text-[#64748B]">
            <div className="p-2 rounded bg-[#F8FAFC] border border-[#E2E8F0]">STEP 1-3: Validate type/size</div>
            <div className="p-2 rounded bg-[#F8FAFC] border border-[#E2E8F0]">STEP 4-5: Record SHA-256</div>
            <div className="p-2 rounded bg-[#F8FAFC] border border-[#E2E8F0]">STEP 6: chmod 0444 original</div>
            <div className="p-2 rounded bg-[#F8FAFC] border border-[#E2E8F0]">STEP 7-8: Verified working copy</div>
          </div>
        </form>

        {/* Honest Supported Formats Matrix */}
        <div className="tp-panel p-4 space-y-2">
          <h2 className="text-xs font-semibold uppercase tracking-wider text-[#64748B]">
            Documented Supported Formats
          </h2>
          <div className="space-y-1.5 max-h-48 overflow-y-auto text-[11px]">
            {(formatsInfo?.formats || []).map((f: any) => (
              <div key={f.extension} className="flex items-start gap-2 py-1 border-b border-[#E2E8F0]">
                <span className="font-mono font-semibold text-[#0891B2] shrink-0">{f.extension}</span>
                <span className="text-[#64748B]">{f.description}</span>
              </div>
            ))}
          </div>
          <div className="text-[10px] text-[#D97706] pt-1 font-medium">
            Unsupported binaries/executables (.exe, .dll, .ps1, .sh) and unsafe archives are strictly rejected.
          </div>
        </div>
      </div>

      {/* Evidence Inventory + Integrity Guardian / Evidence DNA */}
      {evidences.length === 0 ? (
        <EmptyState
          icon={HardDrive}
          title="No Evidence Items in Current Scope"
          description="Select an investigation and import a supported forensic log, CSV, JSON, EVTX export, registry export, ZIP package, or RAW triage image."
        />
      ) : (
        <div className="grid grid-cols-1 xl:grid-cols-3 gap-4">
          <div className="xl:col-span-2 tp-panel overflow-x-auto">
            <table className="w-full text-xs">
              <thead className="bg-[#F8FAFC] border-b border-[#E2E8F0] text-left text-[#64748B]">
                <tr>
                  <th className="p-3">Evidence ID</th>
                  <th className="p-3">File &amp; Source</th>
                  <th className="p-3">SHA-256 Digest</th>
                  <th className="p-3">Integrity</th>
                  <th className="p-3">Status</th>
                  <th className="p-3 text-right">Verify</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#E2E8F0]">
                {evidences.map((ev) => (
                  <tr
                    key={ev.id}
                    onClick={() => {
                      setSelectedEv(ev);
                      setVerifyResult(null);
                    }}
                    className={`cursor-pointer ${
                      selectedEv?.id === ev.id ? "bg-[#EFF6FF]" : "hover:bg-[#F1F5F9]"
                    }`}
                  >
                    <td className="p-3 font-mono text-[#2563EB] font-medium align-top">
                      <div>{ev.evidence_code}</div>
                      {ev.is_demo && <div className="mt-1"><DemoBadge /></div>}
                    </td>
                    <td className="p-3 align-top">
                      <div className="font-medium text-[#172033]">{ev.filename}</div>
                      <div className="text-[11px] text-[#64748B]">
                        {ev.file_type} · {ev.file_size.toLocaleString()} bytes · {ev.source}
                      </div>
                    </td>
                    <td className="p-3 font-mono text-[11px] text-[#64748B] align-top">
                      <div title={ev.sha256_import}>{ev.sha256_import.slice(0, 20)}...</div>
                      <div className="text-[10px] text-[#0891B2]">
                        Parsers: {(ev.parser_compatibility || []).join(", ") || "Pending"}
                      </div>
                    </td>
                    <td className="p-3 align-top"><IntegrityBadge status={ev.integrity_status} /></td>
                    <td className="p-3 align-top">
                      <span className="font-mono text-[11px] text-[#172033]">{ev.processing_status}</span>
                      {ev.error_details && (
                        <div className="text-[10px] text-[#DC2626] max-w-[160px] truncate" title={ev.error_details}>
                          {ev.error_details}
                        </div>
                      )}
                    </td>
                    <td className="p-3 text-right align-top" onClick={(e) => e.stopPropagation()}>
                      <button
                        type="button"
                        onClick={() => handleVerify(ev)}
                        className="inline-flex items-center gap-1 px-2 py-1 rounded bg-[#FFFFFF] hover:bg-[#F1F5F9] border border-[#16A34A]/40 text-[#16A34A] text-[11px] font-medium"
                      >
                        <RefreshCw className="w-3 h-3" /> Verify
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          {/* Evidence Integrity Guardian & Evidence DNA Panel */}
          <div className="tp-panel p-4 space-y-3">
            {selectedEv ? (
              <>
                <div className="flex items-center justify-between border-b border-[#E2E8F0] pb-2">
                  <div className="flex items-center gap-2">
                    <Dna className="w-4 h-4 text-[#0891B2]" />
                    <h2 className="text-xs font-semibold uppercase tracking-wider text-[#172033]">Evidence DNA &amp; Integrity</h2>
                  </div>
                  <button
                    type="button"
                    onClick={() => openInspector({ type: "evidence", title: selectedEv.evidence_code, id: selectedEv.id, data: selectedEv })}
                    className="text-[11px] text-[#2563EB] hover:underline font-medium"
                  >
                    Raw JSON
                  </button>
                </div>

                {verifyResult && (
                  <div className={`p-2.5 rounded border text-xs ${verifyResult.original_unchanged ? "bg-[#F0FDF4] border-[#BBF7D0] text-[#16A34A]" : "bg-[#FEF2F2] border-[#FECACA] text-[#DC2626]"}`}>
                    <div className="font-semibold flex items-center gap-1.5">
                      <CheckCircle2 className="w-3.5 h-3.5" />
                      {verifyResult.integrity_status}
                    </div>
                    <div className="text-[11px] mt-0.5 text-[#172033]">{verifyResult.message}</div>
                  </div>
                )}

                <div className="space-y-2 text-xs">
                  <div className="p-2.5 rounded bg-[#F8FAFC] border border-[#E2E8F0] space-y-1">
                    <div className="text-[10px] text-[#64748B] uppercase">DNA Identifier</div>
                    <div className="font-mono font-medium text-[#0891B2]">{selectedEv.evidence_dna?.dna_id || "N/A"}</div>
                  </div>
                  <div className="p-2.5 rounded bg-[#F8FAFC] border border-[#E2E8F0] space-y-1">
                    <div className="text-[10px] text-[#64748B] uppercase">SHA-256 (Original Vault — Read-Only)</div>
                    <div className="font-mono text-[11px] break-all text-[#172033]">{selectedEv.sha256_import}</div>
                  </div>
                  <div className="p-2.5 rounded bg-[#F8FAFC] border border-[#E2E8F0] space-y-1">
                    <div className="text-[10px] text-[#64748B] uppercase">SHA-256 (Working Copy)</div>
                    <div className="font-mono text-[11px] break-all text-[#172033]">{selectedEv.sha256_working}</div>
                  </div>
                  <div className="grid grid-cols-2 gap-2 text-[11px]">
                    <div className="p-2 rounded bg-[#F8FAFC] border border-[#E2E8F0]">
                      <div className="text-[#64748B]">Examiner</div>
                      <div className="font-mono text-[#172033]">{selectedEv.examiner}</div>
                    </div>
                    <div className="p-2 rounded bg-[#F8FAFC] border border-[#E2E8F0]">
                      <div className="text-[#64748B]">Imported</div>
                      <div className="font-mono text-[#172033]">{new Date(selectedEv.imported_at).toLocaleString()}</div>
                    </div>
                  </div>
                  <div className="p-2.5 rounded bg-[#F8FAFC] border border-[#E2E8F0] text-[11px] text-[#64748B] leading-relaxed">
                    <ShieldCheck className="w-3.5 h-3.5 text-[#2563EB] inline mr-1" />
                    A SHA-256 hash proves byte-level identity at the time measured; it does not prove external authenticity or establish maliciousness. Original evidence is never altered.
                  </div>
                </div>
              </>
            ) : null}
          </div>
        </div>
      )}
    </div>
  );
};
