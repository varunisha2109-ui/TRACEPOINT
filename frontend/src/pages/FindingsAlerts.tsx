import React, { useCallback, useEffect, useMemo, useState } from "react";
import {
  createColumnHelper,
  flexRender,
  getCoreRowModel,
  getSortedRowModel,
  SortingState,
  useReactTable,
} from "@tanstack/react-table";
import {
  AlertTriangle,
  ArrowUpDown,
  CheckCircle2,
  MessageSquare,
  Search,
  ShieldCheck,
  SlidersHorizontal,
} from "lucide-react";
import { api } from "../api/client";
import { useWorkspace } from "../context/WorkspaceContext";
import { DemoBadge, ReviewStatusBadge, SeverityBadge } from "../components/Badge";
import { EmptyState } from "../components/EmptyState";
import type { FindingItem } from "../types";

const col = createColumnHelper<FindingItem>();

export const FindingsAlerts: React.FC = () => {
  const { activeCaseId, examiner, showToast } = useWorkspace();

  const [tab, setTab] = useState<"findings" | "fp_intel">("findings");
  const [items, setItems] = useState<FindingItem[]>([]);
  const [total, setTotal] = useState(0);
  const [severity, setSeverity] = useState("ALL");
  const [reviewStatus, setReviewStatus] = useState("ALL");
  const [category, setCategory] = useState("ALL");
  const [q, setQ] = useState("");
  const [sorting, setSorting] = useState<SortingState>([]);
  const [offset, setOffset] = useState(0);
  const limit = 50;

  const [selectedId, setSelectedId] = useState<number | null>(null);
  const [detail, setDetail] = useState<any>(null);
  const [fpIntel, setFpIntel] = useState<any>(null);

  // Review form state
  const [newStatus, setNewStatus] = useState<string>("Confirmed");
  const [reason, setReason] = useState("");
  const [contextNote, setContextNote] = useState("");
  const [ruleRefinement, setRuleRefinement] = useState("");
  const [savingReview, setSavingReview] = useState(false);

  const loadFindings = useCallback(async () => {
    try {
      const [res, fp] = await Promise.all([
        api.listFindings({
          case_id: activeCaseId ?? undefined,
          severity,
          review_status: reviewStatus,
          category,
          q: q.trim() || undefined,
          limit,
          offset,
        }),
        api.getFalsePositiveIntel(activeCaseId),
      ]);
      setItems(res.items);
      setTotal(res.total);
      setFpIntel(fp);
      if (res.items.length > 0 && !selectedId) {
        setSelectedId(res.items[0].id);
      }
    } catch (err: any) {
      showToast(err.message, "error");
    }
  }, [activeCaseId, severity, reviewStatus, category, q, offset, selectedId, showToast]);

  useEffect(() => {
    loadFindings();
  }, [loadFindings]);

  const loadDetail = useCallback(async (id: number) => {
    try {
      const d = await api.getFindingDetail(id);
      setDetail(d);
      setNewStatus(d.finding.review_status);
    } catch (err: any) {
      showToast(err.message, "error");
    }
  }, [showToast]);

  useEffect(() => {
    if (selectedId) loadDetail(selectedId);
    else setDetail(null);
  }, [selectedId, loadDetail]);

  const handleReviewSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!selectedId) return;
    if ((newStatus === "Dismissed" || newStatus === "False Positive") && !reason.trim()) {
      showToast("Examiner reason is required for Dismissed or False Positive decisions.", "error");
      return;
    }
    setSavingReview(true);
    try {
      await api.reviewFinding(selectedId, {
        review_status: newStatus,
        reviewer: examiner,
        reason: reason.trim(),
        context: contextNote.trim(),
        suggested_refinement: ruleRefinement.trim(),
      });
      setReason("");
      setContextNote("");
      setRuleRefinement("");
      await loadFindings();
      await loadDetail(selectedId);
      showToast(`Finding updated to ${newStatus}`, "success");
    } catch (err: any) {
      showToast(err.message, "error");
    } finally {
      setSavingReview(false);
    }
  };

  const columns = useMemo(
    () => [
      col.accessor("finding_code", {
        header: "Finding ID",
        cell: (info) => (
          <div>
            <div className="font-mono text-[#2563EB]">{info.getValue()}</div>
            {info.row.original.is_demo && <div className="mt-0.5"><DemoBadge /></div>}
          </div>
        ),
      }),
      col.accessor("title", {
        header: "Description",
        cell: (info) => (
          <div className="max-w-xs">
            <div className="font-medium text-[#172033] truncate">{info.getValue()}</div>
            <div className="text-[11px] font-mono text-[#64748B] truncate">{info.row.original.source_reference}</div>
          </div>
        ),
      }),
      col.accessor("artifact_category", {
        header: "Category",
        cell: (info) => <span className="text-[11px] text-[#64748B]">{info.getValue()}</span>,
      }),
      col.accessor("ioc_match_value", {
        header: "IOC Match",
        cell: (info) =>
          info.getValue() ? (
            <span className="font-mono text-[11px] text-[#DC2626]">{info.getValue()}</span>
          ) : (
            <span className="text-[11px] text-[#64748B]">—</span>
          ),
      }),
      col.accessor("score", {
        header: "Score",
        cell: (info) => <span className="font-mono font-bold text-[#172033]">{info.getValue()}/100</span>,
      }),
      col.accessor("severity", {
        header: "Severity",
        cell: (info) => <SeverityBadge severity={info.getValue()} />,
      }),
      col.accessor("review_status", {
        header: "Review Status",
        cell: (info) => <ReviewStatusBadge status={info.getValue()} />,
      }),
    ],
    []
  );

  const table = useReactTable({
    data: items,
    columns,
    state: { sorting },
    onSortingChange: setSorting,
    getCoreRowModel: getCoreRowModel(),
    getSortedRowModel: getSortedRowModel(),
  });

  const f: FindingItem | null = detail?.finding || null;

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-lg font-semibold">Findings &amp; Alert Review Center</h1>
          <p className="text-xs text-[#64748B]">
            Prioritized findings with explainable 5-factor scoring, source provenance, examiner validation, and False Positive Intelligence.
          </p>
        </div>
        <div className="flex items-center gap-1 bg-[#FFFFFF] p-1 rounded border border-[#E2E8F0]">
          <button
            type="button"
            onClick={() => setTab("findings")}
            className={`px-3 py-1 rounded text-xs font-medium ${tab === "findings" ? "bg-[#EFF6FF] text-[#172033]" : "text-[#64748B]"}`}
          >
            Findings Queue ({total})
          </button>
          <button
            type="button"
            onClick={() => setTab("fp_intel")}
            className={`px-3 py-1 rounded text-xs font-medium ${tab === "fp_intel" ? "bg-[#EFF6FF] text-[#172033]" : "text-[#64748B]"}`}
          >
            False Positive Intelligence ({fpIntel?.total_feedback ?? 0})
          </button>
        </div>
      </div>

      {tab === "fp_intel" ? (
        <div className="space-y-4">
          <div className="tp-panel p-4 space-y-3">
            <div className="flex items-center justify-between">
              <h2 className="text-xs font-semibold uppercase tracking-wider text-[#2563EB]">
                Investigator Feedback &amp; Repeated Rule Review
              </h2>
              <span className="text-[11px] font-mono text-[#64748B]">
                Official scoring weights &amp; ML models are NEVER silently altered by individual feedback.
              </span>
            </div>
            {(fpIntel?.repeated_false_positive_rules || []).length > 0 && (
              <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
                {fpIntel.repeated_false_positive_rules.map((r: any) => (
                  <div key={r.rule_code} className="p-3 rounded bg-[#F8FAFC] border border-[#E2E8F0] text-xs">
                    <div className="font-mono text-[#D97706] font-semibold">{r.rule_code} ({r.count} dismissals/FPs)</div>
                    <div className="text-[11px] text-[#64748B] mt-1">{r.note}</div>
                  </div>
                ))}
              </div>
            )}
            <div className="overflow-x-auto">
              <table className="w-full text-xs">
                <thead className="bg-[#F8FAFC] border-b border-[#E2E8F0] text-left text-[#64748B]">
                  <tr>
                    <th className="p-2.5">Type</th>
                    <th className="p-2.5">Rule</th>
                    <th className="p-2.5">Examiner</th>
                    <th className="p-2.5">Reason &amp; Context</th>
                    <th className="p-2.5">Suggested Rule Refinement</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#E2E8F0]/60">
                  {(fpIntel?.records || []).map((rec: any) => (
                    <tr key={rec.id}>
                      <td className="p-2.5 font-mono text-[#2563EB]">{rec.feedback_type}</td>
                      <td className="p-2.5 font-mono">{rec.rule_code || "IOC"}</td>
                      <td className="p-2.5">{rec.examiner}</td>
                      <td className="p-2.5 text-[11px]">
                        <div>{rec.reason}</div>
                        {rec.context && <div className="text-[#64748B] mt-0.5">Context: {rec.context}</div>}
                      </td>
                      <td className="p-2.5 text-[11px] text-[#0891B2]">{rec.suggested_refinement || "—"}</td>
                    </tr>
                  ))}
                  {(fpIntel?.records || []).length === 0 && (
                    <tr>
                      <td colSpan={5} className="p-4 text-center text-[#64748B]">
                        No investigator feedback recorded yet. Review findings to populate False Positive Intelligence.
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      ) : (
        <>
          {/* Filter Bar */}
          <div className="flex flex-wrap items-center gap-2.5">
            <div className="relative flex-1 min-w-[200px] max-w-sm">
              <Search className="w-3.5 h-3.5 text-[#64748B] absolute left-2.5 top-2.5" />
              <input
                value={q}
                onChange={(e) => {
                  setOffset(0);
                  setQ(e.target.value);
                }}
                placeholder="Search findings, IOCs, sources..."
                className="tp-input w-full pl-8 pr-3 py-1.5 text-xs"
              />
            </div>
            <select value={severity} onChange={(e) => { setOffset(0); setSeverity(e.target.value); }} className="tp-input px-2.5 py-1.5 text-xs">
              <option value="ALL">All Severities</option>
              <option value="HIGH">HIGH (70–100)</option>
              <option value="MEDIUM">MEDIUM (40–69)</option>
              <option value="LOW">LOW (0–39)</option>
            </select>
            <select value={reviewStatus} onChange={(e) => { setOffset(0); setReviewStatus(e.target.value); }} className="tp-input px-2.5 py-1.5 text-xs">
              <option value="ALL">All Review Statuses</option>
              <option value="Needs Review">Needs Review</option>
              <option value="Confirmed">Confirmed</option>
              <option value="Dismissed">Dismissed</option>
              <option value="False Positive">False Positive</option>
            </select>
            <select value={category} onChange={(e) => { setOffset(0); setCategory(e.target.value); }} className="tp-input px-2.5 py-1.5 text-xs">
              <option value="ALL">All Categories</option>
              <option value="Authentication">Authentication</option>
              <option value="Network">Network</option>
              <option value="DNS">DNS</option>
              <option value="Persistence">Persistence</option>
              <option value="Filesystem">Filesystem</option>
              <option value="Process">Process</option>
              <option value="RAW Image">RAW Image</option>
            </select>
          </div>

          {items.length === 0 ? (
            <EmptyState
              icon={AlertTriangle}
              title="No Findings Match Filters"
              description="Adjust severity/status filters or run Analysis Center on imported evidence to generate prioritized findings."
            />
          ) : (
            <div className="grid grid-cols-1 xl:grid-cols-12 gap-4">
              {/* Findings Table */}
              <div className="xl:col-span-7 tp-panel overflow-x-auto">
                <table className="w-full text-xs">
                  <thead className="bg-[#F8FAFC] border-b border-[#E2E8F0]">
                    {table.getHeaderGroups().map((hg) => (
                      <tr key={hg.id}>
                        {hg.headers.map((header) => (
                          <th
                            key={header.id}
                            onClick={header.column.getToggleSortingHandler()}
                            className="p-2.5 text-left text-[#64748B] font-semibold cursor-pointer select-none"
                          >
                            <span className="inline-flex items-center gap-1">
                              {flexRender(header.column.columnDef.header, header.getContext())}
                              <ArrowUpDown className="w-3 h-3 opacity-50" />
                            </span>
                          </th>
                        ))}
                      </tr>
                    ))}
                  </thead>
                  <tbody className="divide-y divide-[#E2E8F0]/60">
                    {table.getRowModel().rows.map((row) => (
                      <tr
                        key={row.id}
                        onClick={() => setSelectedId(row.original.id)}
                        className={`cursor-pointer ${
                          selectedId === row.original.id ? "bg-[#EFF6FF]/70" : "hover:bg-[#F8FAFC]/70"
                        }`}
                      >
                        {row.getVisibleCells().map((cell) => (
                          <td key={cell.id} className="p-2.5 align-top">
                            {flexRender(cell.column.columnDef.cell, cell.getContext())}
                          </td>
                        ))}
                      </tr>
                    ))}
                  </tbody>
                </table>
                <div className="px-3 py-2 border-t border-[#E2E8F0] flex items-center justify-between text-xs text-[#64748B]">
                  <span>{total} findings</span>
                  <div className="space-x-2">
                    <button type="button" disabled={offset === 0} onClick={() => setOffset(Math.max(0, offset - limit))} className="px-2 py-1 rounded bg-[#F8FAFC] disabled:opacity-40">
                      Prev
                    </button>
                    <button type="button" disabled={offset + limit >= total} onClick={() => setOffset(offset + limit)} className="px-2 py-1 rounded bg-[#F8FAFC] disabled:opacity-40">
                      Next
                    </button>
                  </div>
                </div>
              </div>

              {/* Explainable Score & Review Detail Panel */}
              <div className="xl:col-span-5 tp-panel p-4 space-y-4">
                {f ? (
                  <>
                    <div className="border-b border-[#E2E8F0] pb-3">
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-mono text-xs text-[#2563EB]">{f.finding_code}</span>
                        <div className="flex items-center gap-2">
                          <SeverityBadge severity={f.severity} />
                          <ReviewStatusBadge status={f.review_status} />
                        </div>
                      </div>
                      <h2 className="text-sm font-semibold mt-1">{f.title}</h2>
                      <p className="text-xs text-[#64748B] mt-1 leading-relaxed">{f.description}</p>
                    </div>

                    {/* Source Provenance */}
                    <div className="p-3 rounded bg-[#F8FAFC] border border-[#E2E8F0] text-xs space-y-1">
                      <div className="text-[10px] font-mono uppercase text-[#64748B]">Originating Evidence Provenance</div>
                      <div className="font-mono text-[#172033]">{f.source_reference}</div>
                      <div className="text-[11px] text-[#64748B]">
                        Evidence: <span className="font-mono text-[#0891B2]">{detail.evidence?.evidence_code}</span> ({detail.evidence?.filename}) ·
                        Time: <span className="font-mono">{f.event_time || "Unspecified"}</span>
                      </div>
                    </div>

                    {/* Explainable Scoring Breakdown */}
                    <div className="space-y-2">
                      <div className="flex items-center justify-between">
                        <span className="text-xs font-semibold flex items-center gap-1.5">
                          <SlidersHorizontal className="w-3.5 h-3.5 text-[#2563EB]" />
                          Explainable Score Breakdown
                        </span>
                        <span className="font-mono text-base font-bold text-[#172033]">
                          {f.score} / 100
                        </span>
                      </div>

                      <div className="space-y-1.5">
                        {(f.score_breakdown?.applied_factors || []).map((af) => (
                          <div key={af.factor} className="p-2 rounded bg-[#0891B2]/10 border border-[#0891B2]/40 text-xs">
                            <div className="flex justify-between font-semibold text-[#0891B2]">
                              <span>✓ {af.label}</span>
                              <span className="font-mono">+{af.points}</span>
                            </div>
                            <div className="text-[11px] text-[#172033] mt-0.5">{af.reason}</div>
                          </div>
                        ))}
                        {(f.score_breakdown?.unapplied_factors || []).map((uf) => (
                          <div key={uf.factor} className="px-2 py-1 rounded bg-[#F8FAFC] border border-[#E2E8F0] text-[11px] flex justify-between text-[#64748B]">
                            <span>— {uf.label}</span>
                            <span className="font-mono">0 / {uf.max_points}</span>
                          </div>
                        ))}
                      </div>
                    </div>

                    {/* Examiner Validation Form */}
                    <form onSubmit={handleReviewSubmit} className="pt-3 border-t border-[#E2E8F0] space-y-2.5">
                      <div className="text-xs font-semibold flex items-center gap-1.5">
                        <ShieldCheck className="w-3.5 h-3.5 text-[#2563EB]" />
                        Investigator Validation &amp; Review Decision
                      </div>
                      <div className="grid grid-cols-2 gap-2">
                        <select value={newStatus} onChange={(e) => setNewStatus(e.target.value)} className="tp-input px-2.5 py-1.5 text-xs">
                          <option value="Confirmed">Confirmed</option>
                          <option value="Needs Review">Needs Review</option>
                          <option value="Dismissed">Dismissed</option>
                          <option value="False Positive">False Positive</option>
                        </select>
                        <button
                          type="submit"
                          disabled={savingReview}
                          className="px-3 py-1.5 rounded bg-[#2563EB] text-white text-xs font-semibold"
                        >
                          {savingReview ? "Saving..." : "Submit Review"}
                        </button>
                      </div>
                      <textarea
                        rows={2}
                        value={reason}
                        onChange={(e) => setReason(e.target.value)}
                        placeholder={
                          newStatus === "Dismissed" || newStatus === "False Positive"
                            ? "Reason REQUIRED for Dismissed / False Positive..."
                            : "Examiner rationale / verification notes..."
                        }
                        className="tp-input w-full p-2 text-xs"
                      />
                      <div className="grid grid-cols-2 gap-2">
                        <input
                          value={contextNote}
                          onChange={(e) => setContextNote(e.target.value)}
                          placeholder="Context (e.g., authorized admin script)"
                          className="tp-input px-2.5 py-1.5 text-xs"
                        />
                        <input
                          value={ruleRefinement}
                          onChange={(e) => setRuleRefinement(e.target.value)}
                          placeholder="Suggested rule refinement (optional)"
                          className="tp-input px-2.5 py-1.5 text-xs"
                        />
                      </div>
                    </form>

                    {/* Review History */}
                    {(detail?.review_history || []).length > 0 && (
                      <div className="pt-2 border-t border-[#E2E8F0] space-y-1.5">
                        <div className="text-[11px] font-semibold text-[#64748B] flex items-center gap-1">
                          <MessageSquare className="w-3 h-3" /> Review History
                        </div>
                        <div className="space-y-1 max-h-32 overflow-y-auto">
                          {detail.review_history.map((h: any) => (
                            <div key={h.id} className="text-[11px] p-2 rounded bg-[#F8FAFC] border border-[#E2E8F0]">
                              <div className="flex justify-between font-mono text-[#64748B]">
                                <span>{h.reviewer}: {h.previous_status} → <strong className="text-[#172033]">{h.new_status}</strong></span>
                                <span>{new Date(h.created_at).toLocaleTimeString()}</span>
                              </div>
                              {h.reason && <div className="text-[#172033] mt-0.5">{h.reason}</div>}
                            </div>
                          ))}
                        </div>
                      </div>
                    )}
                  </>
                ) : (
                  <div className="text-xs text-[#64748B] py-8 text-center">
                    <CheckCircle2 className="w-5 h-5 mx-auto mb-2 text-[#2563EB]" />
                    Select a finding row to inspect its explainable score breakdown and provenance.
                  </div>
                )}
              </div>
            </div>
          )}
        </>
      )}
    </div>
  );
};
