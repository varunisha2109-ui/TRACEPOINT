import React, { useCallback, useEffect, useState } from "react";
import { useNavigate } from "react-router-dom";
import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  Database,
  FolderKanban,
  HardDrive,
  Play,
  Plus,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Trash2,
} from "lucide-react";
import {
  Bar,
  BarChart,
  Cell,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { api } from "../api/client";
import { useWorkspace } from "../context/WorkspaceContext";
import { DemoBadge, IntegrityBadge, ReviewStatusBadge, SeverityBadge } from "../components/Badge";
import { EmptyState } from "../components/EmptyState";

export const CommandCenter: React.FC = () => {
  const navigate = useNavigate();
  const { activeCaseId, examiner, refreshCases, setActiveCaseId, showToast } = useWorkspace();
  const [data, setData] = useState<any>(null);
  const [loading, setLoading] = useState(true);
  const [includeDemo, setIncludeDemo] = useState(true);
  const [busyDemo, setBusyDemo] = useState(false);

  const loadData = useCallback(async () => {
    setLoading(true);
    try {
      const res = await api.dashboard(activeCaseId, includeDemo);
      setData(res);
    } catch (err: any) {
      showToast(err.message || "Failed to load dashboard", "error");
    } finally {
      setLoading(false);
    }
  }, [activeCaseId, includeDemo, showToast]);

  useEffect(() => {
    loadData();
  }, [loadData]);

  const handleLoadDemo = async () => {
    setBusyDemo(true);
    try {
      const res = await api.loadDemo(examiner);
      await refreshCases();
      setActiveCaseId(res.case_id);
      showToast("Synthetic demonstration investigation loaded and analyzed.", "success");
      await loadData();
    } catch (err: any) {
      showToast(err.message, "error");
    } finally {
      setBusyDemo(false);
    }
  };

  const handleClearDemo = async () => {
    setBusyDemo(true);
    try {
      await api.clearDemo();
      await refreshCases();
      showToast("Synthetic demonstration data cleared.", "info");
      await loadData();
    } catch (err: any) {
      showToast(err.message, "error");
    } finally {
      setBusyDemo(false);
    }
  };

  const m = data?.metrics || {};

  const kpis = [
    { label: "Total Investigations", value: m.total_investigations ?? 0, sub: `${m.active_investigations ?? 0} active`, icon: FolderKanban, color: "text-[#2563EB]" },
    { label: "Evidence Sources", value: m.total_evidence_sources ?? 0, sub: `${m.verified_evidence ?? 0} SHA-256 verified`, icon: HardDrive, color: "text-[#0891B2]" },
    { label: "Extracted Artifacts", value: m.total_extracted_artifacts ?? 0, sub: "Persisted records", icon: Database, color: "text-[#2563EB]" },
    { label: "Total Findings", value: m.total_findings ?? 0, sub: `${m.pending_reviews ?? 0} pending review`, icon: AlertTriangle, color: "text-[#D97706]" },
    { label: "High Priority (70-100)", value: m.high_priority_findings ?? 0, sub: `${m.medium_priority_findings ?? 0} Med / ${m.low_priority_findings ?? 0} Low`, icon: ShieldAlert, color: "text-[#DC2626]" },
    { label: "IOC Matches", value: m.ioc_matches ?? 0, sub: m.integrity_mismatches > 0 ? `${m.integrity_mismatches} integrity alert` : "Integrity nominal", icon: ShieldCheck, color: m.integrity_mismatches > 0 ? "text-[#DC2626]" : "text-[#16A34A]" },
  ];

  return (
    <div className="space-y-5">
      {/* Header & Demo Mode Controls */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-lg font-semibold text-[#172033]">Command Center</h1>
          <p className="text-xs text-[#64748B]">
            Live operational overview computed strictly from persisted database records.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <label className="flex items-center gap-1.5 px-2.5 py-1.5 rounded bg-[#FFFFFF] border border-[#E2E8F0] text-xs text-[#64748B] cursor-pointer">
            <input
              type="checkbox"
              checked={includeDemo}
              onChange={(e) => setIncludeDemo(e.target.checked)}
              className="accent-[#2563EB]"
            />
            Include Demo Case
          </label>
          {!m.has_demo_data ? (
            <button
              type="button"
              disabled={busyDemo}
              onClick={handleLoadDemo}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded bg-[#FFFFFF] hover:bg-[#FFFBEB] border border-[#D97706]/40 text-[#D97706] text-xs font-medium"
            >
              <Play className="w-3.5 h-3.5" />
              {busyDemo ? "Loading Demo..." : "Load Synthetic Demo Investigation"}
            </button>
          ) : (
            <button
              type="button"
              disabled={busyDemo}
              onClick={handleClearDemo}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded bg-[#FFFFFF] hover:bg-[#F1F5F9] border border-[#E2E8F0] text-[#64748B] hover:text-[#DC2626] text-xs font-medium"
            >
              <Trash2 className="w-3.5 h-3.5" />
              Clear Demo Data
            </button>
          )}
          <button
            type="button"
            onClick={() => navigate("/investigations")}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded bg-[#2563EB] hover:bg-[#1D4ED8] text-white text-xs font-semibold"
          >
            <Plus className="w-3.5 h-3.5" />
            New Investigation
          </button>
          <button
            type="button"
            onClick={loadData}
            className="p-1.5 rounded bg-[#FFFFFF] border border-[#E2E8F0] hover:border-[#2563EB] hover:bg-[#F1F5F9] text-[#64748B]"
            title="Refresh metrics"
          >
            <RefreshCw className={`w-4 h-4 ${loading ? "animate-spin" : ""}`} />
          </button>
        </div>
      </div>

      {m.has_demo_data && includeDemo && (
        <div className="px-3.5 py-2 rounded bg-[#FFFBEB] border border-[#FDE68A] flex items-center justify-between gap-2 text-xs">
          <div className="flex items-center gap-2">
            <DemoBadge />
            <span className="text-[#92400E]">
              Synthetic demonstration data is active. All test IOCs and events are clearly labelled and isolated from real imported cases.
            </span>
          </div>
        </div>
      )}

      {/* KPI Strip */}
      <div className="grid grid-cols-2 md:grid-cols-3 xl:grid-cols-6 gap-3">
        {kpis.map((k) => {
          const Icon = k.icon;
          return (
            <div key={k.label} className="tp-panel p-3.5">
              <div className="flex items-center justify-between mb-1.5">
                <span className="text-[11px] font-medium text-[#64748B]">{k.label}</span>
                <Icon className={`w-4 h-4 ${k.color}`} />
              </div>
              <div className="text-2xl font-bold font-mono text-[#172033]">{k.value}</div>
              <div className="text-[11px] text-[#64748B] mt-1">{k.sub}</div>
            </div>
          );
        })}
      </div>

      {!loading && (m.total_investigations ?? 0) === 0 ? (
        <EmptyState
          icon={Activity}
          title="No Investigation Data Recorded Yet"
          description="Create an investigation and import authorized digital evidence, or load the clearly labelled synthetic demonstration dataset to inspect the full forensic triage pipeline."
          action={
            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={() => navigate("/investigations")}
                className="px-3 py-1.5 rounded bg-[#2563EB] hover:bg-[#1D4ED8] text-white text-xs font-semibold"
              >
                Create Investigation
              </button>
              <button
                type="button"
                onClick={handleLoadDemo}
                className="px-3 py-1.5 rounded bg-[#FFFFFF] border border-[#D97706]/40 text-[#D97706] hover:bg-[#FFFBEB] text-xs font-medium"
              >
                Load Synthetic Demo
              </button>
            </div>
          }
        />
      ) : (
        <>
          {/* Charts Row */}
          <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
            <div className="tp-panel p-4">
              <h2 className="text-xs font-semibold uppercase tracking-wider text-[#64748B] mb-3">
                Severity Distribution
              </h2>
              <div className="h-52">
                <ResponsiveContainer width="100%" height="100%">
                  <PieChart>
                    <Pie
                      data={data?.severity_distribution || []}
                      dataKey="value"
                      nameKey="name"
                      innerRadius={45}
                      outerRadius={75}
                      paddingAngle={3}
                    >
                      {(data?.severity_distribution || []).map((entry: any, i: number) => (
                        <Cell key={i} fill={entry.color} />
                      ))}
                    </Pie>
                    <Tooltip
                      contentStyle={{ backgroundColor: "#FFFFFF", border: "1px solid #E2E8F0", color: "#172033", fontSize: "12px", borderRadius: "6px" }}
                    />
                  </PieChart>
                </ResponsiveContainer>
              </div>
              <div className="flex justify-center gap-4 text-[11px] text-[#64748B]">
                {(data?.severity_distribution || []).map((s: any) => (
                  <span key={s.name} className="flex items-center gap-1.5">
                    <span className="w-2 h-2 rounded-full" style={{ backgroundColor: s.color }} />
                    {s.name.split(" ")[0]}: <strong className="text-[#172033] font-mono">{s.value}</strong>
                  </span>
                ))}
              </div>
            </div>

            <div className="tp-panel p-4">
              <h2 className="text-xs font-semibold uppercase tracking-wider text-[#64748B] mb-3">
                Artifact Categories
              </h2>
              <div className="h-56">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={data?.artifact_categories || []}>
                    <XAxis dataKey="category" stroke="#64748B" fontSize={10} />
                    <YAxis stroke="#64748B" fontSize={10} allowDecimals={false} />
                    <Tooltip
                      contentStyle={{ backgroundColor: "#FFFFFF", border: "1px solid #E2E8F0", color: "#172033", fontSize: "12px", borderRadius: "6px" }}
                    />
                    <Bar dataKey="count" fill="#2563EB" radius={[3, 3, 0, 0]} />
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </div>

            <div className="tp-panel p-4">
              <h2 className="text-xs font-semibold uppercase tracking-wider text-[#64748B] mb-3">
                Recorded Investigation Activity
              </h2>
              <div className="h-56">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={data?.investigation_activity || []} layout="vertical">
                    <XAxis type="number" stroke="#64748B" fontSize={10} allowDecimals={false} />
                    <YAxis type="category" dataKey="action" stroke="#64748B" fontSize={9} width={125} />
                    <Tooltip
                      contentStyle={{ backgroundColor: "#FFFFFF", border: "1px solid #E2E8F0", color: "#172033", fontSize: "12px", borderRadius: "6px" }}
                    />
                    <Bar dataKey="count" fill="#0891B2" radius={[0, 3, 3, 0]} />
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </div>
          </div>

          {/* Clickable Recent Investigations */}
          {(data?.recent_investigations || []).length > 0 && (
            <div className="tp-panel p-4">
              <div className="flex items-center justify-between mb-3">
                <h2 className="text-xs font-semibold uppercase tracking-wider text-[#64748B]">
                  Recent Investigations (Click to Open)
                </h2>
                <button
                  type="button"
                  onClick={() => navigate("/investigations")}
                  className="text-xs text-[#2563EB] hover:underline font-medium"
                >
                  All Investigations →
                </button>
              </div>
              <div className="grid grid-cols-1 md:grid-cols-3 lg:grid-cols-5 gap-2.5">
                {(data?.recent_investigations || []).map((c: any) => (
                  <button
                    key={c.id}
                    type="button"
                    onClick={() => {
                      setActiveCaseId(c.id);
                      navigate("/investigations");
                    }}
                    className="text-left p-3 rounded bg-[#F8FAFC] hover:bg-[#F1F5F9] border border-[#E2E8F0] hover:border-[#2563EB]/50 transition-colors"
                  >
                    <div className="flex items-center justify-between gap-1">
                      <span className="font-mono text-[11px] font-semibold text-[#2563EB]">{c.case_code}</span>
                      <span className="text-[10px] px-1.5 py-0.5 rounded bg-[#FFFFFF] border border-[#E2E8F0] text-[#64748B]">
                        {c.status}
                      </span>
                    </div>
                    <div className="text-xs font-medium text-[#172033] truncate mt-1">{c.title}</div>
                    <div className="text-[11px] text-[#64748B] truncate mt-0.5">{c.examiner}</div>
                  </button>
                ))}
              </div>
            </div>
          )}

          {/* Findings + Hash Verification + Activity */}
          <div className="grid grid-cols-1 xl:grid-cols-3 gap-4">
            <div className="tp-panel p-4 xl:col-span-2">
              <div className="flex items-center justify-between mb-3">
                <h2 className="text-xs font-semibold uppercase tracking-wider text-[#64748B]">
                  Top Prioritized Findings
                </h2>
                <button
                  type="button"
                  onClick={() => navigate("/findings")}
                  className="text-xs text-[#2563EB] hover:underline font-medium"
                >
                  Open Findings Center →
                </button>
              </div>
              <div className="overflow-x-auto">
                <table className="w-full text-xs">
                  <thead>
                    <tr className="border-b border-[#E2E8F0] text-left text-[#64748B]">
                      <th className="pb-2 pr-3">ID</th>
                      <th className="pb-2 pr-3">Finding</th>
                      <th className="pb-2 pr-3">Score</th>
                      <th className="pb-2 pr-3">Severity</th>
                      <th className="pb-2">Status</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#E2E8F0]">
                    {(data?.recent_critical_findings || []).map((f: any) => (
                      <tr
                        key={f.id}
                        onClick={() => navigate("/findings")}
                        className="hover:bg-[#F1F5F9] cursor-pointer"
                      >
                        <td className="py-2 pr-3 font-mono text-[#2563EB] font-medium">{f.finding_code}</td>
                        <td className="py-2 pr-3">
                          <div className="font-medium text-[#172033] truncate max-w-xs">{f.title}</div>
                          <div className="text-[11px] font-mono text-[#64748B] truncate max-w-xs">{f.source_reference}</div>
                        </td>
                        <td className="py-2 pr-3 font-mono font-bold text-[#172033]">{f.score}/100</td>
                        <td className="py-2 pr-3"><SeverityBadge severity={f.severity} /></td>
                        <td className="py-2"><ReviewStatusBadge status={f.review_status} /></td>
                      </tr>
                    ))}
                    {(data?.recent_critical_findings || []).length === 0 && (
                      <tr>
                        <td colSpan={5} className="py-6 text-center text-[#64748B]">
                          No findings generated yet. Run Analysis Center on imported evidence.
                        </td>
                      </tr>
                    )}
                  </tbody>
                </table>
              </div>
            </div>

            <div className="space-y-4">
              <div className="tp-panel p-4">
                <div className="flex items-center justify-between mb-3">
                  <h2 className="text-xs font-semibold uppercase tracking-wider text-[#64748B]">
                    Latest Hash Verifications
                  </h2>
                  <button
                    type="button"
                    onClick={() => navigate("/evidence")}
                    className="text-xs text-[#2563EB] hover:underline font-medium"
                  >
                    Vault →
                  </button>
                </div>
                <div className="space-y-2">
                  {(data?.latest_hash_verifications || []).map((ev: any) => (
                    <div key={ev.id} className="p-2.5 rounded bg-[#F8FAFC] border border-[#E2E8F0] text-xs">
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-medium text-[#172033] truncate">{ev.filename}</span>
                        <IntegrityBadge status={ev.integrity_status} />
                      </div>
                      <div className="font-mono text-[10px] text-[#64748B] truncate mt-1">
                        SHA-256: {ev.sha256_import}
                      </div>
                    </div>
                  ))}
                  {(data?.latest_hash_verifications || []).length === 0 && (
                    <div className="text-xs text-[#64748B] py-3">No evidence hashes recorded yet.</div>
                  )}
                </div>
              </div>

              <div className="tp-panel p-4">
                <h2 className="text-xs font-semibold uppercase tracking-wider text-[#64748B] mb-3">
                  Recent Audit Events
                </h2>
                <div className="space-y-1.5 max-h-48 overflow-y-auto">
                  {(data?.recent_activity || []).map((a: any) => (
                    <div key={a.event_code} className="flex items-center justify-between text-[11px] py-1 border-b border-[#E2E8F0]">
                      <div className="flex items-center gap-1.5 truncate">
                        <CheckCircle2 className="w-3 h-3 text-[#16A34A] shrink-0" />
                        <span className="font-mono text-[#172033] truncate">{a.action}</span>
                      </div>
                      <span className="font-mono text-[10px] text-[#64748B] shrink-0">{a.user}</span>
                    </div>
                  ))}
                </div>
              </div>
            </div>
          </div>
        </>
      )}
    </div>
  );
};
