import React, { useEffect, useState } from "react";
import { NavLink, useLocation, useNavigate } from "react-router-dom";
import {
  Activity,
  AlertTriangle,
  Bell,
  ChevronLeft,
  ChevronRight,
  Clock,
  Cpu,
  Database,
  FileText,
  FolderKanban,
  GitFork,
  HardDrive,
  History,
  LayoutDashboard,
  PlaySquare,
  Search,
  Settings as SettingsIcon,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  UserCheck,
  X,
} from "lucide-react";
import { api } from "../api/client";
import { useWorkspace } from "../context/WorkspaceContext";
import type { SearchHit } from "../types";
import { DemoBadge } from "./Badge";

export const NAV_ITEMS = [
  { path: "/", label: "Command Center", icon: LayoutDashboard, group: "Operations" },
  { path: "/investigations", label: "Investigations", icon: FolderKanban, group: "Operations" },
  { path: "/evidence", label: "Evidence Manager", icon: HardDrive, group: "Operations" },
  { path: "/analysis", label: "Analysis Center", icon: Cpu, group: "Operations" },
  { path: "/artifacts", label: "Artifact Explorer", icon: Database, group: "Triage" },
  { path: "/ioc", label: "IOC Intelligence", icon: ShieldAlert, group: "Triage" },
  { path: "/findings", label: "Findings & Alerts", icon: AlertTriangle, group: "Triage" },
  { path: "/timeline", label: "Timeline Reconstruction", icon: Clock, group: "Visualization" },
  { path: "/graph", label: "Relationship Explorer", icon: GitFork, group: "Visualization" },
  { path: "/copilot", label: "Forensic AI Copilot", icon: Sparkles, group: "Intelligence" },
  { path: "/reports", label: "Report Studio", icon: FileText, group: "Intelligence" },
  { path: "/custody", label: "Chain of Custody", icon: History, group: "Governance" },
  { path: "/rules", label: "Detection Rule Lab", icon: ShieldCheck, group: "Governance" },
  { path: "/replay", label: "Investigation Replay", icon: PlaySquare, group: "Governance" },
  { path: "/settings", label: "Settings", icon: SettingsIcon, group: "Governance" },
];

export const Layout: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const location = useLocation();
  const navigate = useNavigate();
  const {
    cases,
    activeCaseId,
    activeCase,
    setActiveCaseId,
    examiner,
    jobs,
    inspector,
    closeInspector,
    toast,
  } = useWorkspace();

  const [collapsed, setCollapsed] = useState(false);
  const [searchOpen, setSearchOpen] = useState(false);
  const [searchQuery, setSearchQuery] = useState("");
  const [searchCategory, setSearchCategory] = useState("ALL");
  const [searchHits, setSearchHits] = useState<SearchHit[]>([]);
  const [searching, setSearching] = useState(false);
  const [notifOpen, setNotifOpen] = useState(false);

  const currentNav = NAV_ITEMS.find((n) => n.path === location.pathname) || NAV_ITEMS[0];

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        setSearchOpen(true);
      }
      if (e.key === "Escape") {
        setSearchOpen(false);
        setNotifOpen(false);
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);

  useEffect(() => {
    if (!searchOpen || !searchQuery.trim()) {
      setSearchHits([]);
      return;
    }
    const timer = setTimeout(async () => {
      setSearching(true);
      try {
        const res = await api.search(searchQuery.trim(), activeCaseId, searchCategory);
        setSearchHits(res.results);
      } catch {
        setSearchHits([]);
      } finally {
        setSearching(false);
      }
    }, 200);
    return () => clearTimeout(timer);
  }, [searchOpen, searchQuery, searchCategory, activeCaseId]);

  const runningJobs = jobs.filter((j) => j.status === "RUNNING" || j.status === "PENDING").length;

  return (
    <div className="min-h-screen flex bg-[#F5F7FA] text-[#172033]">
      {/* Left Collapsible White Sidebar */}
      <aside
        className={`flex flex-col border-r border-[#E2E8F0] bg-[#FFFFFF] transition-all duration-150 shrink-0 ${
          collapsed ? "w-16" : "w-60"
        }`}
      >
        <div className="h-14 px-3 flex items-center justify-between border-b border-[#E2E8F0]">
          {!collapsed && (
            <div className="flex items-center gap-2.5 overflow-hidden">
              <div className="w-7 h-7 rounded bg-[#EFF6FF] border border-[#BFDBFE] flex items-center justify-center shrink-0">
                <Activity className="w-4 h-4 text-[#2563EB]" />
              </div>
              <div className="leading-tight truncate">
                <div className="text-xs font-bold tracking-wider text-[#172033]">TRACEPOINT</div>
                <div className="text-[10px] font-mono font-medium text-[#0891B2]">DFIR WORKBENCH</div>
              </div>
            </div>
          )}
          <button
            type="button"
            onClick={() => setCollapsed((c) => !c)}
            title={collapsed ? "Expand sidebar" : "Collapse sidebar"}
            className="p-1.5 rounded hover:bg-[#F1F5F9] text-[#64748B] hover:text-[#172033]"
          >
            {collapsed ? <ChevronRight className="w-4 h-4" /> : <ChevronLeft className="w-4 h-4" />}
          </button>
        </div>

        <nav className="flex-1 overflow-y-auto py-2.5 px-2 space-y-0.5" aria-label="Primary Navigation">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            return (
              <NavLink
                key={item.path}
                to={item.path}
                end={item.path === "/"}
                title={item.label}
                className={({ isActive }: { isActive: boolean }) =>
                  `flex items-center gap-2.5 px-2.5 py-2 rounded text-xs font-medium transition-colors ${
                    isActive
                      ? "bg-[#EFF6FF] text-[#2563EB] border-l-2 border-[#2563EB] font-semibold"
                      : "text-[#172033]/80 hover:bg-[#F1F5F9] hover:text-[#172033]"
                  }`
                }
              >
                {({ isActive }: { isActive: boolean }) => (
                  <>
                    <Icon className={`w-4 h-4 shrink-0 ${isActive ? "text-[#2563EB]" : "text-[#64748B]"}`} />
                    {!collapsed && <span className="truncate">{item.label}</span>}
                  </>
                )}
              </NavLink>
            );
          })}
        </nav>

        {!collapsed && (
          <div className="p-3 border-t border-[#E2E8F0] text-[10px] text-[#64748B] space-y-1 bg-[#F8FAFC]">
            <div className="font-mono font-medium text-[#16A34A] flex items-center gap-1.5">
              <span className="w-1.5 h-1.5 rounded-full bg-[#16A34A]" />
              READ-ONLY VAULT ACTIVE
            </div>
            <div>Preserve Evidence. Prioritize Explainably.</div>
          </div>
        )}
      </aside>

      {/* Main Column */}
      <div className="flex-1 flex flex-col min-w-0">
        {/* White Top Navigation Bar */}
        <header className="h-14 px-4 border-b border-[#E2E8F0] bg-[#FFFFFF] flex items-center justify-between gap-3 shrink-0">
          {/* Breadcrumbs & Case Selector */}
          <div className="flex items-center gap-3 min-w-0">
            <div className="hidden md:flex items-center gap-1.5 text-xs text-[#64748B] truncate">
              <span className="font-mono font-semibold text-[#2563EB]">TRACEPOINT</span>
              <span>/</span>
              <span className="text-[#172033] font-medium">{currentNav.label}</span>
            </div>

            <div className="flex items-center gap-2">
              <label htmlFor="case-selector" className="sr-only">
                Active Investigation
              </label>
              <select
                id="case-selector"
                value={activeCaseId ?? ""}
                onChange={(e) => setActiveCaseId(e.target.value ? Number(e.target.value) : null)}
                className="tp-input px-2.5 py-1.5 text-xs font-mono max-w-[260px]"
              >
                <option value="">All Investigations</option>
                {cases.map((c) => (
                  <option key={c.id} value={c.id}>
                    {c.case_code} — {c.title.slice(0, 34)}
                  </option>
                ))}
              </select>
              {activeCase?.is_demo && <DemoBadge />}
            </div>
          </div>

          {/* Search, Notifications, Examiner */}
          <div className="flex items-center gap-2.5">
            <button
              type="button"
              onClick={() => setSearchOpen(true)}
              className="flex items-center gap-2 px-3 py-1.5 rounded bg-[#FFFFFF] border border-[#E2E8F0] hover:border-[#2563EB] hover:bg-[#F1F5F9] text-xs text-[#64748B] transition-colors"
            >
              <Search className="w-3.5 h-3.5 text-[#2563EB]" />
              <span className="hidden sm:inline">Global Forensic Search</span>
              <kbd className="hidden md:inline px-1.5 py-0.5 text-[10px] font-mono bg-[#F1F5F9] text-[#64748B] rounded border border-[#E2E8F0]">
                ⌘K
              </kbd>
            </button>

            <div className="relative">
              <button
                type="button"
                onClick={() => setNotifOpen((o) => !o)}
                className="relative p-2 rounded bg-[#FFFFFF] border border-[#E2E8F0] hover:border-[#2563EB] hover:bg-[#F1F5F9] text-[#64748B] hover:text-[#172033]"
                title="Analysis Jobs & Notifications"
              >
                <Bell className="w-4 h-4" />
                {runningJobs > 0 && (
                  <span className="absolute -top-1 -right-1 w-4 h-4 rounded-full bg-[#2563EB] text-[10px] font-bold text-white flex items-center justify-center">
                    {runningJobs}
                  </span>
                )}
              </button>
              {notifOpen && (
                <div className="absolute right-0 mt-2 w-80 tp-panel shadow-lg z-50 p-3">
                  <div className="flex items-center justify-between pb-2 mb-2 border-b border-[#E2E8F0]">
                    <span className="text-xs font-semibold text-[#172033]">Recent Analysis Jobs</span>
                    <button type="button" onClick={() => setNotifOpen(false)} className="text-[#64748B] hover:text-[#172033]">
                      <X className="w-3.5 h-3.5" />
                    </button>
                  </div>
                  {jobs.length === 0 ? (
                    <div className="text-xs text-[#64748B] py-3">No background analysis jobs recorded yet.</div>
                  ) : (
                    <div className="space-y-2 max-h-64 overflow-y-auto">
                      {jobs.map((j) => (
                        <div key={j.id} className="p-2 rounded bg-[#F8FAFC] border border-[#E2E8F0] text-xs">
                          <div className="flex items-center justify-between font-mono">
                            <span className="text-[#2563EB] font-medium">{j.job_code}</span>
                            <span
                              className={
                                j.status === "COMPLETED"
                                  ? "text-[#16A34A] font-semibold"
                                  : j.status === "FAILED"
                                  ? "text-[#DC2626] font-semibold"
                                  : "text-[#D97706] font-semibold"
                              }
                            >
                              {j.status} ({j.progress_pct}%)
                            </span>
                          </div>
                          <div className="text-[11px] text-[#64748B] mt-1">{j.current_stage}</div>
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              )}
            </div>

            <div className="hidden lg:flex items-center gap-1.5 px-2.5 py-1.5 rounded bg-[#F8FAFC] border border-[#E2E8F0] text-xs text-[#172033]">
              <UserCheck className="w-3.5 h-3.5 text-[#16A34A]" />
              <span className="font-mono text-[11px]">{examiner}</span>
            </div>
          </div>
        </header>

        {/* Main Workspace + Contextual Details Panel */}
        <div className="flex-1 flex min-h-0 overflow-hidden">
          <main className="flex-1 overflow-y-auto p-5">{children}</main>

          {inspector && (
            <aside className="w-96 border-l border-[#E2E8F0] bg-[#FFFFFF] flex flex-col shrink-0 shadow-sm">
              <div className="px-4 py-3 border-b border-[#E2E8F0] flex items-center justify-between bg-[#F8FAFC]">
                <div className="min-w-0">
                  <div className="text-[10px] font-mono font-semibold uppercase text-[#2563EB]">{inspector.type} INSPECTOR</div>
                  <div className="text-sm font-semibold text-[#172033] truncate">{inspector.title}</div>
                </div>
                <button
                  type="button"
                  onClick={closeInspector}
                  className="p-1 rounded hover:bg-[#F1F5F9] text-[#64748B] hover:text-[#172033]"
                >
                  <X className="w-4 h-4" />
                </button>
              </div>
              <div className="flex-1 overflow-y-auto p-4 text-xs space-y-3">
                <pre className="p-3 rounded bg-[#F8FAFC] border border-[#E2E8F0] font-mono text-[11px] overflow-x-auto whitespace-pre-wrap break-all text-[#172033]">
                  {JSON.stringify(inspector.data, null, 2)}
                </pre>
              </div>
            </aside>
          )}
        </div>
      </div>

      {/* Global Search Modal */}
      {searchOpen && (
        <div className="fixed inset-0 bg-[#0F172A]/40 z-50 flex items-start justify-center pt-16 px-4">
          <div className="w-full max-w-2xl tp-panel shadow-xl overflow-hidden">
            <div className="p-3 border-b border-[#E2E8F0] flex items-center gap-2 bg-[#F8FAFC]">
              <Search className="w-4 h-4 text-[#2563EB]" />
              <input
                autoFocus
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                placeholder="Search cases, SHA-256 hashes, IPs, domains, artifacts, findings, notes..."
                className="flex-1 bg-transparent text-sm text-[#172033] placeholder:text-[#94A3B8] focus:outline-none"
              />
              <select
                value={searchCategory}
                onChange={(e) => setSearchCategory(e.target.value)}
                className="tp-input px-2 py-1 text-xs"
              >
                <option value="ALL">All Entities</option>
                <option value="findings">Findings</option>
                <option value="artifacts">Artifacts</option>
                <option value="evidence">Evidence</option>
                <option value="cases">Cases</option>
                <option value="iocs">IOCs</option>
                <option value="notes">Notes</option>
                <option value="audit">Audit</option>
              </select>
              <button type="button" onClick={() => setSearchOpen(false)} className="text-[#64748B] hover:text-[#172033] p-1">
                <X className="w-4 h-4" />
              </button>
            </div>
            <div className="max-h-96 overflow-y-auto p-2 space-y-1 bg-[#FFFFFF]">
              {searching && <div className="text-xs text-[#64748B] p-4 text-center">Searching persisted forensic records...</div>}
              {!searching && searchQuery && searchHits.length === 0 && (
                <div className="text-xs text-[#64748B] p-4 text-center">No matching forensic records found.</div>
              )}
              {!searchQuery && (
                <div className="text-xs text-[#64748B] p-4 text-center">
                  Type an IP address, domain, file path, process name, SHA-256 prefix, or finding code.
                </div>
              )}
              {searchHits.map((hit, i) => (
                <button
                  key={`${hit.entity_type}-${hit.id}-${i}`}
                  type="button"
                  onClick={() => {
                    if (hit.case_id) setActiveCaseId(hit.case_id);
                    setSearchOpen(false);
                    navigate(hit.route);
                  }}
                  className="w-full text-left p-2.5 rounded hover:bg-[#F1F5F9] border border-transparent hover:border-[#E2E8F0] flex items-center justify-between gap-3"
                >
                  <div className="min-w-0">
                    <div className="flex items-center gap-2">
                      <span className="px-1.5 py-0.5 text-[10px] font-mono bg-[#EFF6FF] text-[#2563EB] rounded">
                        {hit.entity_type}
                      </span>
                      <span className="font-mono text-xs text-[#0891B2]">{hit.code}</span>
                      <span className="text-xs font-medium text-[#172033] truncate">{hit.title}</span>
                    </div>
                    <div className="text-[11px] text-[#64748B] truncate mt-0.5">{hit.subtitle}</div>
                  </div>
                  <ChevronRight className="w-4 h-4 text-[#94A3B8] shrink-0" />
                </button>
              ))}
            </div>
          </div>
        </div>
      )}

      {/* Toast Notification */}
      {toast && (
        <div
          className={`fixed bottom-4 right-4 z-50 px-4 py-2.5 rounded border text-xs font-medium shadow-md bg-[#FFFFFF] ${
            toast.kind === "error"
              ? "border-[#DC2626] text-[#DC2626]"
              : toast.kind === "success"
              ? "border-[#16A34A] text-[#16A34A]"
              : "border-[#2563EB] text-[#172033]"
          }`}
        >
          {toast.message}
        </div>
      )}
    </div>
  );
};
