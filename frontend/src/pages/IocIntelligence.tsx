import React, { useCallback, useEffect, useState } from "react";
import { Plus, Search, ShieldAlert } from "lucide-react";
import { api } from "../api/client";
import { useWorkspace } from "../context/WorkspaceContext";
import { DemoBadge, SeverityBadge } from "../components/Badge";
import type { IocItem } from "../types";

export const IocIntelligence: React.FC = () => {
  const { activeCaseId, showToast } = useWorkspace();
  const [iocs, setIocs] = useState<IocItem[]>([]);
  const [matches, setMatches] = useState<any[]>([]);
  const [typeFilter, setTypeFilter] = useState("ALL");
  const [q, setQ] = useState("");
  const [showAdd, setShowAdd] = useState(false);

  const [indType, setIndType] = useState("ipv4");
  const [indVal, setIndVal] = useState("");
  const [indSrc, setIndSrc] = useState("Local Investigator Watchlist");
  const [indConf, setIndConf] = useState("HIGH");
  const [indDesc, setIndDesc] = useState("");

  const loadData = useCallback(async () => {
    try {
      const [list, mList] = await Promise.all([
        api.listIocs(typeFilter, q.trim() || undefined),
        api.listIocMatches(activeCaseId),
      ]);
      setIocs(list);
      setMatches(mList);
    } catch (err: any) {
      showToast(err.message, "error");
    }
  }, [typeFilter, q, activeCaseId, showToast]);

  useEffect(() => {
    loadData();
  }, [loadData]);

  const handleAdd = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      const created = await api.createIoc({
        indicator_type: indType,
        value: indVal.trim(),
        source: indSrc.trim(),
        confidence: indConf,
        description: indDesc.trim(),
        tags: ["local-watchlist"],
        is_synthetic: false,
      });
      setIndVal("");
      setIndDesc("");
      setShowAdd(false);
      await loadData();
      showToast(`Added IOC indicator ${created.ioc_code}`, "success");
    } catch (err: any) {
      showToast(err.message, "error");
    }
  };

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-lg font-semibold">IOC Intelligence Engine</h1>
          <p className="text-xs text-[#64748B]">
            Local offline indicator watchlist (hashes, IPv4/IPv6, domains, URLs, file paths, process names). No live external network scanning.
          </p>
        </div>
        <button
          type="button"
          onClick={() => setShowAdd((s) => !s)}
          className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded bg-[#2563EB] text-white text-xs font-semibold"
        >
          <Plus className="w-3.5 h-3.5" /> Add Local IOC
        </button>
      </div>

      {showAdd && (
        <form onSubmit={handleAdd} className="tp-panel p-4 grid grid-cols-1 md:grid-cols-4 gap-3 items-end">
          <div>
            <label className="block text-xs text-[#64748B] mb-1">Indicator Type</label>
            <select value={indType} onChange={(e) => setIndType(e.target.value)} className="tp-input w-full px-2.5 py-1.5 text-xs">
              <option value="ipv4">IPv4 Address</option>
              <option value="ipv6">IPv6 Address</option>
              <option value="domain">Domain</option>
              <option value="url">URL</option>
              <option value="hash">File Hash (SHA-256)</option>
              <option value="file_path">File Path</option>
              <option value="process_name">Process Name</option>
            </select>
          </div>
          <div>
            <label className="block text-xs text-[#64748B] mb-1">Value *</label>
            <input required value={indVal} onChange={(e) => setIndVal(e.target.value)} className="tp-input w-full px-2.5 py-1.5 text-xs font-mono" placeholder="e.g., 192.0.2.55" />
          </div>
          <div>
            <label className="block text-xs text-[#64748B] mb-1">Confidence &amp; Source</label>
            <div className="flex gap-2">
              <select value={indConf} onChange={(e) => setIndConf(e.target.value)} className="tp-input px-2 py-1.5 text-xs">
                <option value="HIGH">HIGH</option>
                <option value="MEDIUM">MEDIUM</option>
                <option value="LOW">LOW</option>
              </select>
              <input value={indSrc} onChange={(e) => setIndSrc(e.target.value)} className="tp-input flex-1 px-2.5 py-1.5 text-xs" />
            </div>
          </div>
          <div className="flex gap-2">
            <input value={indDesc} onChange={(e) => setIndDesc(e.target.value)} className="tp-input flex-1 px-2.5 py-1.5 text-xs" placeholder="Description / rationale" />
            <button type="submit" className="px-3 py-1.5 rounded bg-[#0891B2] text-white text-xs font-semibold">
              Save
            </button>
          </div>
        </form>
      )}

      {/* Active Case IOC Matches */}
      <div className="tp-panel p-4 space-y-3">
        <div className="flex items-center justify-between">
          <h2 className="text-xs font-semibold uppercase tracking-wider text-[#64748B]">
            Matched IOCs in Selected Case ({matches.length})
          </h2>
          <span className="text-[11px] text-[#64748B]">Every match displays exact indicator, source location, and reason.</span>
        </div>
        {matches.length === 0 ? (
          <div className="text-xs text-[#64748B] py-2">No IOC matches recorded for the current investigation scope.</div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-xs">
              <thead className="bg-[#F8FAFC] border-b border-[#E2E8F0] text-left text-[#64748B]">
                <tr>
                  <th className="p-2.5">Finding</th>
                  <th className="p-2.5">Matched Indicator</th>
                  <th className="p-2.5">Match Reason</th>
                  <th className="p-2.5">Source Reference</th>
                  <th className="p-2.5">Score</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#E2E8F0]/60">
                {matches.map((m) => (
                  <tr key={m.finding_code} className="hover:bg-[#F8FAFC]/60">
                    <td className="p-2.5 font-mono text-[#2563EB]">{m.finding_code}</td>
                    <td className="p-2.5 font-mono text-[#DC2626]">{m.ioc_value}</td>
                    <td className="p-2.5 text-[11px] text-[#172033] max-w-md">{m.reason}</td>
                    <td className="p-2.5 font-mono text-[11px] text-[#64748B]">{m.source_reference}</td>
                    <td className="p-2.5 font-mono">
                      <SeverityBadge severity={m.severity} /> <span className="ml-1">{m.score}</span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* Local IOC Watchlist */}
      <div className="space-y-3">
        <div className="flex flex-wrap items-center gap-2.5">
          <div className="relative flex-1 min-w-[220px] max-w-md">
            <Search className="w-3.5 h-3.5 text-[#64748B] absolute left-2.5 top-2.5" />
            <input
              value={q}
              onChange={(e) => setQ(e.target.value)}
              placeholder="Search local IOC watchlist..."
              className="tp-input w-full pl-8 pr-3 py-1.5 text-xs"
            />
          </div>
          <select value={typeFilter} onChange={(e) => setTypeFilter(e.target.value)} className="tp-input px-2.5 py-1.5 text-xs">
            <option value="ALL">All Indicator Types</option>
            <option value="ipv4">IPv4</option>
            <option value="domain">Domain</option>
            <option value="url">URL</option>
            <option value="hash">File Hash</option>
            <option value="process_name">Process Name</option>
            <option value="file_path">File Path</option>
          </select>
        </div>

        <div className="tp-panel overflow-x-auto">
          <table className="w-full text-xs">
            <thead className="bg-[#F8FAFC] border-b border-[#E2E8F0] text-left text-[#64748B]">
              <tr>
                <th className="p-3">IOC ID</th>
                <th className="p-3">Type</th>
                <th className="p-3">Indicator Value</th>
                <th className="p-3">Confidence</th>
                <th className="p-3">Source &amp; Description</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#E2E8F0]/60">
              {iocs.map((ioc) => (
                <tr key={ioc.id} className="hover:bg-[#F8FAFC]/60">
                  <td className="p-3 font-mono text-[#2563EB]">
                    <div>{ioc.ioc_code}</div>
                    {ioc.is_synthetic && <div className="mt-1"><DemoBadge /></div>}
                  </td>
                  <td className="p-3 font-mono text-[11px]">{ioc.indicator_type}</td>
                  <td className="p-3 font-mono text-[#172033] break-all max-w-xs">{ioc.value}</td>
                  <td className="p-3">
                    <SeverityBadge severity={ioc.confidence} />
                  </td>
                  <td className="p-3 text-[11px] text-[#64748B]">
                    <div className="text-[#172033]">{ioc.source}</div>
                    <div>{ioc.description}</div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
};
