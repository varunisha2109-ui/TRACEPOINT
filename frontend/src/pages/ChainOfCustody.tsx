import React, { useCallback, useEffect, useState } from "react";
import { History, ShieldAlert } from "lucide-react";
import { api } from "../api/client";
import { useWorkspace } from "../context/WorkspaceContext";
import { EmptyState } from "../components/EmptyState";
import type { AuditEventItem } from "../types";

export const ChainOfCustody: React.FC = () => {
  const { activeCaseId, showToast } = useWorkspace();
  const [events, setEvents] = useState<AuditEventItem[]>([]);
  const [disclosure, setDisclosure] = useState("");
  const [actionFilter, setActionFilter] = useState("ALL");

  const loadAudit = useCallback(async () => {
    try {
      const res = await api.listAudit(activeCaseId, actionFilter);
      setEvents(res.events);
      setDisclosure(res.integrity_disclosure);
    } catch (err: any) {
      showToast(err.message, "error");
    }
  }, [activeCaseId, actionFilter, showToast]);

  useEffect(() => {
    loadAudit();
  }, [loadAudit]);

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-lg font-semibold">Chain of Custody &amp; Audit Center</h1>
          <p className="text-xs text-[#64748B]">
            Timestamped operational record of case creation, evidence acquisition, SHA-256 checks, analysis execution, finding reviews, and exports.
          </p>
        </div>
        <select value={actionFilter} onChange={(e) => setActionFilter(e.target.value)} className="tp-input px-2.5 py-1.5 text-xs">
          <option value="ALL">All Actions</option>
          <option value="CASE_CREATED">CASE_CREATED</option>
          <option value="EVIDENCE_IMPORTED">EVIDENCE_IMPORTED</option>
          <option value="EVIDENCE_IMPORT_REJECTED">EVIDENCE_IMPORT_REJECTED</option>
          <option value="INTEGRITY_VERIFIED">INTEGRITY_VERIFIED</option>
          <option value="ANALYSIS_STARTED">ANALYSIS_STARTED</option>
          <option value="PARSER_EXECUTED">PARSER_EXECUTED</option>
          <option value="ANALYSIS_COMPLETED">ANALYSIS_COMPLETED</option>
          <option value="FINDING_REVIEWED">FINDING_REVIEWED</option>
          <option value="REPORT_GENERATED">REPORT_GENERATED</option>
        </select>
      </div>

      {disclosure && (
        <div className="p-3 rounded bg-[#F8FAFC] border border-[#E2E8F0] text-xs text-[#64748B] flex items-start gap-2">
          <ShieldAlert className="w-4 h-4 text-[#D97706] shrink-0 mt-0.5" />
          <span>{disclosure}</span>
        </div>
      )}

      {events.length === 0 ? (
        <EmptyState
          icon={History}
          title="No Audit Events Recorded"
          description="Actions such as creating cases, importing evidence, verifying SHA-256 hashes, and generating reports are automatically logged here."
        />
      ) : (
        <div className="tp-panel overflow-x-auto">
          <table className="w-full text-xs">
            <thead className="bg-[#F8FAFC] border-b border-[#E2E8F0] text-left text-[#64748B]">
              <tr>
                <th className="p-3">Event ID</th>
                <th className="p-3">Timestamp (UTC)</th>
                <th className="p-3">User</th>
                <th className="p-3">Action</th>
                <th className="p-3">Details</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#E2E8F0]/60">
              {events.map((ev) => (
                <tr key={ev.id} className="hover:bg-[#F8FAFC]/60">
                  <td className="p-3 font-mono text-[#2563EB]">{ev.event_code}</td>
                  <td className="p-3 font-mono text-[11px] text-[#64748B] whitespace-nowrap">
                    {new Date(ev.timestamp).toISOString()}
                  </td>
                  <td className="p-3 font-mono text-[#0891B2]">{ev.user}</td>
                  <td className="p-3 font-mono font-semibold text-[#172033]">{ev.action}</td>
                  <td className="p-3 font-mono text-[11px] text-[#64748B] max-w-lg break-all">
                    {JSON.stringify(ev.details)}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
};
