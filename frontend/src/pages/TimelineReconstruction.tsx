import React, { useCallback, useEffect, useMemo, useState } from "react";
import { Clock, Layers, ZoomIn, ZoomOut } from "lucide-react";
import { Bar, BarChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { api } from "../api/client";
import { useWorkspace } from "../context/WorkspaceContext";
import { SeverityBadge } from "../components/Badge";
import { EmptyState } from "../components/EmptyState";
import type { EvidenceItem, TimelineEvent } from "../types";

export const TimelineReconstruction: React.FC = () => {
  const { activeCaseId, openInspector, showToast } = useWorkspace();
  const [tab, setTab] = useState<"timeline" | "storyline">("timeline");
  const [events, setEvents] = useState<TimelineEvent[]>([]);
  const [storyline, setStoryline] = useState<any>(null);
  const [evidences, setEvidences] = useState<EvidenceItem[]>([]);

  const [evidenceId, setEvidenceId] = useState<string>("");
  const [category, setCategory] = useState("ALL");
  const [severity, setSeverity] = useState("ALL");
  const [startTime, setStartTime] = useState("");
  const [endTime, setEndTime] = useState("");
  const [densityZoom, setDensityZoom] = useState<"compact" | "standard" | "detailed">("standard");

  const loadData = useCallback(async () => {
    if (!activeCaseId) return;
    try {
      const [tl, st, evs] = await Promise.all([
        api.getTimeline({
          case_id: activeCaseId,
          evidence_id: evidenceId || undefined,
          category,
          severity,
          start_time: startTime || undefined,
          end_time: endTime || undefined,
        }),
        api.getCaseStoryline(activeCaseId),
        api.listEvidence(activeCaseId),
      ]);
      setEvents(tl.events);
      setStoryline(st);
      setEvidences(evs);
    } catch (err: any) {
      showToast(err.message, "error");
    }
  }, [activeCaseId, evidenceId, category, severity, startTime, endTime, showToast]);

  useEffect(() => {
    loadData();
  }, [loadData]);

  // Event histogram bucketed by HH:MM
  const bucketData = useMemo(() => {
    const map: Record<string, { bucket: string; count: number }> = {};
    events.forEach((ev) => {
      const label = ev.event_time ? ev.event_time.slice(0, 16) : "Unspecified";
      if (!map[label]) map[label] = { bucket: label, count: 0 };
      map[label].count += 1;
    });
    return Object.values(map).slice(0, 24);
  }, [events]);

  if (!activeCaseId) {
    return (
      <EmptyState
        icon={Clock}
        title="Select an Investigation"
        description="Select a case from the top Case Selector to reconstruct chronological timelines and correlated storylines."
      />
    );
  }

  const labelStyle: Record<string, string> = {
    "OBSERVED EVENT": "bg-[#F8FAFC] text-[#64748B] border-[#E2E8F0]",
    "RULE-BASED ALERT": "bg-[#D97706]/15 text-[#D97706] border-[#D97706]/40",
    "CORRELATED OBSERVATION": "bg-[#2563EB]/15 text-[#2563EB] border-[#2563EB]/40",
    "ANALYST HYPOTHESIS": "bg-[#DC2626]/15 text-[#DC2626] border-[#DC2626]/40",
  };

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-lg font-semibold">Timeline Reconstruction &amp; Attack Storyline</h1>
          <p className="text-xs text-[#64748B]">
            Chronological sequence preserving original timezone context (missing timezones are explicitly flagged UNSPECIFIED).
          </p>
        </div>

        <div className="flex items-center gap-2">
          <div className="flex bg-[#FFFFFF] p-1 rounded border border-[#E2E8F0]">
            <button
              type="button"
              onClick={() => setTab("timeline")}
              className={`px-3 py-1 rounded text-xs font-medium ${tab === "timeline" ? "bg-[#EFF6FF] text-[#172033]" : "text-[#64748B]"}`}
            >
              Interactive Timeline ({events.length})
            </button>
            <button
              type="button"
              onClick={() => setTab("storyline")}
              className={`px-3 py-1 rounded text-xs font-medium ${tab === "storyline" ? "bg-[#EFF6FF] text-[#172033]" : "text-[#64748B]"}`}
            >
              Storyline Builder
            </button>
          </div>
        </div>
      </div>

      {/* Filters & Zoom Controls */}
      <div className="tp-panel p-3 flex flex-wrap items-center gap-2.5 text-xs">
        <select value={evidenceId} onChange={(e) => setEvidenceId(e.target.value)} className="tp-input px-2.5 py-1.5 text-xs">
          <option value="">All Evidence Sources</option>
          {evidences.map((ev) => (
            <option key={ev.id} value={ev.id}>{ev.evidence_code} — {ev.filename}</option>
          ))}
        </select>
        <select value={category} onChange={(e) => setCategory(e.target.value)} className="tp-input px-2.5 py-1.5 text-xs">
          <option value="ALL">All Categories</option>
          <option value="Authentication">Authentication</option>
          <option value="Network">Network</option>
          <option value="DNS">DNS</option>
          <option value="Persistence">Persistence</option>
          <option value="Filesystem">Filesystem</option>
          <option value="Process">Process</option>
        </select>
        <select value={severity} onChange={(e) => setSeverity(e.target.value)} className="tp-input px-2.5 py-1.5 text-xs">
          <option value="ALL">All Severities</option>
          <option value="HIGH">HIGH</option>
          <option value="MEDIUM">MEDIUM</option>
          <option value="LOW">LOW</option>
        </select>
        <input
          value={startTime}
          onChange={(e) => setStartTime(e.target.value)}
          placeholder="Start ISO (e.g. 2026-12-03T08:00Z)"
          className="tp-input px-2.5 py-1.5 text-xs font-mono w-48"
        />
        <input
          value={endTime}
          onChange={(e) => setEndTime(e.target.value)}
          placeholder="End ISO (e.g. 2026-12-03T09:00Z)"
          className="tp-input px-2.5 py-1.5 text-xs font-mono w-48"
        />
        <div className="ml-auto flex items-center gap-1">
          <button
            type="button"
            onClick={() => setDensityZoom((z) => (z === "detailed" ? "standard" : "compact"))}
            className="p-1.5 rounded bg-[#F8FAFC] border border-[#E2E8F0]"
            title="Zoom Out (Compact)"
          >
            <ZoomOut className="w-3.5 h-3.5" />
          </button>
          <button
            type="button"
            onClick={() => setDensityZoom((z) => (z === "compact" ? "standard" : "detailed"))}
            className="p-1.5 rounded bg-[#F8FAFC] border border-[#E2E8F0]"
            title="Zoom In (Detailed)"
          >
            <ZoomIn className="w-3.5 h-3.5" />
          </button>
        </div>
      </div>

      {tab === "timeline" ? (
        events.length === 0 ? (
          <EmptyState
            icon={Clock}
            title="No Timeline Events"
            description="No events match your filters. Run Analysis Center on imported evidence to populate timeline events."
          />
        ) : (
          <>
            {/* Event Density Chart */}
            <div className="tp-panel p-4">
              <div className="text-xs font-semibold text-[#64748B] mb-2">Chronological Event Density</div>
              <div className="h-36">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={bucketData}>
                    <XAxis dataKey="bucket" stroke="#64748B" fontSize={9} />
                    <YAxis stroke="#64748B" fontSize={10} allowDecimals={false} />
                    <Tooltip contentStyle={{ backgroundColor: "#FFFFFF", border: "1px solid #E2E8F0", fontSize: "11px" }} />
                    <Bar dataKey="count" fill="#2563EB" radius={[2, 2, 0, 0]} />
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </div>

            {/* Event List */}
            <div className="tp-panel divide-y divide-[#E2E8F0]/60">
              {events.map((ev) => (
                <div
                  key={ev.artifact_id}
                  onClick={() =>
                    openInspector({
                      type: "artifact",
                      title: ev.artifact_code,
                      id: ev.artifact_id,
                      data: ev,
                    })
                  }
                  className={`flex flex-wrap items-start justify-between gap-3 hover:bg-[#F8FAFC]/70 cursor-pointer ${
                    densityZoom === "compact" ? "px-3 py-1.5" : densityZoom === "detailed" ? "p-4" : "p-3"
                  }`}
                >
                  <div className="flex items-start gap-3 min-w-0 flex-1">
                    <div className="w-48 shrink-0 font-mono text-[11px]">
                      <div className="text-[#172033]">{ev.event_time || "No Timestamp"}</div>
                      <span
                        className={`inline-block mt-0.5 text-[10px] px-1 rounded ${
                          ev.timezone_info === "UNSPECIFIED"
                            ? "bg-[#D97706]/15 text-[#D97706]"
                            : "bg-[#0891B2]/15 text-[#0891B2]"
                        }`}
                      >
                        TZ: {ev.timezone_info}
                      </span>
                    </div>

                    <div className="min-w-0 flex-1">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="font-mono text-[11px] text-[#2563EB]">{ev.artifact_code}</span>
                        <span className="px-1.5 py-0.5 rounded bg-[#F8FAFC] border border-[#E2E8F0] text-[10px]">
                          {ev.category}
                        </span>
                        <span className="font-mono text-[11px] text-[#64748B]">{ev.source_reference}</span>
                      </div>
                      <div className="text-xs font-mono text-[#172033] mt-1 break-all">{ev.description}</div>
                    </div>
                  </div>

                  <div className="flex items-center gap-2 shrink-0">
                    <SeverityBadge severity={ev.severity} />
                    {ev.finding_code && (
                      <span className="font-mono text-[11px] text-[#DC2626]">
                        {ev.finding_code} ({ev.score})
                      </span>
                    )}
                  </div>
                </div>
              ))}
            </div>
          </>
        )
      ) : (
        /* Attack Storyline Builder */
        <div className="space-y-4">
          <div className="p-3 rounded bg-[#F8FAFC] border border-[#E2E8F0] text-xs text-[#64748B]">
            <Layers className="w-4 h-4 text-[#2563EB] inline mr-1.5" />
            {storyline?.methodology_note}
          </div>

          {(storyline?.hypotheses || []).map((hyp: any, i: number) => (
            <div key={i} className="tp-panel p-4 border-l-4 border-[#DC2626] space-y-1.5">
              <div className="flex items-center justify-between">
                <span className={`px-2 py-0.5 rounded border text-[10px] font-mono font-semibold ${labelStyle[hyp.epistemic_label]}`}>
                  {hyp.epistemic_label}
                </span>
                <span className="font-mono text-[11px] text-[#64748B]">
                  Supporting: {(hyp.supporting_finding_codes || []).join(", ")}
                </span>
              </div>
              <div className="text-sm font-semibold">{hyp.title}</div>
              <p className="text-xs text-[#64748B]">{hyp.description}</p>
              <div className="text-[11px] text-[#D97706]">{hyp.uncertainty_note}</div>
            </div>
          ))}

          <div className="tp-panel divide-y divide-[#E2E8F0]/60">
            {(storyline?.storyline || []).map((node: any) => (
              <div key={node.id} className="p-3.5 space-y-1">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-2">
                    <span className={`px-2 py-0.5 rounded border text-[10px] font-mono font-semibold ${labelStyle[node.epistemic_label] || labelStyle["OBSERVED EVENT"]}`}>
                      {node.epistemic_label}
                    </span>
                    <span className="font-mono text-[11px] text-[#2563EB]">{node.event_time}</span>
                    <span className="text-[10px] font-mono text-[#64748B]">({node.timezone_info})</span>
                  </div>
                  <span className="font-mono text-[11px] text-[#64748B]">{node.source_reference}</span>
                </div>
                <div className="text-xs font-medium text-[#172033]">{node.summary}</div>
                <div className="text-[11px] text-[#64748B]">{node.detail} · <span className="italic">{node.uncertainty_note}</span></div>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
};
