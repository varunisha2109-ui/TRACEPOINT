import React, { useCallback, useEffect, useState } from "react";
import { ChevronLeft, ChevronRight, Pause, Play, PlaySquare, RotateCcw } from "lucide-react";
import { api } from "../api/client";
import { useWorkspace } from "../context/WorkspaceContext";
import { EmptyState } from "../components/EmptyState";

export const InvestigationReplay: React.FC = () => {
  const { activeCaseId, activeCase, showToast } = useWorkspace();
  const [steps, setSteps] = useState<any[]>([]);
  const [cursor, setCursor] = useState(0);
  const [playing, setPlaying] = useState(false);

  const loadReplay = useCallback(async () => {
    if (!activeCaseId) return;
    try {
      const res = await api.getReplay(activeCaseId);
      setSteps(res.steps || []);
      setCursor(0);
      setPlaying(false);
    } catch (err: any) {
      showToast(err.message, "error");
    }
  }, [activeCaseId, showToast]);

  useEffect(() => {
    loadReplay();
  }, [loadReplay]);

  useEffect(() => {
    if (!playing || steps.length === 0) return;
    const timer = setInterval(() => {
      setCursor((c) => {
        if (c >= steps.length - 1) {
          setPlaying(false);
          return c;
        }
        return c + 1;
      });
    }, 1100);
    return () => clearInterval(timer);
  }, [playing, steps.length]);

  if (!activeCaseId) {
    return (
      <EmptyState
        icon={PlaySquare}
        title="Select an Investigation"
        description="Select a case from the top Case Selector to replay its recorded chronological investigation steps."
      />
    );
  }

  const currentStep = steps[cursor] || null;

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-lg font-semibold">Investigation Replay</h1>
          <p className="text-xs text-[#64748B]">
            Chronological playback of ONLY recorded investigation activities for{" "}
            <span className="font-mono text-[#2563EB]">{activeCase?.case_code}</span>.
          </p>
        </div>
        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={() => { setPlaying(false); setCursor(0); }}
            className="p-2 rounded bg-[#F8FAFC] border border-[#E2E8F0]"
            title="Restart Replay"
          >
            <RotateCcw className="w-4 h-4" />
          </button>
          <button
            type="button"
            disabled={cursor === 0}
            onClick={() => setCursor((c) => Math.max(0, c - 1))}
            className="p-2 rounded bg-[#F8FAFC] border border-[#E2E8F0] disabled:opacity-40"
          >
            <ChevronLeft className="w-4 h-4" />
          </button>
          <button
            type="button"
            disabled={steps.length === 0}
            onClick={() => setPlaying((p) => !p)}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded bg-[#2563EB] text-white text-xs font-semibold"
          >
            {playing ? <Pause className="w-3.5 h-3.5" /> : <Play className="w-3.5 h-3.5" />}
            {playing ? "Pause" : "Play Sequence"}
          </button>
          <button
            type="button"
            disabled={cursor >= steps.length - 1}
            onClick={() => setCursor((c) => Math.min(steps.length - 1, c + 1))}
            className="p-2 rounded bg-[#F8FAFC] border border-[#E2E8F0] disabled:opacity-40"
          >
            <ChevronRight className="w-4 h-4" />
          </button>
        </div>
      </div>

      {steps.length === 0 ? (
        <EmptyState
          icon={PlaySquare}
          title="No Recorded Events to Replay"
          description="Actions taken in this case will appear here in chronological replay order."
        />
      ) : (
        <div className="grid grid-cols-1 xl:grid-cols-3 gap-4">
          <div className="xl:col-span-2 tp-panel divide-y divide-[#E2E8F0]/60 max-h-[520px] overflow-y-auto">
            {steps.map((s, idx) => (
              <div
                key={s.event_code}
                onClick={() => { setPlaying(false); setCursor(idx); }}
                className={`p-3 flex items-center justify-between gap-3 cursor-pointer text-xs ${
                  idx === cursor
                    ? "bg-[#EFF6FF] border-l-2 border-[#2563EB]"
                    : idx < cursor
                    ? "opacity-80 hover:bg-[#F8FAFC]"
                    : "opacity-50 hover:bg-[#F8FAFC]"
                }`}
              >
                <div className="flex items-center gap-3 min-w-0">
                  <span className="w-6 h-6 rounded bg-[#F8FAFC] border border-[#E2E8F0] font-mono text-[11px] flex items-center justify-center shrink-0">
                    {s.step_index}
                  </span>
                  <div className="min-w-0">
                    <div className="font-mono font-semibold text-[#172033]">{s.action}</div>
                    <div className="text-[11px] text-[#64748B] font-mono truncate">{s.event_code} · {s.user}</div>
                  </div>
                </div>
                <span className="font-mono text-[11px] text-[#64748B] shrink-0">
                  {new Date(s.timestamp).toLocaleTimeString()}
                </span>
              </div>
            ))}
          </div>

          <div className="tp-panel p-4 space-y-3">
            <div className="text-xs font-semibold uppercase tracking-wider text-[#2563EB] border-b border-[#E2E8F0] pb-2">
              Step {currentStep?.step_index} of {steps.length} Inspector
            </div>
            {currentStep && (
              <div className="space-y-2 text-xs">
                <div className="font-mono text-sm font-bold text-[#172033]">{currentStep.action}</div>
                <div className="text-[#64748B] font-mono text-[11px]">
                  Timestamp: {new Date(currentStep.timestamp).toISOString()}
                </div>
                <div className="text-[#64748B] font-mono text-[11px]">Operator: {currentStep.user}</div>
                <pre className="p-3 rounded bg-[#F8FAFC] border border-[#E2E8F0] font-mono text-[11px] overflow-x-auto whitespace-pre-wrap break-all">
                  {JSON.stringify(currentStep.details, null, 2)}
                </pre>
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
};
