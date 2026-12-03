import React, { useState } from "react";
import { AlertCircle, Bot, Send, Sparkles } from "lucide-react";
import { api } from "../api/client";
import { useWorkspace } from "../context/WorkspaceContext";
import { EmptyState } from "../components/EmptyState";

interface CopilotTurn {
  question: string;
  advisory_label: string;
  answer: string;
  citations: any[];
  insufficient_evidence: boolean;
}

const SUGGESTED_PROMPTS = [
  "Summarize the current investigation",
  "Which findings need review?",
  "Why were the top findings flagged?",
  "Show related IP addresses",
  "Explain the investigation timeline",
  "Compare two evidence sources",
  "Generate a preliminary investigation briefing",
];

export const ForensicCopilot: React.FC = () => {
  const { activeCaseId, activeCase, showToast } = useWorkspace();
  const [question, setQuestion] = useState("");
  const [turns, setTurns] = useState<CopilotTurn[]>([]);
  const [asking, setAsking] = useState(false);

  const ask = async (promptText: string) => {
    if (!activeCaseId || !promptText.trim()) return;
    setAsking(true);
    try {
      const res = await api.queryCopilot({
        case_id: activeCaseId,
        question: promptText.trim(),
      });
      setTurns((prev) => [...prev, { question: promptText.trim(), ...res }]);
      setQuestion("");
    } catch (err: any) {
      showToast(err.message, "error");
    } finally {
      setAsking(false);
    }
  };

  if (!activeCaseId) {
    return (
      <EmptyState
        icon={Bot}
        title="Select an Investigation"
        description="Choose an investigation from the top Case Selector to interact with TRACEPOINT Intelligence Copilot."
      />
    );
  }

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-lg font-semibold flex items-center gap-2">
            <Sparkles className="w-4 h-4 text-[#0891B2]" />
            TRACEPOINT Intelligence Copilot
          </h1>
          <p className="text-xs text-[#64748B]">
            Evidence-grounded retrieval assistant for <span className="font-mono text-[#2563EB]">{activeCase?.case_code}</span>. Queries persisted case data only and never alters evidence or issues verdicts.
          </p>
        </div>
        <span className="px-2.5 py-1 rounded bg-[#D97706]/15 border border-[#D97706]/40 text-[#D97706] text-[11px] font-mono">
          ADVISORY ONLY — HUMAN VERIFICATION REQUIRED
        </span>
      </div>

      {/* Quick Prompt Chips */}
      <div className="flex flex-wrap gap-2">
        {SUGGESTED_PROMPTS.map((p) => (
          <button
            key={p}
            type="button"
            disabled={asking}
            onClick={() => ask(p)}
            className="px-2.5 py-1.5 rounded bg-[#F8FAFC] hover:bg-[#EFF6FF] border border-[#E2E8F0] hover:border-[#2563EB] text-xs text-[#172033]"
          >
            {p}
          </button>
        ))}
      </div>

      {/* Conversation History */}
      <div className="tp-panel p-4 space-y-4 min-h-[360px] max-h-[520px] overflow-y-auto">
        {turns.length === 0 ? (
          <div className="py-12 text-center text-xs text-[#64748B] space-y-2">
            <Bot className="w-8 h-8 text-[#2563EB] mx-auto" />
            <div>Ask about flagged findings, IOC matches, IP addresses, timeline timestamps, or request a preliminary briefing.</div>
            <div className="text-[11px]">Tip: Reference exact IDs like <span className="font-mono text-[#172033]">FND-...</span> or <span className="font-mono text-[#172033]">ART-...</span> for targeted provenance.</div>
          </div>
        ) : (
          turns.map((t, idx) => (
            <div key={idx} className="space-y-2.5 pb-4 border-b border-[#E2E8F0]/60 last:border-0">
              <div className="flex justify-end">
                <div className="px-3 py-2 rounded bg-[#EFF6FF] border border-[#2563EB]/40 text-xs text-[#172033] max-w-2xl">
                  {t.question}
                </div>
              </div>
              <div className="p-3.5 rounded bg-[#F8FAFC] border border-[#E2E8F0] space-y-2.5">
                <div className="flex items-center justify-between gap-2">
                  <span className="text-[10px] font-mono uppercase text-[#D97706]">{t.advisory_label}</span>
                  {t.insufficient_evidence && (
                    <span className="inline-flex items-center gap-1 text-[10px] font-mono text-[#DC2626]">
                      <AlertCircle className="w-3 h-3" /> INSUFFICIENT EVIDENCE
                    </span>
                  )}
                </div>
                <pre className="text-xs text-[#172033] whitespace-pre-wrap font-sans leading-relaxed">{t.answer}</pre>

                {t.citations && t.citations.length > 0 && (
                  <div className="pt-2 border-t border-[#E2E8F0]/70 space-y-1">
                    <div className="text-[10px] font-mono uppercase text-[#64748B]">
                      Grounded Evidence Citations ({t.citations.length})
                    </div>
                    <div className="flex flex-wrap gap-1.5">
                      {t.citations.map((c, ci) => (
                        <span
                          key={ci}
                          className="px-2 py-0.5 rounded bg-[#F8FAFC] border border-[#E2E8F0] font-mono text-[10px] text-[#0891B2]"
                        >
                          {c.finding_code || c.artifact_code} · {c.evidence_code || "EVD"} · {c.source_location}
                        </span>
                      ))}
                    </div>
                  </div>
                )}
              </div>
            </div>
          ))
        )}
      </div>

      {/* Input Form */}
      <form
        onSubmit={(e) => {
          e.preventDefault();
          ask(question);
        }}
        className="flex gap-2"
      >
        <input
          value={question}
          onChange={(e) => setQuestion(e.target.value)}
          placeholder="Ask TRACEPOINT Copilot (e.g., Why was FND-... flagged? Which events occurred around 2026-12-03T08:24?)"
          className="tp-input flex-1 px-3 py-2 text-xs"
        />
        <button
          type="submit"
          disabled={asking || !question.trim()}
          className="inline-flex items-center gap-1.5 px-4 py-2 rounded bg-[#2563EB] disabled:opacity-50 text-white text-xs font-semibold"
        >
          <Send className="w-3.5 h-3.5" />
          {asking ? "Querying..." : "Ask Copilot"}
        </button>
      </form>
    </div>
  );
};
