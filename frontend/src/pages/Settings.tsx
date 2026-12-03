import React, { useEffect, useState } from "react";
import { RotateCcw, Save, Settings as SettingsIcon, ShieldCheck } from "lucide-react";
import { api } from "../api/client";
import { useWorkspace } from "../context/WorkspaceContext";

export const SettingsPage: React.FC = () => {
  const { examiner, setExaminer, showToast } = useWorkspace();

  const [settings, setSettings] = useState<any>(null);
  const [weights, setWeights] = useState({
    known_ioc_match: 40,
    persistence_related: 20,
    unusual_frequency: 15,
    corroborating_evidence: 15,
    rare_location: 10,
  });
  const [localExaminer, setLocalExaminer] = useState(examiner);
  const [loading, setLoading] = useState(true);

  const loadSettings = async () => {
    setLoading(true);
    try {
      const res = await api.getSettings();
      setSettings(res);
      setWeights(res.scoring_weights);
    } catch (err: any) {
      showToast(err.message || "Failed to load settings.", "error");
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadSettings();
  }, []);

  const handleSaveWeights = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      await api.updateScoringWeights({ ...weights, examiner });
      showToast("Scoring weights updated. Findings remain capped at 100.", "success");
      await loadSettings();
    } catch (err: any) {
      showToast(err.message || "Failed to update scoring weights.", "error");
    }
  };

  const handleReset = async () => {
    try {
      await api.resetScoringWeights(examiner);
      showToast("Restored official RAALE #16 default scoring weights (+40/+20/+15/+15/+10).", "info");
      await loadSettings();
    } catch (err: any) {
      showToast(err.message || "Failed to reset weights.", "error");
    }
  };

  if (loading && !settings) {
    return <div className="tp-panel p-6 text-xs text-[#64748B]">Loading platform configuration...</div>;
  }

  const sumWeights = Object.values(weights).reduce((a, b) => a + Number(b), 0);

  return (
    <div className="space-y-4">
      <div>
        <h1 className="text-lg font-semibold text-[#172033]">Platform Settings &amp; Scoring Model</h1>
        <p className="text-xs text-[#64748B]">
          Configure investigator identity, review safety guarantees, and adjust explainable scoring weights (official RAALE #16 model is preserved as default).
        </p>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <div className="tp-panel p-4 space-y-3">
          <div className="text-xs font-semibold uppercase tracking-wider text-[#2563EB] flex items-center gap-1.5">
            <SettingsIcon className="w-4 h-4" />
            Active Investigator Identity
          </div>
          <div className="flex gap-2">
            <input
              value={localExaminer}
              onChange={(e) => setLocalExaminer(e.target.value)}
              className="tp-input flex-1 px-3 py-1.5 text-xs"
            />
            <button
              onClick={() => {
                if (localExaminer.trim()) {
                  setExaminer(localExaminer.trim());
                  showToast(`Active examiner identity set to '${localExaminer.trim()}'.`, "success");
                }
              }}
              className="px-3 py-1.5 rounded text-xs font-medium bg-[#2563EB] text-white"
            >
              Update
            </button>
          </div>

          <div className="pt-2 border-t border-[#E2E8F0] space-y-1.5 text-xs">
            <div className="font-semibold text-[#0891B2] flex items-center gap-1.5">
              <ShieldCheck className="w-4 h-4" />
              Enforced Forensic Safety Guarantees
            </div>
            {(settings?.security_guarantees || []).map((g: string, idx: number) => (
              <div key={idx} className="text-[11px] text-[#64748B]">
                &bull; {g}
              </div>
            ))}
          </div>
        </div>

        <form onSubmit={handleSaveWeights} className="tp-panel p-4 space-y-3">
          <div className="flex items-center justify-between">
            <div className="text-xs font-semibold uppercase tracking-wider text-[#2563EB]">
              Explainable Threat Scoring Weights
            </div>
            <span
              className={`text-[10px] px-2 py-0.5 rounded tp-mono ${
                settings?.is_official_default
                  ? "bg-[#0891B2]/15 text-[#0891B2]"
                  : "bg-[#D97706]/15 text-[#D97706]"
              }`}
            >
              {settings?.is_official_default ? "OFFICIAL DEFAULT" : "CUSTOM WEIGHTS"}
            </span>
          </div>

          <div className="space-y-2 text-xs">
            {[
              ["known_ioc_match", "Known IOC Match"],
              ["persistence_related", "Persistence-Related Artifact"],
              ["unusual_frequency", "Unusual Event Frequency"],
              ["corroborating_evidence", "Corroborating Evidence"],
              ["rare_location", "Rare or Unexpected Location"],
            ].map(([key, label]) => (
              <div key={key} className="flex items-center justify-between gap-3">
                <label className="text-[#172033]">{label}</label>
                <input
                  type="number"
                  min={0}
                  max={100}
                  value={(weights as any)[key]}
                  onChange={(e) => setWeights({ ...weights, [key]: Number(e.target.value) })}
                  className="tp-input w-20 px-2 py-1 text-xs tp-mono text-right"
                />
              </div>
            ))}
          </div>

          <div className="flex items-center justify-between text-[11px] text-[#64748B] pt-1 border-t border-[#E2E8F0]">
            <span>
              Factor sum: <span className="tp-mono text-[#172033]">{sumWeights}</span> (finding score always capped at 100)
            </span>
          </div>

          <div className="flex justify-end gap-2">
            <button
              type="button"
              onClick={handleReset}
              className="px-3 py-1.5 rounded text-xs bg-[#F8FAFC] border border-[#E2E8F0] flex items-center gap-1"
            >
              <RotateCcw className="w-3.5 h-3.5" />
              Restore Official Defaults
            </button>
            <button
              type="submit"
              className="px-3 py-1.5 rounded text-xs font-medium bg-[#2563EB] text-white flex items-center gap-1"
            >
              <Save className="w-3.5 h-3.5" />
              Save Weights
            </button>
          </div>
        </form>
      </div>
    </div>
  );
};
