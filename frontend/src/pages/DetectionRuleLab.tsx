import React, { useCallback, useEffect, useState } from "react";
import { FlaskConical, Play, Plus, ShieldCheck } from "lucide-react";
import { api } from "../api/client";
import { useWorkspace } from "../context/WorkspaceContext";
import { SeverityBadge } from "../components/Badge";
import type { RuleItem } from "../types";

export const DetectionRuleLab: React.FC = () => {
  const { activeCaseId, showToast } = useWorkspace();
  const [rules, setRules] = useState<RuleItem[]>([]);
  const [showCreate, setShowCreate] = useState(false);

  const [ruleCode, setRuleCode] = useState("SIGMA-CUSTOM-01");
  const [name, setName] = useState("");
  const [category, setCategory] = useState("Process");
  const [severity, setSeverity] = useState("MEDIUM");
  const [ruleFormat, setRuleFormat] = useState("sigma_style");
  const [patternsText, setPatternsText] = useState("powershell -enc, certutil");
  const [description, setDescription] = useState("");

  const [testPatterns, setTestPatterns] = useState("svchost_upd.exe, 203.0.113.99, powershell");
  const [testResult, setTestResult] = useState<any>(null);

  const loadRules = useCallback(async () => {
    try {
      setRules(await api.listRules());
    } catch (err: any) {
      showToast(err.message, "error");
    }
  }, [showToast]);

  useEffect(() => {
    loadRules();
  }, [loadRules]);

  const handleCreate = async (e: React.FormEvent) => {
    e.preventDefault();
    const patterns = patternsText.split(",").map((s) => s.trim()).filter(Boolean);
    try {
      await api.createRule({
        rule_code: ruleCode.trim(),
        name: name.trim(),
        category,
        severity,
        rule_format: ruleFormat,
        description: description.trim(),
        rule_definition: { match_type: ruleFormat, patterns, require_all: false },
        active: true,
      });
      setShowCreate(false);
      setName("");
      setDescription("");
      await loadRules();
      showToast("Created local detection rule.", "success");
    } catch (err: any) {
      showToast(err.message, "error");
    }
  };

  const handleToggle = async (id: number) => {
    try {
      await api.toggleRule(id);
      await loadRules();
      showToast("Updated rule activation & version history.", "info");
    } catch (err: any) {
      showToast(err.message, "error");
    }
  };

  const handleTest = async () => {
    if (!activeCaseId) {
      showToast("Select a case in the top bar to test rules against extracted artifacts.", "error");
      return;
    }
    const patterns = testPatterns.split(",").map((s) => s.trim()).filter(Boolean);
    try {
      const res = await api.testRule(activeCaseId, {
        match_type: "yara_style",
        patterns,
        require_all: false,
      });
      setTestResult(res);
    } catch (err: any) {
      showToast(err.message, "error");
    }
  };

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-lg font-semibold">Detection Rule Lab</h1>
          <p className="text-xs text-[#64748B]">
            Manage local deterministic, Sigma-style, and YARA-style pattern rules with version history. Uploaded evidence is never executed.
          </p>
        </div>
        <button
          type="button"
          onClick={() => setShowCreate((s) => !s)}
          className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded bg-[#2563EB] text-white text-xs font-semibold"
        >
          <Plus className="w-3.5 h-3.5" /> New Local Rule
        </button>
      </div>

      {showCreate && (
        <form onSubmit={handleCreate} className="tp-panel p-4 space-y-3">
          <div className="grid grid-cols-1 md:grid-cols-4 gap-3">
            <div>
              <label className="block text-xs text-[#64748B] mb-1">Rule Code</label>
              <input required value={ruleCode} onChange={(e) => setRuleCode(e.target.value)} className="tp-input w-full px-2.5 py-1.5 text-xs font-mono" />
            </div>
            <div>
              <label className="block text-xs text-[#64748B] mb-1">Name *</label>
              <input required value={name} onChange={(e) => setName(e.target.value)} className="tp-input w-full px-2.5 py-1.5 text-xs" placeholder="Suspicious Command Pattern" />
            </div>
            <div>
              <label className="block text-xs text-[#64748B] mb-1">Format &amp; Category</label>
              <div className="flex gap-2">
                <select value={ruleFormat} onChange={(e) => setRuleFormat(e.target.value)} className="tp-input px-2 py-1.5 text-xs">
                  <option value="sigma_style">Sigma-style</option>
                  <option value="yara_style">YARA-style</option>
                </select>
                <input value={category} onChange={(e) => setCategory(e.target.value)} className="tp-input flex-1 px-2 py-1.5 text-xs" />
              </div>
            </div>
            <div>
              <label className="block text-xs text-[#64748B] mb-1">Severity</label>
              <select value={severity} onChange={(e) => setSeverity(e.target.value)} className="tp-input w-full px-2.5 py-1.5 text-xs">
                <option value="HIGH">HIGH</option>
                <option value="MEDIUM">MEDIUM</option>
                <option value="LOW">LOW</option>
              </select>
            </div>
          </div>
          <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
            <input required value={patternsText} onChange={(e) => setPatternsText(e.target.value)} className="tp-input px-2.5 py-1.5 text-xs font-mono" placeholder="Comma-separated match patterns" />
            <input required value={description} onChange={(e) => setDescription(e.target.value)} className="tp-input px-2.5 py-1.5 text-xs" placeholder="Rule rationale & scope" />
          </div>
          <div className="flex justify-end gap-2">
            <button type="button" onClick={() => setShowCreate(false)} className="px-3 py-1.5 rounded bg-[#F8FAFC] text-xs">Cancel</button>
            <button type="submit" className="px-3 py-1.5 rounded bg-[#0891B2] text-white text-xs font-semibold">Save Rule</button>
          </div>
        </form>
      )}

      {/* Safe Rule Tester */}
      <div className="tp-panel p-4 space-y-3">
        <div className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-[#0891B2]">
          <FlaskConical className="w-4 h-4" /> Safe Read-Only Rule Sandbox Tester
        </div>
        <div className="flex flex-wrap gap-2">
          <input
            value={testPatterns}
            onChange={(e) => setTestPatterns(e.target.value)}
            placeholder="Comma-separated patterns to match against persisted artifacts..."
            className="tp-input flex-1 px-3 py-1.5 text-xs font-mono"
          />
          <button
            type="button"
            onClick={handleTest}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded bg-[#F8FAFC] hover:bg-[#EFF6FF] border border-[#0891B2]/50 text-[#0891B2] text-xs font-medium"
          >
            <Play className="w-3.5 h-3.5" /> Test Against Case Artifacts
          </button>
        </div>
        {testResult && (
          <div className="p-3 rounded bg-[#F8FAFC] border border-[#E2E8F0] text-xs space-y-1.5">
            <div className="font-mono text-[#2563EB]">Matched {testResult.matched_count} artifact(s)</div>
            {(testResult.matches || []).slice(0, 8).map((m: any) => (
              <div key={m.artifact_id} className="text-[11px] text-[#64748B]">
                <span className="font-mono text-[#172033]">{m.artifact_code}</span> ({m.source_reference}): {m.reason}
              </div>
            ))}
          </div>
        )}
      </div>

      {/* Rules Table */}
      <div className="tp-panel overflow-x-auto">
        <table className="w-full text-xs">
          <thead className="bg-[#F8FAFC] border-b border-[#E2E8F0] text-left text-[#64748B]">
            <tr>
              <th className="p-3">Rule ID &amp; Version</th>
              <th className="p-3">Name &amp; Description</th>
              <th className="p-3">Format</th>
              <th className="p-3">Severity</th>
              <th className="p-3 text-right">Status</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-[#E2E8F0]/60">
            {rules.map((r) => (
              <tr key={r.id} className="hover:bg-[#F8FAFC]/60">
                <td className="p-3 font-mono text-[#2563EB]">
                  <div>{r.rule_code}</div>
                  <div className="text-[10px] text-[#64748B]">v{r.version}</div>
                </td>
                <td className="p-3">
                  <div className="font-semibold text-[#172033]">{r.name}</div>
                  <div className="text-[11px] text-[#64748B] mt-0.5">{r.description}</div>
                </td>
                <td className="p-3 font-mono text-[11px] text-[#0891B2]">{r.rule_format}</td>
                <td className="p-3"><SeverityBadge severity={r.severity} /></td>
                <td className="p-3 text-right">
                  <button
                    type="button"
                    onClick={() => handleToggle(r.id)}
                    className={`px-2.5 py-1 rounded text-[11px] font-mono border ${
                      r.active
                        ? "bg-[#0891B2]/15 border-[#0891B2]/50 text-[#0891B2]"
                        : "bg-[#F8FAFC] border-[#E2E8F0] text-[#64748B]"
                    }`}
                  >
                    <ShieldCheck className="w-3 h-3 inline mr-1" />
                    {r.active ? "ACTIVE" : "DISABLED"}
                  </button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
};
