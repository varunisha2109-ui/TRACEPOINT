import React, { createContext, useCallback, useContext, useEffect, useState } from "react";
import { api } from "../api/client";
import type { AnalysisJobItem, CaseItem } from "../types";

export interface InspectorPayload {
  type: "finding" | "artifact" | "evidence";
  title: string;
  id: number;
  data?: any;
}

interface WorkspaceContextValue {
  cases: CaseItem[];
  activeCaseId: number | null;
  activeCase: CaseItem | null;
  setActiveCaseId: (id: number | null) => void;
  refreshCases: () => Promise<CaseItem[]>;
  examiner: string;
  setExaminer: (name: string) => void;
  jobs: AnalysisJobItem[];
  refreshJobs: () => Promise<void>;
  inspector: InspectorPayload | null;
  openInspector: (payload: InspectorPayload) => void;
  closeInspector: () => void;
  toast: { message: string; kind: "info" | "success" | "error" } | null;
  showToast: (message: string, kind?: "info" | "success" | "error") => void;
}

const WorkspaceContext = createContext<WorkspaceContextValue | undefined>(undefined);

export const WorkspaceProvider: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const [cases, setCases] = useState<CaseItem[]>([]);
  const [activeCaseId, setActiveCaseIdState] = useState<number | null>(() => {
    const saved = localStorage.getItem("tp_active_case_id");
    return saved ? Number(saved) : null;
  });
  const [examiner, setExaminerState] = useState<string>(
    () => localStorage.getItem("tp_examiner") || "Lead Examiner (DFIR-01)"
  );
  const [jobs, setJobs] = useState<AnalysisJobItem[]>([]);
  const [inspector, setInspector] = useState<InspectorPayload | null>(null);
  const [toast, setToast] = useState<{ message: string; kind: "info" | "success" | "error" } | null>(null);

  const showToast = useCallback((message: string, kind: "info" | "success" | "error" = "info") => {
    setToast({ message, kind });
    setTimeout(() => {
      setToast((curr) => (curr?.message === message ? null : curr));
    }, 4500);
  }, []);

  const setActiveCaseId = useCallback((id: number | null) => {
    setActiveCaseIdState(id);
    if (id === null) localStorage.removeItem("tp_active_case_id");
    else localStorage.setItem("tp_active_case_id", String(id));
  }, []);

  const setExaminer = useCallback((name: string) => {
    const cleaned = name.trim() || "Lead Examiner (DFIR-01)";
    setExaminerState(cleaned);
    localStorage.setItem("tp_examiner", cleaned);
  }, []);

  const refreshCases = useCallback(async () => {
    try {
      const list = await api.listCases();
      setCases(list);
      setActiveCaseIdState((prev) => {
        if (prev && list.some((c) => c.id === prev)) return prev;
        if (list.length > 0) {
          localStorage.setItem("tp_active_case_id", String(list[0].id));
          return list[0].id;
        }
        localStorage.removeItem("tp_active_case_id");
        return null;
      });
      return list;
    } catch {
      return [];
    }
  }, []);

  const refreshJobs = useCallback(async () => {
    try {
      const j = await api.listJobs();
      setJobs(j.slice(0, 10));
    } catch {
      // ignore
    }
  }, []);

  useEffect(() => {
    refreshCases();
    refreshJobs();
  }, [refreshCases, refreshJobs]);

  const activeCase = cases.find((c) => c.id === activeCaseId) || null;

  return (
    <WorkspaceContext.Provider
      value={{
        cases,
        activeCaseId,
        activeCase,
        setActiveCaseId,
        refreshCases,
        examiner,
        setExaminer,
        jobs,
        refreshJobs,
        inspector,
        openInspector: (p) => setInspector(p),
        closeInspector: () => setInspector(null),
        toast,
        showToast,
      }}
    >
      {children}
    </WorkspaceContext.Provider>
  );
};

export function useWorkspace() {
  const ctx = useContext(WorkspaceContext);
  if (!ctx) throw new Error("useWorkspace must be used inside WorkspaceProvider");
  return ctx;
}
