import React, { useCallback, useEffect, useState } from "react";
import { useNavigate } from "react-router-dom";
import { Archive, Edit3, FolderOpen, FolderPlus, MessageSquarePlus, Search, Trash2 } from "lucide-react";
import { api } from "../api/client";
import { useWorkspace } from "../context/WorkspaceContext";
import { DemoBadge } from "../components/Badge";
import { EmptyState } from "../components/EmptyState";
import type { CaseItem } from "../types";

export const Investigations: React.FC = () => {
  const navigate = useNavigate();
  const { cases, activeCaseId, setActiveCaseId, refreshCases, examiner, showToast } = useWorkspace();
  const [statusFilter, setStatusFilter] = useState("ALL");
  const [query, setQuery] = useState("");
  const [showForm, setShowForm] = useState(false);
  const [editing, setEditing] = useState<CaseItem | null>(null);

  const [title, setTitle] = useState("");
  const [description, setDescription] = useState("");
  const [caseExaminer, setCaseExaminer] = useState(examiner);
  const [teamText, setTeamText] = useState(examiner);
  const [notesText, setNotesText] = useState("");
  const [statusVal, setStatusVal] = useState<CaseItem["status"]>("Active");

  const [selectedNotes, setSelectedNotes] = useState<any[]>([]);
  const [newNote, setNewNote] = useState("");
  const [archiveConfirm, setArchiveConfirm] = useState<CaseItem | null>(null);
  const [deleteConfirm, setDeleteConfirm] = useState<CaseItem | null>(null);

  const filtered = cases.filter((c) => {
    if (statusFilter !== "ALL" && c.status !== statusFilter) return false;
    if (query.trim()) {
      const q = query.toLowerCase();
      return (
        c.title.toLowerCase().includes(q) ||
        c.case_code.toLowerCase().includes(q) ||
        c.examiner.toLowerCase().includes(q)
      );
    }
    return true;
  });

  const loadNotes = useCallback(async (cid: number) => {
    try {
      const res = await api.listCaseNotes(cid);
      setSelectedNotes(res);
    } catch {
      setSelectedNotes([]);
    }
  }, []);

  useEffect(() => {
    if (activeCaseId) loadNotes(activeCaseId);
  }, [activeCaseId, loadNotes]);

  const openCreate = () => {
    setEditing(null);
    setTitle("");
    setDescription("");
    setCaseExaminer(examiner);
    setTeamText(examiner);
    setNotesText("");
    setStatusVal("Active");
    setShowForm(true);
  };

  const openEdit = (c: CaseItem) => {
    setEditing(c);
    setTitle(c.title);
    setDescription(c.description);
    setCaseExaminer(c.examiner);
    setTeamText((c.team || []).join(", "));
    setNotesText(c.notes);
    setStatusVal(c.status);
    setShowForm(true);
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (title.trim().length < 2) {
      showToast("Investigation title must be at least 2 characters.", "error");
      return;
    }
    const team = teamText
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean);

    try {
      if (editing) {
        await api.updateCase(editing.id, {
          title: title.trim(),
          description: description.trim(),
          examiner: caseExaminer.trim(),
          team,
          status: statusVal,
          notes: notesText.trim(),
        });
        showToast(`Updated investigation ${editing.case_code}`, "success");
      } else {
        const created = await api.createCase({
          title: title.trim(),
          description: description.trim(),
          examiner: caseExaminer.trim(),
          team,
          status: statusVal,
          notes: notesText.trim(),
        });
        setActiveCaseId(created.id);
        showToast(`Created investigation ${created.case_code}`, "success");
      }
      setShowForm(false);
      await refreshCases();
    } catch (err: any) {
      showToast(err.message, "error");
    }
  };

  const handleArchive = async () => {
    if (!archiveConfirm) return;
    try {
      await api.archiveCase(archiveConfirm.id, examiner);
      showToast(`Archived ${archiveConfirm.case_code}`, "info");
      setArchiveConfirm(null);
      await refreshCases();
    } catch (err: any) {
      showToast(err.message, "error");
    }
  };

  const handleDelete = async () => {
    if (!deleteConfirm) return;
    try {
      await api.deleteCase(deleteConfirm.id, examiner);
      showToast(`Deleted investigation ${deleteConfirm.case_code}`, "info");
      if (activeCaseId === deleteConfirm.id) setActiveCaseId(null);
      setDeleteConfirm(null);
      await refreshCases();
    } catch (err: any) {
      showToast(err.message, "error");
    }
  };

  const handleAddNote = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!activeCaseId || !newNote.trim()) return;
    try {
      await api.addCaseNote(activeCaseId, {
        author: examiner,
        note_type: "general",
        content: newNote.trim(),
      });
      setNewNote("");
      await loadNotes(activeCaseId);
      showToast("Examiner note recorded in case & audit trail.", "success");
    } catch (err: any) {
      showToast(err.message, "error");
    }
  };

  const selectedCase = cases.find((c) => c.id === activeCaseId) || null;

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-lg font-semibold text-[#172033]">Investigations</h1>
          <p className="text-xs text-[#64748B]">
            Create, assign, open, archive, or delete forensic investigation cases with full case history.
          </p>
        </div>
        <button
          type="button"
          onClick={openCreate}
          className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded bg-[#2563EB] hover:bg-[#1D4ED8] text-white text-xs font-semibold"
        >
          <FolderPlus className="w-3.5 h-3.5" />
          Create Investigation
        </button>
      </div>

      {/* Filters */}
      <div className="flex flex-wrap items-center gap-2.5">
        <div className="relative flex-1 min-w-[220px] max-w-md">
          <Search className="w-3.5 h-3.5 text-[#94A3B8] absolute left-2.5 top-2.5" />
          <input
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Search by Case ID, title, or examiner..."
            className="tp-input w-full pl-8 pr-3 py-1.5 text-xs"
          />
        </div>
        <select
          value={statusFilter}
          onChange={(e) => setStatusFilter(e.target.value)}
          className="tp-input px-2.5 py-1.5 text-xs"
        >
          <option value="ALL">All Statuses</option>
          <option value="Active">Active</option>
          <option value="In Review">In Review</option>
          <option value="Closed">Closed</option>
          <option value="Archived">Archived</option>
        </select>
      </div>

      {filtered.length === 0 ? (
        <EmptyState
          icon={FolderPlus}
          title="No Investigations Found"
          description="Create a new forensic investigation case to begin importing and analyzing authorized evidence."
          action={
            <button
              type="button"
              onClick={openCreate}
              className="px-3 py-1.5 rounded bg-[#2563EB] text-white text-xs font-semibold"
            >
              Create First Investigation
            </button>
          }
        />
      ) : (
        <div className="grid grid-cols-1 xl:grid-cols-3 gap-4">
          <div className="xl:col-span-2 tp-panel overflow-hidden">
            <table className="w-full text-xs">
              <thead className="bg-[#F8FAFC] border-b border-[#E2E8F0] text-left text-[#64748B]">
                <tr>
                  <th className="p-3">Case ID</th>
                  <th className="p-3">Title &amp; Examiner</th>
                  <th className="p-3">Status</th>
                  <th className="p-3">Scope</th>
                  <th className="p-3 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#E2E8F0]">
                {filtered.map((c) => (
                  <tr
                    key={c.id}
                    onClick={() => setActiveCaseId(c.id)}
                    className={`cursor-pointer ${
                      c.id === activeCaseId ? "bg-[#EFF6FF]" : "hover:bg-[#F1F5F9]"
                    }`}
                  >
                    <td className="p-3 font-mono text-[#2563EB] font-medium align-top">
                      <div>{c.case_code}</div>
                      {c.is_demo && <div className="mt-1"><DemoBadge /></div>}
                    </td>
                    <td className="p-3 align-top">
                      <div className="font-semibold text-[#172033]">{c.title}</div>
                      <div className="text-[11px] text-[#64748B] mt-0.5">
                        Lead: {c.examiner} · Team: {(c.team || []).join(", ")}
                      </div>
                    </td>
                    <td className="p-3 align-top">
                      <span className="px-2 py-0.5 rounded text-[11px] bg-[#F8FAFC] border border-[#E2E8F0] text-[#172033]">
                        {c.status}
                      </span>
                    </td>
                    <td className="p-3 font-mono text-[11px] text-[#64748B] align-top">
                      <div>{c.evidence_count} evidence</div>
                      <div>{c.artifact_count} artifacts · {c.finding_count} findings</div>
                    </td>
                    <td className="p-3 text-right align-top space-x-1 whitespace-nowrap" onClick={(e) => e.stopPropagation()}>
                      <button
                        type="button"
                        onClick={() => {
                          setActiveCaseId(c.id);
                          navigate("/evidence");
                        }}
                        className="px-2 py-1 rounded bg-[#FFFFFF] hover:bg-[#F1F5F9] border border-[#E2E8F0] text-[#172033] text-[11px]"
                        title="Open Evidence Manager"
                      >
                        <FolderOpen className="w-3 h-3 inline mr-1 text-[#2563EB]" />
                        Open
                      </button>
                      <button
                        type="button"
                        onClick={() => openEdit(c)}
                        className="p-1 rounded hover:bg-[#F1F5F9] text-[#64748B] hover:text-[#172033]"
                        title="Edit Case"
                      >
                        <Edit3 className="w-3.5 h-3.5" />
                      </button>
                      {c.status !== "Archived" && (
                        <button
                          type="button"
                          onClick={() => setArchiveConfirm(c)}
                          className="p-1 rounded hover:bg-[#F1F5F9] text-[#64748B] hover:text-[#D97706]"
                          title="Archive Case"
                        >
                          <Archive className="w-3.5 h-3.5" />
                        </button>
                      )}
                      <button
                        type="button"
                        onClick={() => setDeleteConfirm(c)}
                        className="p-1 rounded hover:bg-[#FEF2F2] text-[#64748B] hover:text-[#DC2626]"
                        title="Delete Case"
                      >
                        <Trash2 className="w-3.5 h-3.5" />
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          {/* Case Details & Examiner Notes */}
          <div className="tp-panel p-4 space-y-4">
            {selectedCase ? (
              <>
                <div className="border-b border-[#E2E8F0] pb-3">
                  <div className="font-mono text-xs font-semibold text-[#2563EB]">{selectedCase.case_code}</div>
                  <h2 className="text-sm font-semibold text-[#172033] mt-0.5">{selectedCase.title}</h2>
                  <p className="text-xs text-[#64748B] mt-1 leading-relaxed">
                    {selectedCase.description || "No description provided."}
                  </p>
                  <div className="mt-2 text-[11px] font-mono text-[#64748B]">
                    Created: {new Date(selectedCase.created_at).toLocaleString()}
                  </div>
                </div>

                <div>
                  <div className="text-xs font-semibold text-[#172033] mb-2">Examiner Case Notes</div>
                  <form onSubmit={handleAddNote} className="space-y-2 mb-3">
                    <textarea
                      rows={2}
                      value={newNote}
                      onChange={(e) => setNewNote(e.target.value)}
                      placeholder="Record an investigative note (logged to audit history)..."
                      className="tp-input w-full p-2 text-xs"
                    />
                    <button
                      type="submit"
                      className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded bg-[#FFFFFF] hover:bg-[#F1F5F9] border border-[#2563EB]/40 text-[#2563EB] text-xs font-medium"
                    >
                      <MessageSquarePlus className="w-3.5 h-3.5" />
                      Add Note
                    </button>
                  </form>
                  <div className="space-y-2 max-h-60 overflow-y-auto">
                    {selectedNotes.map((n) => (
                      <div key={n.id} className="p-2.5 rounded bg-[#F8FAFC] border border-[#E2E8F0] text-xs">
                        <div className="flex justify-between text-[10px] font-mono text-[#64748B] mb-1">
                          <span className="text-[#0891B2] font-medium">{n.author}</span>
                          <span>{new Date(n.created_at).toLocaleString()}</span>
                        </div>
                        <div className="text-[#172033]">{n.content}</div>
                      </div>
                    ))}
                    {selectedNotes.length === 0 && (
                      <div className="text-xs text-[#64748B]">No notes recorded for this case yet.</div>
                    )}
                  </div>
                </div>
              </>
            ) : (
              <div className="text-xs text-[#64748B]">Select an investigation row to view notes and history.</div>
            )}
          </div>
        </div>
      )}

      {/* Create / Edit Modal */}
      {showForm && (
        <div className="fixed inset-0 bg-[#0F172A]/40 z-50 flex items-center justify-center p-4">
          <form onSubmit={handleSubmit} className="tp-panel w-full max-w-lg p-5 space-y-3 shadow-xl">
            <h2 className="text-sm font-semibold text-[#172033]">{editing ? `Edit ${editing.case_code}` : "Create New Investigation"}</h2>
            <div>
              <label className="block text-xs text-[#64748B] mb-1">Case Title *</label>
              <input required value={title} onChange={(e) => setTitle(e.target.value)} className="tp-input w-full px-3 py-1.5 text-xs" placeholder="e.g., Endpoint WS-04 Unauthorized Access Triage" />
            </div>
            <div className="grid grid-cols-2 gap-3">
              <div>
                <label className="block text-xs text-[#64748B] mb-1">Lead Examiner *</label>
                <input required value={caseExaminer} onChange={(e) => setCaseExaminer(e.target.value)} className="tp-input w-full px-3 py-1.5 text-xs" />
              </div>
              <div>
                <label className="block text-xs text-[#64748B] mb-1">Status</label>
                <select value={statusVal} onChange={(e) => setStatusVal(e.target.value as any)} className="tp-input w-full px-3 py-1.5 text-xs">
                  <option value="Active">Active</option>
                  <option value="In Review">In Review</option>
                  <option value="Closed">Closed</option>
                  <option value="Archived">Archived</option>
                </select>
              </div>
            </div>
            <div>
              <label className="block text-xs text-[#64748B] mb-1">Assigned Team (comma separated)</label>
              <input value={teamText} onChange={(e) => setTeamText(e.target.value)} className="tp-input w-full px-3 py-1.5 text-xs" />
            </div>
            <div>
              <label className="block text-xs text-[#64748B] mb-1">Description</label>
              <textarea rows={2} value={description} onChange={(e) => setDescription(e.target.value)} className="tp-input w-full px-3 py-1.5 text-xs" />
            </div>
            <div>
              <label className="block text-xs text-[#64748B] mb-1">Initial Examiner Notes</label>
              <textarea rows={2} value={notesText} onChange={(e) => setNotesText(e.target.value)} className="tp-input w-full px-3 py-1.5 text-xs" />
            </div>
            <div className="flex justify-end gap-2 pt-2">
              <button type="button" onClick={() => setShowForm(false)} className="px-3 py-1.5 rounded bg-[#F1F5F9] text-xs text-[#64748B] hover:text-[#172033]">
                Cancel
              </button>
              <button type="submit" className="px-3 py-1.5 rounded bg-[#2563EB] hover:bg-[#1D4ED8] text-white text-xs font-semibold">
                {editing ? "Save Changes" : "Create Investigation"}
              </button>
            </div>
          </form>
        </div>
      )}

      {/* Archive Confirmation Modal */}
      {archiveConfirm && (
        <div className="fixed inset-0 bg-[#0F172A]/40 z-50 flex items-center justify-center p-4">
          <div className="tp-panel w-full max-w-md p-5 space-y-3 shadow-xl">
            <h2 className="text-sm font-semibold text-[#D97706]">Confirm Case Archival</h2>
            <p className="text-xs text-[#64748B]">
              Archive investigation <span className="font-mono font-medium text-[#172033]">{archiveConfirm.case_code}</span> ({archiveConfirm.title})? Preserved evidence and audit logs remain intact.
            </p>
            <div className="flex justify-end gap-2 pt-2">
              <button type="button" onClick={() => setArchiveConfirm(null)} className="px-3 py-1.5 rounded bg-[#F1F5F9] text-xs text-[#64748B]">
                Cancel
              </button>
              <button type="button" onClick={handleArchive} className="px-3 py-1.5 rounded bg-[#D97706] text-white text-xs font-semibold">
                Confirm Archive
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Delete Confirmation Modal */}
      {deleteConfirm && (
        <div className="fixed inset-0 bg-[#0F172A]/40 z-50 flex items-center justify-center p-4">
          <div className="tp-panel w-full max-w-md p-5 space-y-3 shadow-xl">
            <h2 className="text-sm font-semibold text-[#DC2626]">Confirm Investigation Deletion</h2>
            <p className="text-xs text-[#64748B]">
              Permanently delete investigation <span className="font-mono font-medium text-[#172033]">{deleteConfirm.case_code}</span> ({deleteConfirm.title}) and its database records? A deletion entry will be recorded in the audit log.
            </p>
            <div className="flex justify-end gap-2 pt-2">
              <button type="button" onClick={() => setDeleteConfirm(null)} className="px-3 py-1.5 rounded bg-[#F1F5F9] text-xs text-[#64748B]">
                Cancel
              </button>
              <button type="button" onClick={handleDelete} className="px-3 py-1.5 rounded bg-[#DC2626] text-white text-xs font-semibold">
                Confirm Delete
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
