import React, { useCallback, useEffect, useMemo, useState } from "react";
import {
  createColumnHelper,
  flexRender,
  getCoreRowModel,
  getSortedRowModel,
  SortingState,
  useReactTable,
} from "@tanstack/react-table";
import { ArrowUpDown, Database, Search } from "lucide-react";
import { api } from "../api/client";
import { useWorkspace } from "../context/WorkspaceContext";
import { EmptyState } from "../components/EmptyState";
import type { ArtifactItem } from "../types";

const col = createColumnHelper<ArtifactItem>();

export const ArtifactExplorer: React.FC = () => {
  const { activeCaseId, openInspector, showToast } = useWorkspace();
  const [items, setItems] = useState<ArtifactItem[]>([]);
  const [total, setTotal] = useState(0);
  const [category, setCategory] = useState("ALL");
  const [q, setQ] = useState("");
  const [sorting, setSorting] = useState<SortingState>([]);
  const [offset, setOffset] = useState(0);
  const limit = 50;

  const loadArtifacts = useCallback(async () => {
    try {
      const res = await api.listArtifacts({
        case_id: activeCaseId ?? undefined,
        category,
        q: q.trim() || undefined,
        limit,
        offset,
      });
      setItems(res.items);
      setTotal(res.total);
    } catch (err: any) {
      showToast(err.message, "error");
    }
  }, [activeCaseId, category, q, offset, showToast]);

  useEffect(() => {
    loadArtifacts();
  }, [loadArtifacts]);

  const columns = useMemo(
    () => [
      col.accessor("artifact_code", {
        header: "Artifact ID",
        cell: (info) => <span className="font-mono text-[#2563EB]">{info.getValue()}</span>,
      }),
      col.accessor("category", {
        header: "Category",
        cell: (info) => (
          <span className="px-2 py-0.5 rounded bg-[#F8FAFC] border border-[#E2E8F0] text-[11px]">
            {info.getValue()}
          </span>
        ),
      }),
      col.accessor("value", {
        header: "Extracted Value",
        cell: (info) => (
          <div className="font-mono text-[11px] max-w-md truncate" title={info.getValue()}>
            {info.getValue()}
          </div>
        ),
      }),
      col.accessor("event_time", {
        header: "Timestamp & TZ",
        cell: (info) => {
          const row = info.row.original;
          return (
            <div className="font-mono text-[11px]">
              <span>{info.getValue() || "None"}</span>
              <span
                className={`ml-1.5 text-[10px] px-1 rounded ${
                  row.timezone_info === "UNSPECIFIED"
                    ? "bg-[#D97706]/15 text-[#D97706]"
                    : "bg-[#0891B2]/15 text-[#0891B2]"
                }`}
              >
                {row.timezone_info}
              </span>
            </div>
          );
        },
      }),
      col.accessor("source_path", {
        header: "Source Reference",
        cell: (info) => (
          <span className="font-mono text-[11px] text-[#64748B]">
            {info.getValue()} ({info.row.original.record_offset})
          </span>
        ),
      }),
      col.accessor("parser_id", {
        header: "Parser",
        cell: (info) => (
          <span className="font-mono text-[10px] text-[#64748B]">
            {info.getValue()} v{info.row.original.parser_version}
          </span>
        ),
      }),
    ],
    []
  );

  const table = useReactTable({
    data: items,
    columns,
    state: { sorting },
    onSortingChange: setSorting,
    getCoreRowModel: getCoreRowModel(),
    getSortedRowModel: getSortedRowModel(),
  });

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-lg font-semibold">Artifact Explorer</h1>
          <p className="text-xs text-[#64748B]">
            Searchable repository of extracted forensic artifacts with line/record provenance and preserved timezone context.
          </p>
        </div>
        <div className="font-mono text-xs text-[#64748B]">{total} total artifacts</div>
      </div>

      <div className="flex flex-wrap items-center gap-2.5">
        <div className="relative flex-1 min-w-[220px] max-w-md">
          <Search className="w-3.5 h-3.5 text-[#64748B] absolute left-2.5 top-2.5" />
          <input
            value={q}
            onChange={(e) => {
              setOffset(0);
              setQ(e.target.value);
            }}
            placeholder="Filter by value, path, IP, hash, or artifact ID..."
            className="tp-input w-full pl-8 pr-3 py-1.5 text-xs"
          />
        </div>
        <select
          value={category}
          onChange={(e) => {
            setOffset(0);
            setCategory(e.target.value);
          }}
          className="tp-input px-2.5 py-1.5 text-xs"
        >
          <option value="ALL">All Categories</option>
          <option value="Authentication">Authentication</option>
          <option value="Network">Network</option>
          <option value="DNS">DNS</option>
          <option value="Filesystem">Filesystem</option>
          <option value="Persistence">Persistence</option>
          <option value="Process">Process</option>
          <option value="Registry">Registry</option>
          <option value="Windows EVTX">Windows EVTX</option>
          <option value="RAW Image">RAW Image</option>
        </select>
      </div>

      {items.length === 0 ? (
        <EmptyState
          icon={Database}
          title="No Extracted Artifacts"
          description="Import evidence in Evidence Manager and run Analysis Center to extract structured artifacts."
        />
      ) : (
        <div className="tp-panel overflow-x-auto">
          <table className="w-full text-xs">
            <thead className="bg-[#F8FAFC] border-b border-[#E2E8F0]">
              {table.getHeaderGroups().map((hg) => (
                <tr key={hg.id}>
                  {hg.headers.map((header) => (
                    <th
                      key={header.id}
                      onClick={header.column.getToggleSortingHandler()}
                      className="p-3 text-left text-[#64748B] font-semibold cursor-pointer select-none"
                    >
                      <span className="inline-flex items-center gap-1">
                        {flexRender(header.column.columnDef.header, header.getContext())}
                        <ArrowUpDown className="w-3 h-3 opacity-60" />
                      </span>
                    </th>
                  ))}
                </tr>
              ))}
            </thead>
            <tbody className="divide-y divide-[#E2E8F0]/60">
              {table.getRowModel().rows.map((row) => (
                <tr
                  key={row.id}
                  onClick={() =>
                    openInspector({
                      type: "artifact",
                      title: row.original.artifact_code,
                      id: row.original.id,
                      data: row.original,
                    })
                  }
                  className="hover:bg-[#F8FAFC]/70 cursor-pointer"
                >
                  {row.getVisibleCells().map((cell) => (
                    <td key={cell.id} className="p-3 align-top">
                      {flexRender(cell.column.columnDef.cell, cell.getContext())}
                    </td>
                  ))}
                </tr>
              ))}
            </tbody>
          </table>

          <div className="px-4 py-2.5 border-t border-[#E2E8F0] flex items-center justify-between text-xs text-[#64748B]">
            <span>
              Showing {offset + 1}–{Math.min(offset + limit, total)} of {total}
            </span>
            <div className="space-x-2">
              <button
                type="button"
                disabled={offset === 0}
                onClick={() => setOffset(Math.max(0, offset - limit))}
                className="px-2.5 py-1 rounded bg-[#F8FAFC] disabled:opacity-40"
              >
                Previous
              </button>
              <button
                type="button"
                disabled={offset + limit >= total}
                onClick={() => setOffset(offset + limit)}
                className="px-2.5 py-1 rounded bg-[#F8FAFC] disabled:opacity-40"
              >
                Next
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
