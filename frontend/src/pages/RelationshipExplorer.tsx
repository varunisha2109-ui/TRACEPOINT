import React, { useCallback, useEffect, useRef, useState } from "react";
import cytoscape from "cytoscape";
import { GitFork, Info, Maximize2, Search } from "lucide-react";
import { api } from "../api/client";
import { useWorkspace } from "../context/WorkspaceContext";
import { EmptyState } from "../components/EmptyState";

const NODE_COLORS: Record<string, string> = {
  evidence: "#2563EB",
  finding: "#DC2626",
  ioc: "#DC2626",
  ip: "#D97706",
  domain: "#0891B2",
  url: "#0891B2",
  process: "#9C27B0",
  account: "#16A34A",
  file: "#64748B",
  hash: "#64748B",
};

export const RelationshipExplorer: React.FC = () => {
  const { activeCaseId, showToast } = useWorkspace();
  const containerRef = useRef<HTMLDivElement | null>(null);
  const cyRef = useRef<cytoscape.Core | null>(null);

  const [graphData, setGraphData] = useState<{ nodes: any[]; edges: any[] }>({ nodes: [], edges: [] });
  const [nodeType, setNodeType] = useState("ALL");
  const [q, setQ] = useState("");
  const [selectedNode, setSelectedNode] = useState<any>(null);
  const [selectedEdge, setSelectedEdge] = useState<any>(null);

  const loadGraph = useCallback(async () => {
    if (!activeCaseId) return;
    try {
      const res = await api.getRelationships(activeCaseId, nodeType, q.trim() || undefined);
      setGraphData({ nodes: res.nodes, edges: res.edges });
    } catch (err: any) {
      showToast(err.message, "error");
    }
  }, [activeCaseId, nodeType, q, showToast]);

  useEffect(() => {
    loadGraph();
  }, [loadGraph]);

  useEffect(() => {
    if (!containerRef.current || graphData.nodes.length === 0) return;

    const elements = [
      ...graphData.nodes.map((n) => ({
        data: { id: n.id, label: n.label, type: n.type, color: NODE_COLORS[n.type] || "#2563EB" },
      })),
      ...graphData.edges.map((e) => ({
        data: {
          id: e.id,
          source: e.source,
          target: e.target,
          label: e.edge_type,
          explanation: e.explanation,
        },
      })),
    ];

    const cy = cytoscape({
      container: containerRef.current,
      elements,
      style: [
        {
          selector: "node",
          style: {
            "background-color": "data(color)",
            label: "data(label)",
            color: "#172033",
            "font-size": "10px",
            "font-family": "IBM Plex Mono, monospace",
            "text-valign": "bottom",
            "text-margin-y": 5,
            width: 24,
            height: 24,
            "border-width": 1.5,
            "border-color": "#F8FAFC",
          },
        },
        {
          selector: "edge",
          style: {
            width: 1.5,
            "line-color": "#CBD5E1",
            "target-arrow-color": "#2563EB",
            "target-arrow-shape": "triangle",
            "curve-style": "bezier",
            label: "data(label)",
            color: "#64748B",
            "font-size": "8px",
            "text-rotation": "autorotate",
          },
        },
        {
          selector: ".highlighted",
          style: {
            "border-color": "#172033",
            "border-width": 3,
            "line-color": "#2563EB",
            width: 2.5,
          },
        },
      ],
      layout: { name: "cose", animate: false, padding: 30 },
    });

    cy.on("tap", "node", (evt) => {
      const node = evt.target;
      cy.elements().removeClass("highlighted");
      node.closedNeighborhood().addClass("highlighted");
      setSelectedNode(node.data());
      setSelectedEdge(null);
    });

    cy.on("tap", "edge", (evt) => {
      const edge = evt.target;
      cy.elements().removeClass("highlighted");
      edge.addClass("highlighted");
      edge.connectedNodes().addClass("highlighted");
      setSelectedEdge(edge.data());
      setSelectedNode(null);
    });

    cyRef.current = cy;
    return () => {
      cy.destroy();
    };
  }, [graphData]);

  if (!activeCaseId) {
    return (
      <EmptyState
        icon={GitFork}
        title="Select an Investigation"
        description="Choose an investigation from the top Case Selector to explore evidence-backed entity relationships."
      />
    );
  }

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-lg font-semibold">Evidence Relationship Explorer</h1>
          <p className="text-xs text-[#64748B]">
            Interactive Cytoscape.js graph linking files, hashes, IPs, domains, processes, accounts, evidence, and findings. Every link is strictly evidence-backed.
          </p>
        </div>
        <div className="font-mono text-xs text-[#64748B]">
          {graphData.nodes.length} nodes · {graphData.edges.length} edges
        </div>
      </div>

      {/* Filter & Search Bar */}
      <div className="flex flex-wrap items-center gap-2.5">
        <div className="relative flex-1 min-w-[200px] max-w-sm">
          <Search className="w-3.5 h-3.5 text-[#64748B] absolute left-2.5 top-2.5" />
          <input
            value={q}
            onChange={(e) => setQ(e.target.value)}
            placeholder="Search node label or relationship..."
            className="tp-input w-full pl-8 pr-3 py-1.5 text-xs"
          />
        </div>
        <select value={nodeType} onChange={(e) => setNodeType(e.target.value)} className="tp-input px-2.5 py-1.5 text-xs">
          <option value="ALL">All Node Types</option>
          <option value="finding">Findings</option>
          <option value="ioc">IOCs</option>
          <option value="ip">IP Addresses</option>
          <option value="domain">Domains</option>
          <option value="process">Processes</option>
          <option value="account">Accounts</option>
          <option value="file">Files / Paths</option>
          <option value="evidence">Evidence Sources</option>
        </select>
        <button
          type="button"
          onClick={() => cyRef.current?.fit(undefined, 30)}
          className="inline-flex items-center gap-1 px-3 py-1.5 rounded bg-[#F8FAFC] border border-[#E2E8F0] text-xs"
        >
          <Maximize2 className="w-3.5 h-3.5 text-[#2563EB]" /> Fit Graph
        </button>
      </div>

      {graphData.nodes.length === 0 ? (
        <EmptyState
          icon={GitFork}
          title="No Stored Relationships"
          description="Run Analysis Center on imported evidence to extract entity relationships."
        />
      ) : (
        <div className="grid grid-cols-1 xl:grid-cols-4 gap-4">
          <div className="xl:col-span-3 tp-panel overflow-hidden relative">
            <div ref={containerRef} className="w-full h-[540px] bg-[#F8FAFC]" />
            <div className="p-2.5 border-t border-[#E2E8F0] bg-[#FFFFFF] flex flex-wrap gap-3 text-[11px] text-[#64748B]">
              {Object.entries(NODE_COLORS).map(([t, col]) => (
                <span key={t} className="inline-flex items-center gap-1.5 capitalize">
                  <span className="w-2.5 h-2.5 rounded-full" style={{ backgroundColor: col }} />
                  {t}
                </span>
              ))}
            </div>
          </div>

          {/* Relationship Explanation Panel */}
          <div className="tp-panel p-4 space-y-3">
            <div className="flex items-center gap-1.5 text-xs font-semibold uppercase tracking-wider text-[#2563EB] border-b border-[#E2E8F0] pb-2">
              <Info className="w-4 h-4" /> Relationship Explanation
            </div>

            {selectedEdge ? (
              <div className="space-y-2 text-xs">
                <div className="px-2 py-1 rounded bg-[#F8FAFC] border border-[#E2E8F0] font-mono text-[#0891B2]">
                  Edge: {selectedEdge.label}
                </div>
                <div className="text-[#172033] leading-relaxed">{selectedEdge.explanation}</div>
              </div>
            ) : selectedNode ? (
              <div className="space-y-2 text-xs">
                <div className="px-2 py-1 rounded bg-[#F8FAFC] border border-[#E2E8F0] font-mono text-[#2563EB] uppercase">
                  {selectedNode.type}: {selectedNode.label}
                </div>
                <div className="text-[#64748B]">Connected Evidence Relationships:</div>
                <div className="space-y-1.5 max-h-96 overflow-y-auto">
                  {graphData.edges
                    .filter((e) => e.source === selectedNode.id || e.target === selectedNode.id)
                    .map((e) => (
                      <div key={e.id} className="p-2 rounded bg-[#F8FAFC] border border-[#E2E8F0] text-[11px]">
                        <div className="font-mono text-[#0891B2]">{e.edge_type}</div>
                        <div className="text-[#172033] mt-0.5">{e.explanation}</div>
                      </div>
                    ))}
                </div>
              </div>
            ) : (
              <div className="text-xs text-[#64748B] leading-relaxed">
                Click any node or edge in the graph to highlight its neighborhood and inspect the exact stored evidence justifying the relationship.
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
};
