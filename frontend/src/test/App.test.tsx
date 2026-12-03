import { render, screen, waitFor } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import App from "../App";

// Lightweight fetch mock returning realistic backend-shaped empty/healthy responses
globalThis.fetch = vi.fn((input: RequestInfo | URL) => {
  const url = String(input);
  let body: any = {};
  if (url.includes("/api/dashboard")) {
    body = {
      metrics: {
        total_investigations: 0,
        active_investigations: 0,
        total_evidence_sources: 0,
        total_extracted_artifacts: 0,
        total_findings: 0,
        high_priority_findings: 0,
        medium_priority_findings: 0,
        low_priority_findings: 0,
        ioc_matches: 0,
        pending_reviews: 0,
        verified_evidence: 0,
        integrity_mismatches: 0,
        has_demo_data: false,
      },
      severity_distribution: [],
      artifact_categories: [],
      investigation_activity: [],
      recent_critical_findings: [],
      recent_activity: [],
      evidence_processing_progress: [],
      latest_hash_verifications: [],
    };
  } else if (url.includes("/api/cases") || url.includes("/api/analysis/jobs")) {
    body = [];
  }
  return Promise.resolve(
    new Response(JSON.stringify(body), {
      status: 200,
      headers: { "Content-Type": "application/json" },
    })
  );
}) as any;

describe("TRACEPOINT Application Shell & Navigation", () => {
  it("renders TRACEPOINT workspace shell with all 15 primary navigation items", async () => {
    render(<App />);

    expect(screen.getAllByText("TRACEPOINT").length).toBeGreaterThanOrEqual(1);

    const expectedNavs = [
      "Command Center",
      "Investigations",
      "Evidence Manager",
      "Analysis Center",
      "Artifact Explorer",
      "IOC Intelligence",
      "Findings & Alerts",
      "Timeline Reconstruction",
      "Relationship Explorer",
      "Forensic AI Copilot",
      "Report Studio",
      "Chain of Custody",
      "Detection Rule Lab",
      "Investigation Replay",
      "Settings",
    ];

    for (const label of expectedNavs) {
      expect(screen.getAllByText(label).length).toBeGreaterThanOrEqual(1);
    }

    await waitFor(() => {
      expect(screen.getByText(/No Investigation Data Recorded Yet/i)).toBeInTheDocument();
    });
  });
});
