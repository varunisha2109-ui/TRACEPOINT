import React from "react";

export const SeverityBadge: React.FC<{ severity: string }> = ({ severity }) => {
  const s = (severity || "").toUpperCase();
  const styles: Record<string, string> = {
    CRITICAL: "bg-[#DC2626]/10 text-[#DC2626] border-[#DC2626]/30",
    HIGH: "bg-[#DC2626]/10 text-[#DC2626] border-[#DC2626]/30",
    MEDIUM: "bg-[#D97706]/10 text-[#D97706] border-[#D97706]/30",
    LOW: "bg-[#16A34A]/10 text-[#16A34A] border-[#16A34A]/30",
    OBSERVED: "bg-[#F1F5F9] text-[#64748B] border-[#E2E8F0]",
  };
  return (
    <span
      className={`inline-flex items-center px-2 py-0.5 text-[11px] font-semibold tracking-wide border rounded ${
        styles[s] || styles.OBSERVED
      }`}
    >
      {s || "UNKNOWN"}
    </span>
  );
};

export const IntegrityBadge: React.FC<{ status: string }> = ({ status }) => {
  const s = (status || "").toUpperCase();
  const ok = s === "VERIFIED";
  return (
    <span
      className={`inline-flex items-center gap-1 px-2 py-0.5 text-[11px] font-mono font-medium border rounded ${
        ok
          ? "bg-[#16A34A]/10 text-[#16A34A] border-[#16A34A]/30"
          : "bg-[#DC2626]/10 text-[#DC2626] border-[#DC2626]/30"
      }`}
    >
      <span className={`w-1.5 h-1.5 rounded-full ${ok ? "bg-[#16A34A]" : "bg-[#DC2626]"}`} />
      {s}
    </span>
  );
};

export const ReviewStatusBadge: React.FC<{ status: string }> = ({ status }) => {
  const map: Record<string, string> = {
    Confirmed: "bg-[#16A34A]/10 text-[#16A34A] border-[#16A34A]/30",
    "Needs Review": "bg-[#D97706]/10 text-[#D97706] border-[#D97706]/30",
    Dismissed: "bg-[#F1F5F9] text-[#64748B] border-[#E2E8F0]",
    "False Positive": "bg-[#0891B2]/10 text-[#0891B2] border-[#0891B2]/30",
  };
  return (
    <span
      className={`inline-flex items-center px-2 py-0.5 text-[11px] font-medium border rounded ${
        map[status] || "bg-[#F1F5F9] text-[#64748B] border-[#E2E8F0]"
      }`}
    >
      {status}
    </span>
  );
};

export const DemoBadge: React.FC = () => (
  <span className="inline-flex items-center px-2 py-0.5 text-[10px] font-mono font-semibold uppercase tracking-wider bg-[#D97706]/10 text-[#D97706] border border-[#D97706]/30 rounded">
    SYNTHETIC DEMO
  </span>
);
