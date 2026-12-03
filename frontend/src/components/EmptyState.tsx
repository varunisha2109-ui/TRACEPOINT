import React from "react";
import type { LucideIcon } from "lucide-react";

interface EmptyStateProps {
  icon: LucideIcon;
  title: string;
  description: string;
  action?: React.ReactNode;
}

export const EmptyState: React.FC<EmptyStateProps> = ({ icon: Icon, title, description, action }) => (
  <div className="tp-panel p-8 flex flex-col items-center justify-center text-center">
    <div className="w-11 h-11 rounded-md bg-[#F1F5F9] border border-[#E2E8F0] flex items-center justify-center mb-3">
      <Icon className="w-5 h-5 text-[#2563EB]" />
    </div>
    <h3 className="text-sm font-semibold text-[#172033] mb-1">{title}</h3>
    <p className="text-xs text-[#64748B] max-w-md mb-4 leading-relaxed">{description}</p>
    {action}
  </div>
);
