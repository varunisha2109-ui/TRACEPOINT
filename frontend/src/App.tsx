import React from "react";
import { BrowserRouter, Route, Routes } from "react-router-dom";
import { Layout } from "./components/Layout";
import { WorkspaceProvider } from "./context/WorkspaceContext";
import { AnalysisCenter } from "./pages/AnalysisCenter";
import { ArtifactExplorer } from "./pages/ArtifactExplorer";
import { ChainOfCustody } from "./pages/ChainOfCustody";
import { CommandCenter } from "./pages/CommandCenter";
import { DetectionRuleLab } from "./pages/DetectionRuleLab";
import { EvidenceManager } from "./pages/EvidenceManager";
import { FindingsAlerts } from "./pages/FindingsAlerts";
import { ForensicCopilot } from "./pages/ForensicCopilot";
import { InvestigationReplay } from "./pages/InvestigationReplay";
import { Investigations } from "./pages/Investigations";
import { IocIntelligence } from "./pages/IocIntelligence";
import { RelationshipExplorer } from "./pages/RelationshipExplorer";
import { ReportStudio } from "./pages/ReportStudio";
import { SettingsPage } from "./pages/Settings";
import { TimelineReconstruction } from "./pages/TimelineReconstruction";

export function App() {
  return (
    <BrowserRouter>
      <WorkspaceProvider>
        <Layout>
          <Routes>
            <Route path="/" element={<CommandCenter />} />
            <Route path="/investigations" element={<Investigations />} />
            <Route path="/evidence" element={<EvidenceManager />} />
            <Route path="/analysis" element={<AnalysisCenter />} />
            <Route path="/artifacts" element={<ArtifactExplorer />} />
            <Route path="/ioc" element={<IocIntelligence />} />
            <Route path="/findings" element={<FindingsAlerts />} />
            <Route path="/timeline" element={<TimelineReconstruction />} />
            <Route path="/graph" element={<RelationshipExplorer />} />
            <Route path="/copilot" element={<ForensicCopilot />} />
            <Route path="/reports" element={<ReportStudio />} />
            <Route path="/custody" element={<ChainOfCustody />} />
            <Route path="/rules" element={<DetectionRuleLab />} />
            <Route path="/replay" element={<InvestigationReplay />} />
            <Route path="/settings" element={<SettingsPage />} />
          </Routes>
        </Layout>
      </WorkspaceProvider>
    </BrowserRouter>
  );
}

export default App;
