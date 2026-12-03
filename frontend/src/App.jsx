import React from "react";
import { BrowserRouter, Navigate, Route, Routes } from "react-router-dom";
import Layout from "./components/Layout";
import { AuthProvider, useAuth } from "./context/AuthContext";
import DashboardPage from "./pages/DashboardPage";
import EvidencePage from "./pages/EvidencePage";
import LiveAnalysisPage from "./pages/LiveAnalysisPage";
import LoginPage from "./pages/LoginPage";
import MLDetectionPage from "./pages/MLDetectionPage";
import OfflineAnalysisPage from "./pages/OfflineAnalysisPage";
import ReportsPage from "./pages/ReportsPage";
import SettingsPage from "./pages/SettingsPage";
import SuspiciousActivitiesPage from "./pages/SuspiciousActivitiesPage";

function ProtectedRoute({ children }) {
  const { user, loading } = useAuth();
  if (loading) {
    return (
      <div className="min-h-screen bg-[#060913] flex items-center justify-center text-sm text-slate-400">
        Verifying forensic session...
      </div>
    );
  }
  if (!user) {
    return <Navigate to="/login" replace />;
  }
  return children;
}

export default function App() {
  return (
    <AuthProvider>
      <BrowserRouter>
        <Routes>
          <Route path="/login" element={<LoginPage />} />
          <Route
            path="/"
            element={
              <ProtectedRoute>
                <Layout />
              </ProtectedRoute>
            }
          >
            <Route index element={<DashboardPage />} />
            <Route path="offline-analysis" element={<OfflineAnalysisPage />} />
            <Route path="live-analysis" element={<LiveAnalysisPage />} />
            <Route path="ml-detection" element={<MLDetectionPage />} />
            <Route path="suspicious-activities" element={<SuspiciousActivitiesPage />} />
            <Route path="evidence" element={<EvidencePage />} />
            <Route path="reports" element={<ReportsPage />} />
            <Route path="settings" element={<SettingsPage />} />
          </Route>
        </Routes>
      </BrowserRouter>
    </AuthProvider>
  );
}
