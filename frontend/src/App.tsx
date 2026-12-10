import { Route, Routes } from "react-router-dom"

import { AppLayout } from "@/layout/AppLayout"
import { AuditLogPage } from "@/pages/AuditLogPage"
import { DashboardPage } from "@/pages/DashboardPage"
import { LiveTrafficPage } from "@/pages/LiveTrafficPage"
import { NotFoundPage } from "@/pages/NotFoundPage"
import { SettingsPage } from "@/pages/SettingsPage"
import { SimulatorPage } from "@/pages/SimulatorPage"
import { SystemHealthPage } from "@/pages/SystemHealthPage"
import { ApprovalsPage } from "@/pages/ApprovalsPage"

export default function App() {
  return (
    <Routes>
      <Route element={<AppLayout />}>
        <Route index element={<DashboardPage />} />
        <Route path="simulate" element={<SimulatorPage />} />
        <Route path="live" element={<LiveTrafficPage />} />
        <Route path="audit" element={<AuditLogPage />} />
        <Route path="health" element={<SystemHealthPage />} />
        <Route path="approvals" element={<ApprovalsPage />} />
        <Route path="settings" element={<SettingsPage />} />
        <Route path="*" element={<NotFoundPage />} />
      </Route>
    </Routes>
  )
}
