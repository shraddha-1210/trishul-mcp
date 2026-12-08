import { Route, Routes } from "react-router-dom"

import { AppLayout } from "@/layout/AppLayout"
import { AuditLogPage } from "@/pages/AuditLogPage"
import { DashboardPage } from "@/pages/DashboardPage"
import { LiveTrafficPage } from "@/pages/LiveTrafficPage"
import { NotFoundPage } from "@/pages/NotFoundPage"
import { SettingsPage } from "@/pages/SettingsPage"
import { SimulatorPage } from "@/pages/SimulatorPage"

export default function App() {
  return (
    <Routes>
      <Route element={<AppLayout />}>
        <Route index element={<DashboardPage />} />
        <Route path="simulate" element={<SimulatorPage />} />
        <Route path="live" element={<LiveTrafficPage />} />
        <Route path="audit" element={<AuditLogPage />} />
        <Route path="settings" element={<SettingsPage />} />
        <Route path="*" element={<NotFoundPage />} />
      </Route>
    </Routes>
  )
}
