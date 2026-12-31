import { useEffect, useState } from 'react'
import { Navigate, Route, Routes } from 'react-router-dom'
import { clearToken, getToken, verifyToken } from './api'
import { Layout } from './components/Layout'
import { Spinner } from './components/Cards'
import { Login } from './pages/Login'
import { OverviewPage } from './pages/Overview'
import { WireguardPage } from './pages/Wireguard'
import { AnonymityPage } from './pages/Anonymity'
import { IdentityPage } from './pages/Identity'
import { DnsPage } from './pages/Dns'
import { BrowsersPage } from './pages/Browsers'
import { ExposurePage } from './pages/Exposure'
import { TracePage } from './pages/Trace'
import { SessionPage } from './pages/Session'
import { ServicesPage } from './pages/Services'
import { CompatibilityPage } from './pages/Compatibility'
import { PresetsPage } from './pages/Presets'
import { AdvisorPage } from './pages/Advisor'
import { UpdatesPage } from './pages/Updates'
import { GuidePage } from './pages/Guide'
import { useT } from './i18n'

export function App() {
  const { t } = useT()
  const [checking, setChecking] = useState(() => Boolean(getToken()))
  const [authed, setAuthed] = useState(false)

  useEffect(() => {
    const tk = getToken()
    if (!tk) return
    let alive = true
    verifyToken(tk)
      .then((ok) => {
        if (!alive) return
        if (!ok) clearToken()
        setAuthed(ok)
      })
      .catch(() => alive && setAuthed(false))
      .finally(() => alive && setChecking(false))
    return () => {
      alive = false
    }
  }, [])

  if (checking) return <Spinner label={t('جارٍ التحقق من الجلسة…')} />
  if (!authed) return <Login onDone={() => setAuthed(true)} />

  return (
    <Routes>
      <Route element={<Layout />}>
        <Route index element={<OverviewPage />} />
        <Route path="wireguard" element={<WireguardPage />} />
        <Route path="anonymity" element={<AnonymityPage />} />
        <Route path="identity" element={<IdentityPage />} />
        <Route path="dns" element={<DnsPage />} />
        <Route path="browsers" element={<BrowsersPage />} />
        <Route path="exposure" element={<ExposurePage />} />
        <Route path="trace" element={<TracePage />} />
        <Route path="session" element={<SessionPage />} />
        <Route path="services" element={<ServicesPage />} />
        <Route path="compatibility" element={<CompatibilityPage />} />
        <Route path="presets" element={<PresetsPage />} />
        <Route path="advisor" element={<AdvisorPage />} />
        <Route path="updates" element={<UpdatesPage />} />
        <Route path="guide" element={<GuidePage />} />
      </Route>
      <Route path="*" element={<Navigate to="/" replace />} />
    </Routes>
  )
}
