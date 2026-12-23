import { Suspense, lazy, useEffect } from 'react'
import { BrowserRouter, Navigate, Route, Routes, useLocation } from 'react-router-dom'
import { ErrorBoundary } from 'react-error-boundary'
import Shell from './components/Shell'
import { LiveProvider } from './hooks/useLive'
import Home from './pages/Home'
import { PrefsProvider } from './state/prefs'
import { ScanProvider } from './state/scan'

// After a new deploy the hashed chunk files of the old build disappear, so a tab
// still running the old build fails to load a page. Reload once to pick up the
// new build; the sessionStorage flag prevents a reload loop if the failure is real.
function lazyWithReload(factory) {
  return lazy(() => factory().then((m) => {
    try { sessionStorage.removeItem('chunk-reload') } catch { /* storage unavailable */ }
    return m
  }).catch((err) => {
    let already = true
    try { already = sessionStorage.getItem('chunk-reload') === '1' } catch { /* cannot track, so do not reload */ }
    if (!already) {
      sessionStorage.setItem('chunk-reload', '1')
      window.location.reload()
      return new Promise(() => {})
    }
    throw err
  }))
}

const Inspect = lazyWithReload(() => import('./pages/Inspect'))
const Activity = lazyWithReload(() => import('./pages/Activity'))
const Outputs = lazyWithReload(() => import('./pages/Outputs'))
const Actions = lazyWithReload(() => import('./pages/Actions'))
const Engine = lazyWithReload(() => import('./pages/Engine'))
const Docs = lazyWithReload(() => import('./pages/Docs'))

const MOVED = {
  '/dashboard': '/activity', '/analytics': '/activity', '/simulator': '/inspect',
  '/output-guard': '/outputs', '/intelligence': '/engine', '/pipeline': '/engine',
}

function PageError({ error, resetErrorBoundary }) {
  return (
    <div className="page stack" role="alert">
      <h1>This page stopped working</h1>
      <p className="measure">The rest of AgentShield still runs. Reload this page, or open another one from the menu.</p>
      {error?.message && <p><code>{error.message}</code></p>}
      <button className="btn" onClick={resetErrorBoundary}>Reload this page</button>
    </div>
  )
}

function Pages() {
  const { pathname } = useLocation()
  useEffect(() => { window.scrollTo({ top: 0, behavior: 'instant' }) }, [pathname])
  return (
    <ErrorBoundary FallbackComponent={PageError} resetKeys={[pathname]}>
      <Suspense fallback={<div className="page muted" role="status">Loading</div>}>
        <Routes>
          <Route path="/" element={<Home />} />
          <Route path="/inspect" element={<Inspect />} />
          <Route path="/activity" element={<Activity />} />
          <Route path="/outputs" element={<Outputs />} />
          <Route path="/actions" element={<Actions />} />
          <Route path="/engine" element={<Engine />} />
          <Route path="/docs" element={<Docs />} />
          {Object.entries(MOVED).map(([from, to]) => <Route key={from} path={from} element={<Navigate to={to} replace />} />)}
          <Route path="*" element={<div className="page stack"><h1>Nothing at this address</h1><p>The page may have moved. Every page is in the menu above.</p></div>} />
        </Routes>
      </Suspense>
    </ErrorBoundary>
  )
}

export default function App() {
  return (
    <ErrorBoundary FallbackComponent={PageError}>
      <BrowserRouter>
        <LiveProvider>
          <PrefsProvider><ScanProvider><Shell><Pages /></Shell></ScanProvider></PrefsProvider>
        </LiveProvider>
      </BrowserRouter>
    </ErrorBoundary>
  )
}
