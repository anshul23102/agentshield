import { useEffect, useState } from 'react'
import { Link, NavLink, useLocation } from 'react-router-dom'
import Stage from '../scene/Stage'
import { stage } from '../scene/bus'
import { usePrefs } from '../state/prefs'
import { useScan } from '../state/scan'
import Health from './Health'
import Icon from './Icons'
import Mark from './Mark'
import Palette from './Palette'

export const PAGES = [
  ['/inspect', 'Inspect', 'Read a text the way the engine does'],
  ['/actions', 'Actions', 'Check a tool call before it runs'],
  ['/outputs', 'Outputs', 'Clean an answer before anyone sees it'],
  ['/activity', 'Activity', 'Everything your key has scanned'],
  ['/engine', 'Engine', 'How a verdict is reached, and how good it is'],
  ['/docs', 'Connect', 'Add AgentShield to your agent'],
]
const VIEW = { '/': 'home', '/inspect': 'work', '/actions': 'high', '/outputs': 'calm', '/activity': 'high', '/engine': 'ring0', '/docs': 'calm' }

export default function Shell({ children }) {
  const { pathname } = useLocation()
  const { day, motion, toggleDay, toggleMotion } = usePrefs()
  const { state } = useScan()
  const [menu, setMenu] = useState(false)

  useEffect(() => {
    stage.set({ view: VIEW[pathname] || 'calm', focus: -1 })
    window.scrollTo({ top: 0, behavior: 'instant' })
    const page = PAGES.find(([to]) => to === pathname)
    document.title = page ? `${page[1]} | AgentShield` : 'AgentShield: see what a text is really telling your AI agent'
  }, [pathname])

  useEffect(() => {
    const key = (e) => { if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') { e.preventDefault(); setMenu((m) => !m) } }
    // Light on every pane of glass follows the pointer, and the pane leans towards it.
    // One listener serves them all. A pane being typed in stays still.
    let last = null
    const rest = (g) => { g?.style.setProperty('--rx', '0deg'); g?.style.setProperty('--ry', '0deg') }
    const light = (e) => {
      const pane = e.pointerType === 'mouse' && stage.state.motion ? e.target.closest?.('.glass:not(.nav, .palette, .pop, .loupe)') : null
      if (pane !== last) { rest(last); last = pane }
      if (pane) {
        const b = pane.getBoundingClientRect(), still = pane.contains(document.activeElement) && document.activeElement.matches('input, textarea')
        const lean = still ? 0 : Math.min(7, 2200/Math.max(b.width, b.height))
        pane.style.setProperty('--ry', `${((e.clientX - b.left)/b.width - 0.5)*lean}deg`)
        pane.style.setProperty('--rx', `${(0.5 - (e.clientY - b.top)/b.height)*lean}deg`)
      }
      const g = e.target.closest?.('.glass, .btn')
      if (!g) return
      const r = g.getBoundingClientRect()
      g.style.setProperty('--mx', `${e.clientX - r.left}px`)
      g.style.setProperty('--my', `${e.clientY - r.top}px`)
    }
    window.addEventListener('keydown', key)
    window.addEventListener('pointermove', light, { passive: true })
    return () => { window.removeEventListener('keydown', key); window.removeEventListener('pointermove', light) }
  }, [])

  return (
    <>
      <Stage />
      <a className="skip" href="#main">Skip to content</a>
      <header className="bar" data-verdict={state.busy ? undefined : state.result?.action}>
        <Link to="/" className="brand" aria-label="AgentShield, home"><Mark /><span>AgentShield</span></Link>
        <nav className="nav glass" aria-label="Main">{PAGES.map(([to, label]) => <NavLink key={to} to={to}>{label}</NavLink>)}</nav>
        <div className="tools">
          <button className="tool wide" onClick={() => setMenu(true)} aria-label="Open the command menu"><Icon name="search" size={18} /><kbd>{/Mac|iP/.test(navigator.platform) ? '⌘K' : 'Ctrl K'}</kbd></button>
          <button className="tool sky" onClick={toggleDay} aria-label={day ? 'Switch to night' : 'Switch to day'} title={day ? 'Switch to night' : 'Switch to day'}><Icon name={day ? 'moon' : 'sun'} /></button>
          <Health />
        </div>
      </header>
      <main id="main" tabIndex={-1} key={pathname}>{children}</main>
      <footer className="foot">
        <p>AgentShield is open source under the MIT license. <a href="https://github.com/anshul23102/agentshield">Read the code</a></p>
        <button className="link" onClick={toggleMotion}>{motion ? 'Turn motion off' : 'Turn motion on'}</button>
      </footer>
      <Palette open={menu} onClose={() => setMenu(false)} />
    </>
  )
}
