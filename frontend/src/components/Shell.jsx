import { Link, NavLink } from 'react-router-dom'
import { useLive } from '../hooks/useLive'

const PAGES = [['/inspect', 'Inspect'], ['/activity', 'Activity'], ['/outputs', 'Outputs'], ['/actions', 'Actions'], ['/engine', 'Engine'], ['/docs', 'Docs']]

export default function Shell({ children }) {
  const { connected } = useLive()
  return (
    <>
      <a className="skip" href="#main">Skip to content</a>
      <header className="bar">
        <div className="bar-in">
          <Link to="/" className="brand"><img src="/favicon.svg" alt="" />AgentShield</Link>
          <nav className="nav" aria-label="Main">
            {PAGES.map(([to, label]) => <NavLink key={to} to={to}>{label}</NavLink>)}
          </nav>
          <span className={`link-state ${connected ? 'on' : ''}`} role="status">{connected ? 'Server connected' : 'Connecting to server'}</span>
        </div>
      </header>
      <main id="main">{children}</main>
      <footer className="foot">
        <div>
          <span>AgentShield is open source under the MIT license.</span>
          <a href="https://github.com/anshul23102/agentshield">Source code</a>
        </div>
      </footer>
    </>
  )
}
