import { useEffect, useMemo, useState } from 'react'
import { Link } from 'react-router-dom'
import { useLive } from '../hooks/useLive'
import { clearLLMCache, getAnalytics, hasAdminAccess, resetSessions, toggleDemoTraffic } from '../utils/api'
import { VERDICT, clock, problem } from '../utils/words'

const FILTERS = [['all', 'Everything'], ['block', 'Stopped'], ['warn', 'To check'], ['allow', 'Passed']]
const isLeak = (e) => e.type === 'leak_event'
const line = (e) => (isLeak(e) ? `Agent output with ${e.leak_count} ${e.leak_count === 1 ? 'leak' : 'leaks'}: ${Object.keys(e.leak_summary).join(', ')}` : e.input_preview)
const when = (s) => { const d = new Date(s*1000); return d.toDateString() === new Date().toDateString() ? clock(s) : d.toLocaleDateString([], { day: 'numeric', month: 'short' }) }

const rise = (trust) => `${8 + trust*0.84}%`

/** Every scan is a light: newer to the right, more trusted higher up. */
function Field({ events, open, onOpen }) {
  const list = [...events].reverse()
  return (
    <div className="field-of-lights" role="group" aria-label="Scans in order, newest on the right, higher means more trusted">
      <span style={{ bottom: rise(60) }}>60</span><span style={{ bottom: rise(30) }}>30</span>
      {list.map((e, i) => (
        <button key={e.key} className={`tone-${isLeak(e) ? 'warn' : e.action} ${open === e.key ? 'on' : ''}`} onClick={() => onOpen(open === e.key ? null : e.key)}
          style={{ left: `${list.length > 1 ? 2 + i/(list.length - 1)*96 : 50}%`, bottom: rise(isLeak(e) ? 100 - e.risk_score : e.trust_score) }} aria-label={`${VERDICT[e.action] || 'Leak'}: ${line(e).slice(0, 80)}`} />
      ))}
    </div>
  )
}

function Admin() {
  const [note, setNote] = useState('')
  const run = (fn) => () => fn().then((r) => setNote(r.message)).catch((e) => setNote(problem(e)))
  return (
    <section className="admin">
      <h2>Local admin tools</h2>
      <div className="row"><button className="btn ghost" onClick={run(toggleDemoTraffic)}>Sample traffic on or off</button><button className="btn ghost" onClick={run(clearLLMCache)}>Clear judge cache</button>
        <button className="btn ghost" onClick={() => window.confirm('Forget every session, for all API keys?') && run(resetSessions)()}>Forget all sessions</button></div>
      {note && <p role="status">{note}</p>}
    </section>
  )
}

export default function Activity() {
  const { events, revision } = useLive()
  const [stats, setStats] = useState(null)
  const [error, setError] = useState(null)
  const [filter, setFilter] = useState('all')
  const [query, setQuery] = useState('')
  const [open, setOpen] = useState(null)

  // Each event changes the totals. Wait for a pause, so a burst costs one request.
  useEffect(() => {
    const t = setTimeout(() => getAnalytics().then((a) => { setStats(a); setError(null) }).catch((e) => setError(problem(e))), revision ? 1500 : 0)
    return () => clearTimeout(t)
  }, [revision])

  const shown = useMemo(() => {
    const q = query.trim().toLowerCase()
    return events.filter((e) => (filter === 'all' || (!isLeak(e) && e.action === filter)) && (!q || line(e).toLowerCase().includes(q)))
  }, [events, filter, query])
  const t = stats?.totals
  const empty = stats && !t.total && !events.length

  return (
    <div className="page">
      <h1>Activity</h1>
      {error && <p className="notice bad" role="alert">{error}</p>}
      {empty ? (
        <div className="empty center"><h2>Quiet so far</h2><p>Scan a text and it lights up here straight away.</p><Link className="btn" to="/inspect">Inspect a text</Link></div>
      ) : (
        <>
          {t && <p className="tale">In the last 30 days your key scanned <strong>{t.total.toLocaleString()}</strong> {t.total === 1 ? 'text' : 'texts'}. <strong className="tone-block">{t.blocked.toLocaleString()}</strong> stopped, <strong className="tone-warn">{t.warned.toLocaleString()}</strong> held for a check, <strong className="tone-allow">{t.allowed.toLocaleString()}</strong> passed{stats.output_leaks.leaks ? <>, and <strong>{stats.output_leaks.leaks.toLocaleString()}</strong> {stats.output_leaks.leaks === 1 ? 'leak' : 'leaks'} removed from outputs</> : ''}.</p>}
          <div className="row between">
            <div className="seg" role="group" aria-label="Filter by verdict">{FILTERS.map(([v, label]) => <button key={v} aria-pressed={filter === v} onClick={() => setFilter(v)}>{label}</button>)}</div>
            <input className="search" type="search" value={query} onChange={(e) => setQuery(e.target.value)} placeholder="Find a scan" aria-label="Find a scan" />
          </div>
          {shown.length > 0 && <Field events={shown} open={open} onOpen={setOpen} />}
          <div className="ledger">
            <ul className="log">
              {shown.slice(0, 50).map((e) => (
                <li key={e.key} className={open === e.key ? 'open' : ''}>
                  <button aria-expanded={open === e.key} onClick={() => setOpen(open === e.key ? null : e.key)}>
                    <b className={`tone-${isLeak(e) ? 'warn' : e.action}`}>{VERDICT[e.action] || 'Cleaned'}</b><span>{line(e)}</span><time>{when(e.timestamp)}</time>
                  </button>
                  {open === e.key && <p>{isLeak(e) ? 'Secrets were removed before the answer was shown.' : `${e.reasoning}.`}{e.threat_category ? ` Type: ${e.threat_category}.` : ''}{!isLeak(e) ? ` Trust ${e.trust_score} of 100.` : ''}{e.source === 'demo' ? ' This is sample traffic.' : ''}</p>}
                </li>
              ))}
              {!shown.length && <li className="soft">Nothing matches. Change the filter or the search.</li>}
            </ul>
            {stats?.categories.length > 0 && (
              <aside><h2>What was found</h2><ul className="kinds">{stats.categories.map((c) => <li key={c.threat_category} style={{ '--share': c.count/stats.categories[0].count }}><span>{c.threat_category}</span><b>{c.count}</b></li>)}</ul>
                <p className="small soft">Personal data is removed before a preview is stored.</p></aside>
            )}
          </div>
        </>
      )}
      {hasAdminAccess && <Admin />}
    </div>
  )
}
