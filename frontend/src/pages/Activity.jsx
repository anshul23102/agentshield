import { Fragment, useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import { useLive } from '../hooks/useLive'
import { clearLLMCache, getAnalytics, hasAdminAccess, resetSessions, toggleDemoTraffic } from '../utils/api'
import { VERDICT, clock, problem } from '../utils/words'

const FILTERS = [['all', 'Everything'], ['block', 'Stopped'], ['warn', 'To check'], ['allow', 'Passed']]

function Days({ days }) {
  const list = [...days].reverse()
  const top = Math.max(1, ...list.map((d) => d.total))
  return (
    <div className="days" role="img" aria-label={list.map((d) => `${d.date}: ${d.blocked} stopped, ${d.warned} to check, ${d.allowed} passed`).join('. ')}>
      {list.map((d) => (
        <div key={d.date}>
          <span>{d.total}</span>
          <i className="c-block" style={{ height: `${(d.blocked / top) * 68}%` }} />
          <i className="c-warn" style={{ height: `${(d.warned / top) * 68}%` }} />
          <i className="c-allow" style={{ height: `${(d.allowed / top) * 68}%` }} />
          <span>{new Date(`${d.date}T12:00:00Z`).toLocaleDateString([], { day: 'numeric', month: 'short' })}</span>
        </div>
      ))}
    </div>
  )
}

function Admin() {
  const [note, setNote] = useState('')
  const run = (fn) => () => fn().then((r) => setNote(r.message)).catch((e) => setNote(problem(e)))
  return (
    <div className="sheet stack">
      <h2>Local admin tools</h2>
      <div className="tray-row">
        <button className="btn btn-quiet" onClick={run(toggleDemoTraffic)}>Turn sample traffic on or off</button>
        <button className="btn btn-quiet" onClick={run(clearLLMCache)}>Clear judge cache</button>
        <button className="btn btn-quiet" onClick={() => window.confirm('Forget every session, for all API keys?') && run(resetSessions)()}>Forget all sessions</button>
      </div>
      {note && <p role="status">{note}</p>}
    </div>
  )
}

export default function Activity() {
  const { events, revision } = useLive()
  const [stats, setStats] = useState(null)
  const [error, setError] = useState(null)
  const [filter, setFilter] = useState('all')
  const [open, setOpen] = useState(null)

  // Each event changes the totals. Wait for a pause, so a burst costs one request.
  useEffect(() => {
    const t = setTimeout(() => getAnalytics().then((a) => { setStats(a); setError(null) }).catch((e) => setError(problem(e))), revision ? 1500 : 0)
    return () => clearTimeout(t)
  }, [revision])

  const shown = events.filter((e) => filter === 'all' || (e.type !== 'leak_event' && e.action === filter))
  const t = stats?.totals
  const empty = stats && !t.total && !events.length

  return (
    <div className="page">
      <div className="page-head"><h1>Activity</h1><p className="muted measure">What your API key has scanned in the last 30 days. New scans appear by themselves. Personal data is removed before a preview is stored.</p></div>
      {error && <p className="notice bad" role="alert" style={{ marginBottom: 24 }}>{error}</p>}
      {empty ? (
        <div className="sheet empty"><h3>No scans yet</h3><p>Scan a text and it will show up here straight away.</p><p><Link className="btn" to="/inspect">Inspect text</Link></p></div>
      ) : (
        <>
          {t && (
            <dl className="tally">
              <div><dt>Texts scanned</dt><dd>{t.total}</dd></div>
              <div><dt>Stopped</dt><dd className="tone-block">{t.blocked}</dd></div>
              <div><dt>To check by hand</dt><dd className="tone-warn">{t.warned}</dd></div>
              <div><dt>Passed</dt><dd className="tone-allow">{t.allowed}</dd></div>
              <div><dt>Leaks removed from outputs</dt><dd>{stats.output_leaks.leaks}</dd></div>
            </dl>
          )}
          <div className="split wide-left">
            <section className="sheet stack">
              <div className="verdict"><h2>Latest scans</h2>
                <div className="samples" role="group" aria-label="Filter by verdict">
                  {FILTERS.map(([v, label]) => <button key={v} aria-pressed={filter === v} onClick={() => setFilter(v)}>{label}</button>)}
                </div>
              </div>
              {shown.length === 0 ? <p className="muted">Nothing matches this filter.</p> : (
                <div className="table-wrap"><table>
                  <thead><tr><th>Text</th><th>Verdict</th><th className="num">Trust</th><th className="num hide-small">Time</th></tr></thead>
                  <tbody>
                    {shown.slice(0, 50).map((e) => {
                      const leak = e.type === 'leak_event'
                      return (
                        <Fragment key={e.key}>
                          <tr>
                            <td>{leak ? `Agent output with ${e.leak_count} ${e.leak_count === 1 ? 'leak' : 'leaks'}: ${Object.keys(e.leak_summary).join(', ')}`
                              : <button className="row-btn" aria-expanded={open === e.key} onClick={() => setOpen(open === e.key ? null : e.key)}>{e.input_preview.slice(0, 120)}</button>}</td>
                            <td className={`tone-${leak ? 'warn' : e.action}`} style={{ whiteSpace: 'nowrap', fontWeight: 600 }}>{VERDICT[e.action]}</td>
                            <td className="num">{leak ? e.risk_score : e.trust_score}</td>
                            <td className="num hide-small">{clock(e.timestamp)}</td>
                          </tr>
                          {open === e.key && <tr><td colSpan={4} className="muted">{e.reasoning}.{e.threat_category ? ` Type: ${e.threat_category}.` : ''}{e.source === 'demo' ? ' This is sample traffic.' : ''}</td></tr>}
                        </Fragment>
                      )
                    })}
                  </tbody>
                </table></div>
              )}
            </section>
            <div className="stack" style={{ '--gap': '24px' }}>
              {stats?.daily_trend.length > 0 && <section className="sheet stack"><h2>By day</h2><Days days={stats.daily_trend} /></section>}
              {stats?.categories.length > 0 && (
                <section className="sheet stack"><h2>What was found</h2>
                  <table><tbody>{stats.categories.map((c) => <tr key={c.threat_category}><td>{c.threat_category}</td><td className="num">{c.count}</td></tr>)}</tbody></table>
                </section>
              )}
            </div>
          </div>
        </>
      )}
      {hasAdminAccess && <div style={{ marginTop: 24 }}><Admin /></div>}
    </div>
  )
}
