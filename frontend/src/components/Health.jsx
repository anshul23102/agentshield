import { useCallback, useEffect, useRef, useState } from 'react'
import { useLive } from '../hooks/useLive'
import { getStatus } from '../utils/api'

const PROVIDER = { github_models: 'GitHub Models', groq: 'Groq', openrouter: 'OpenRouter' }

function judgeState(s) {
  if (!s.llm_available) return ['idle', 'Not set up. Unsure texts are held for a check.']
  const { requests = 0, ok = 0 } = s.llm_stats || {}
  if (requests > 0 && ok === 0) return ['bad', 'Not answering. The three local layers keep working.']
  return ['good', requests ? `${ok} of ${requests} questions answered since the last start` : 'Ready. Not needed yet.']
}

/** What is running, what is not, and what that means for the person looking. */
export default function Health() {
  const { connected } = useLive()
  const [open, setOpen] = useState(false)
  const [data, setData] = useState({})
  const box = useRef(null)
  const button = useRef(null)

  const load = useCallback(async () => {
    const t = performance.now()
    try { const s = await getStatus(); setData({ s, ms: Math.round(performance.now() - t) }) } catch { setData({ error: true }) }
  }, [])
  useEffect(() => { if (open) load() }, [open, connected, load])
  useEffect(() => {
    if (!open) return undefined
    const away = (e) => { if (!box.current?.contains(e.target)) setOpen(false) }
    const key = (e) => { if (e.key === 'Escape') { setOpen(false); button.current?.focus() } }
    document.addEventListener('pointerdown', away)
    document.addEventListener('keydown', key)
    return () => { document.removeEventListener('pointerdown', away); document.removeEventListener('keydown', key) }
  }, [open])

  const { s, ms, error } = data
  const rows = s ? [
    ['Server', 'good', `Answered in ${ms} ms`],
    ['Live feed', connected ? 'good' : 'wait', connected ? 'New scans appear by themselves' : 'Reconnecting'],
    ['Uncover and Recognise', 'good', `${s.pattern_count} attack phrases loaded`],
    ['Understand', s.engine?.semantic_model ? 'good' : 'bad', s.engine?.semantic_model ? 'Both models running on this server' : 'The meaning model is missing, so only wording is read'],
    [`Outside judge${PROVIDER[s.llm_provider] ? `, ${PROVIDER[s.llm_provider]}` : ''}`, ...judgeState(s)],
  ] : []

  return (
    <div className="health" ref={box}>
      <button ref={button} className={`pulse ${connected ? 'good' : 'wait'}`} aria-expanded={open} aria-controls="health" onClick={() => setOpen(!open)}>
        <i /><span>{connected ? 'Online' : 'Waking up'}</span>
      </button>
      {open && (
        <div className="glass pop" id="health" role="region" aria-label="System health">
          <h2>System health</h2>
          {error && <p>The server is not answering. The free server sleeps when unused and can take a minute to wake.</p>}
          {!s && !error && <p className="soft" role="status">Checking</p>}
          <ul>{rows.map(([name, tone, line]) => <li key={name} className={tone}><i /><div><strong>{name}</strong><span>{line}</span></div></li>)}</ul>
          <button className="link" onClick={load}>Check again</button>
        </div>
      )}
    </div>
  )
}
