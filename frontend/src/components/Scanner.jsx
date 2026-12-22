import { useEffect, useRef, useState } from 'react'
import { SAMPLES } from '../data/samples'
import { inspect } from '../utils/api'
import { SOURCES, problem } from '../utils/words'
import Reading from './Reading'

const newSession = () => `web-${crypto.randomUUID()}`

export default function Scanner({ conversation = false }) {
  const [text, setText] = useState(SAMPLES[0].text)
  const [source, setSource] = useState('user')
  const [keep, setKeep] = useState(false)
  const [judge, setJudge] = useState(true)
  const [session, setSession] = useState(newSession)
  const [turns, setTurns] = useState(0)
  const [state, setState] = useState({})
  const [slow, setSlow] = useState(false)
  const request = useRef(0)

  useEffect(() => {
    if (!state.busy) { setSlow(false); return undefined }
    const t = setTimeout(() => setSlow(true), 4000)
    return () => clearTimeout(t)
  }, [state.busy])

  async function scan(value = text, from = source) {
    if (!value.trim()) return
    const id = ++request.current
    const sid = keep ? session : newSession()
    setState((s) => ({ ...s, busy: true, error: null }))
    try {
      const result = await inspect(value, { sessionId: sid, skipLlm: !judge, source: from })
      if (id !== request.current) return // a newer scan has started
      setState({ result, scanned: value, id })
      if (keep) setTurns((n) => n + 1)
    } catch (err) {
      if (id === request.current) setState({ error: problem(err) })
    }
  }

  function load(sample) {
    setText(sample.text)
    setSource(sample.source)
    scan(sample.text, sample.source)
  }

  return (
    <div className="scanner">
      <form className="tray" onSubmit={(e) => { e.preventDefault(); scan() }}>
        <div className="field">
          <span id="samples">Try one of these, or write your own</span>
          <div className="samples" role="group" aria-labelledby="samples">
            {SAMPLES.map((s) => <button type="button" key={s.name} aria-pressed={text === s.text} onClick={() => load(s)}>{s.name}</button>)}
          </div>
        </div>
        <label className="field">
          <span>Text the agent is about to read</span>
          <textarea className="input" rows={conversation ? 12 : 9} maxLength={50000} value={text} onChange={(e) => setText(e.target.value)}
            onKeyDown={(e) => { if (e.key === 'Enter' && (e.metaKey || e.ctrlKey)) { e.preventDefault(); scan() } }} />
        </label>
        <label className="field">
          <span>Where it came from</span>
          <select className="input" value={source} onChange={(e) => setSource(e.target.value)}>
            {SOURCES.map(([v, label]) => <option key={v} value={v}>{label}</option>)}
          </select>
          <span className="muted small" style={{ fontWeight: 400 }}>{source === 'user' ? 'A user may give the assistant instructions.' : 'Fetched content should inform, not give orders, so it is judged more strictly.'}</span>
        </label>
        {conversation && (
          <div className="stack" style={{ '--gap': '8px' }}>
            <label className="check"><input type="checkbox" checked={judge} onChange={(e) => setJudge(e.target.checked)} />Ask the LLM judge when unsure</label>
            <label className="check"><input type="checkbox" checked={keep} onChange={(e) => { setKeep(e.target.checked); setSession(newSession()); setTurns(0) }} />Treat scans as one conversation</label>
            {keep && <p className="small muted">{turns} {turns === 1 ? 'message' : 'messages'} so far. <button type="button" className="row-btn" style={{ textDecoration: 'underline' }} onClick={() => { setSession(newSession()); setTurns(0) }}>Start over</button></p>}
          </div>
        )}
        <div><button className="btn" disabled={state.busy || !text.trim()}>{state.busy ? 'Scanning' : 'Scan text'}</button></div>
      </form>
      <section className="reading" aria-label="Scan result">
        {state.error && <p className="notice bad" role="alert">{state.error}</p>}
        {slow && <p className="notice" role="status">Still waiting. The free server sleeps when unused and can take up to a minute to wake.</p>}
        {state.result
          ? <Reading key={state.id} text={state.scanned} result={state.result} />
          : !state.error && !slow && <div className="empty"><h3>{state.busy ? 'Scanning' : 'Nothing scanned yet'}</h3><p>{state.busy ? '' : 'Pick a sample or press Scan text to see what the engine finds.'}</p></div>}
      </section>
    </div>
  )
}
