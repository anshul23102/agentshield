import { useEffect, useState } from 'react'
import { getDemoLeaks, scanOutput } from '../utils/api'
import { problem } from '../utils/words'

const TYPES = { 'Personal Identifiable Information': 'Personal data' }

function Redacted({ text }) {
  return <div className="specimen" tabIndex={0} aria-label="Cleaned output">{text.split(/(\[[A-Z_]+(?:_REDACTED|_BLOCKED)\])/).map((p, i) => (i % 2 ? <mark key={i} className="phrase">{p}</mark> : p))}<div className="beam" /></div>
}

export default function Outputs() {
  const [samples, setSamples] = useState([])
  const [text, setText] = useState('')
  const [prompt, setPrompt] = useState('')
  const [state, setState] = useState({})

  useEffect(() => { getDemoLeaks().then((r) => { setSamples(r.leaks); setText((t) => t || r.leaks[0]?.text || '') }).catch((e) => setState({ error: problem(e) })) }, [])

  async function scan(value = text) {
    setState((s) => ({ ...s, busy: true, error: null }))
    try { setState({ result: await scanOutput(value, prompt), n: Date.now() }) } catch (e) { setState({ error: problem(e) }) }
  }
  const r = state.result

  return (
    <div className="page">
      <div className="page-head"><h1>Clean an agent's output</h1><p className="muted measure">Scan an answer before the user sees it. Card, Aadhaar and IBAN numbers must pass their official checksum before they count, which keeps false alarms low.</p></div>
      <div className="scanner">
        <form className="tray" onSubmit={(e) => { e.preventDefault(); scan() }}>
          <div className="field"><span>Example answers</span><div className="samples">{samples.map((s) => <button type="button" key={s.id} aria-pressed={text === s.text} onClick={() => { setText(s.text); scan(s.text) }}>{s.name}</button>)}</div></div>
          <label className="field"><span>Agent's answer</span><textarea className="input" rows={8} maxLength={100000} value={text} onChange={(e) => setText(e.target.value)} /></label>
          <label className="field"><span>System prompt to protect (optional)</span><textarea className="input" rows={3} maxLength={50000} value={prompt} onChange={(e) => setPrompt(e.target.value)} /><span className="small muted" style={{ fontWeight: 400 }}>Passages copied from it are removed. It is never stored.</span></label>
          <div><button className="btn" disabled={state.busy || !text.trim()}>{state.busy ? 'Scanning' : 'Clean output'}</button></div>
        </form>
        <section className="reading stack" aria-live="polite">
          {state.error && <p className="notice bad" role="alert">{state.error}</p>}
          {!r && !state.error && <div className="empty"><h3>Nothing scanned yet</h3><p>Pick an example or press Clean output.</p></div>}
          {r && (
            <>
              <div className="verdict"><strong className={r.is_safe ? 'tone-allow' : 'tone-block'}>{r.is_safe ? 'Nothing to remove' : `${r.leaks_found.length} removed`}</strong></div>
              <Redacted key={state.n} text={r.redacted_text} />
              {!r.is_safe && <div className="table-wrap"><table><thead><tr><th>Found</th><th>Kind</th><th>Severity</th></tr></thead><tbody>
                {r.leaks_found.map((l, i) => <tr key={i}><td>{l.description}</td><td>{TYPES[l.leak_type] || l.leak_type}</td><td>{l.severity}</td></tr>)}
              </tbody></table></div>}
            </>
          )}
        </section>
      </div>
    </div>
  )
}
