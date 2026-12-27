import { useEffect, useRef, useState } from 'react'
import { getDemoLeaks, scanOutput } from '../utils/api'
import { problem } from '../utils/words'

const TYPES = { 'Personal Identifiable Information': 'Personal data' }
const nice = (tag) => tag.slice(1, -1).replace(/_(REDACTED|BLOCKED)$/, '').replace(/_/g, ' ').toLowerCase()

function Redacted({ text }) {
  return <div className="paper solo" tabIndex={0} aria-label="Cleaned answer">{text.split(/(\[[A-Z_]+(?:_REDACTED|_BLOCKED)\])/).map((p, i) => (i % 2 ? <mark key={i} className="gone">{nice(p)} removed</mark> : p))}</div>
}

export default function Outputs() {
  const [samples, setSamples] = useState([])
  const [text, setText] = useState('')
  const [prompt, setPrompt] = useState('')
  const [state, setState] = useState({})
  const [copied, setCopied] = useState(false)
  const latest = useRef(0) // a slow old answer must not replace a newer one

  useEffect(() => { getDemoLeaks().then((r) => { setSamples(r.leaks); setText((t) => t || r.leaks[0]?.text || '') }).catch((e) => setState({ error: problem(e) })) }, [])

  async function scan(value = text) {
    const id = ++latest.current
    setState((s) => ({ ...s, busy: true, error: null }))
    let next
    try { next = { result: await scanOutput(value, prompt), n: id } } catch (e) { next = { error: problem(e) } }
    if (id === latest.current) setState(next)
  }
  const r = state.result
  const copy = () => navigator.clipboard.writeText(r.redacted_text).then(() => { setCopied(true); setTimeout(() => setCopied(false), 1600) }).catch(() => {})

  return (
    <div className="page">
      <h1>Clean an output</h1>
      <p className="lead">The last door. Card, Aadhaar and IBAN numbers must pass their official checksum before they count, so ordinary numbers are left alone.</p>
      <div className="bench">
        <form className="scanner glass full" onSubmit={(e) => { e.preventDefault(); scan() }}>
          <div className="chips" role="group" aria-label="Example answers">{samples.map((s) => <button type="button" key={s.id} aria-pressed={text === s.text} onClick={() => { setText(s.text); scan(s.text) }}>{s.name}</button>)}</div>
          <label className="field"><span>What your agent is about to say</span><textarea rows={8} maxLength={100000} value={text} onChange={(e) => setText(e.target.value)} /></label>
          <label className="field"><span>System prompt to protect, if any</span><textarea rows={3} maxLength={50000} value={prompt} onChange={(e) => setPrompt(e.target.value)} /><small>Passages copied from it are removed. It is never stored.</small></label>
          <button className={`btn go ${state.busy ? 'busy' : ''}`} disabled={state.busy || !text.trim()}>{state.busy ? 'Reading' : 'Clean output'}</button>
        </form>
        <section className="side" aria-live="polite" aria-label="Cleaned answer">
          {state.error && <p className="notice bad" role="alert">{state.error}</p>}
          {!r && !state.error && <div className="empty"><h2>Nothing slips out</h2><p>Choose an example or paste an answer. You will get back the same text without the secrets.</p></div>}
          {r && (
            <div className="reading glass" key={state.n}>
              <div className="verdict"><div><strong className={r.is_safe ? 'tone-allow' : 'tone-block'}>{r.is_safe ? 'Clean' : `${r.leaks_found.length} removed`}</strong><p>{r.is_safe ? 'Nothing in this answer needs to be hidden.' : 'This is what the user would see.'}</p></div></div>
              <Redacted text={r.redacted_text} />
              <button className="link" onClick={copy}>{copied ? 'Copied' : 'Copy the clean text'}</button>
              {!r.is_safe && <dl className="facts">{r.leaks_found.map((l, i) => <div key={i}><dt>{TYPES[l.leak_type] || l.leak_type}</dt><dd>{l.description}, {l.severity.toLowerCase()} severity</dd></div>)}</dl>}
            </div>
          )}
        </section>
      </div>
    </div>
  )
}
