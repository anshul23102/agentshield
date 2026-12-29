import { useEffect, useMemo, useState } from 'react'
import Results from '../components/Results'
import { stage } from '../scene/bus'
import { getOutputPatterns, getPatterns, getStatus } from '../utils/api'
import { problem } from '../utils/words'

const LAYERS = [
  ['ring0', 'Uncover', 'Take off the disguise', 'Invisible characters, lookalike letters, Base64, hex, Morse, reversed or spaced-out words and hidden page elements are turned back into plain text. Every layer that turns up is scanned as well, as if it had been written in the open.'],
  ['ring1', 'Recognise', 'Compare with known attacks', 'Phrases collected from real incidents. A match is one piece of evidence: it always earns at least a warning when the phrase is severe, but it cannot stop a text unless the models agree.'],
  ['ring2', 'Understand', 'Read it with two trained models', 'One knows the wording of attacks, the other their meaning. They read the whole text and then a few sentences at a time, so one bad line cannot hide in a long document. Their evidence is weighed with the first two layers into one trust score. If only one of them is worried, the text is held for a check instead of being stopped. In a conversation, messages are also read together.'],
  ['judge', 'Second view', 'Ask from outside, if at all', 'Only when the three layers are unsure, and only if you allow it, an outside LLM gives its opinion. Secrets are masked first. If it does not answer, doubtful text is held, never waved through.'],
]

export default function Engine() {
  const [data, setData] = useState(null)
  const [error, setError] = useState(null)
  const [query, setQuery] = useState('')
  const [at, setAt] = useState(0)

  useEffect(() => { stage.set({ view: LAYERS[at][0], focus: at }) }, [at])
  useEffect(() => {
    Promise.all([getStatus(), getPatterns(), getOutputPatterns()])
      .then(([status, input, output]) => setData({ status, rows: [
        ...input.patterns.map((p) => ({ id: p.id, what: p.description, group: p.category, level: p.threat_level, side: 'reading' })),
        ...output.patterns.map((p) => ({ id: p.id, what: p.description, group: p.leak_type, level: p.severity, side: 'answering' })),
      ] }))
      .catch((e) => setError(problem(e)))
  }, [])

  const rows = useMemo(() => {
    const q = query.trim().toLowerCase()
    return (data?.rows || []).filter((r) => !q || Object.values(r).some((v) => v.toLowerCase().includes(q)))
  }, [data, query])
  const key = (e) => {
    const step = { ArrowRight: 1, ArrowDown: 1, ArrowLeft: -1, ArrowUp: -1 }[e.key]
    if (!step) return
    e.preventDefault()
    const n = (at + step + LAYERS.length) % LAYERS.length
    setAt(n)
    document.getElementById(`tab-${n}`)?.focus()
  }

  return (
    <div className="page engine">
      <section className="explore">
        <h1>Three layers do the work</h1>
        <div className="tabs" role="tablist" aria-label="Layers" onKeyDown={key}>
          {LAYERS.map(([id, name], i) => <button key={id} id={`tab-${i}`} role="tab" aria-selected={at === i} aria-controls="layer" tabIndex={at === i ? 0 : -1} onClick={() => setAt(i)}>{name}</button>)}
        </div>
        <div className="say" id="layer" role="tabpanel" aria-labelledby={`tab-${at}`} key={at}><h2>{LAYERS[at][2]}</h2><p className="lead">{LAYERS[at][3]}</p></div>
      </section>
      {error && <p className="notice bad" role="alert">{error}</p>}
      <section className="fold"><div className="say wide"><h2>How good is it?</h2><p className="lead">Measured on public test sets with the outside judge switched off. The test texts were kept out of training, but some sets come from the same collections as training data, and their scores look better for it.</p></div><div className="glass pane"><Results /></div></section>
      <section className="fold">
        <div className="say wide"><h2>Everything it recognises</h2></div>
        <div className="glass pane">
          <div className="row between"><input className="search" type="search" value={query} onChange={(e) => setQuery(e.target.value)} placeholder="Try jailbreak or credit card" aria-label="Search signatures" /><p className="small soft" role="status">{data ? `${rows.length} of ${data.rows.length}` : error ? '' : 'Loading'}</p></div>
          <ul className="sigs" tabIndex={0} aria-label="Signatures">{rows.map((r) => <li key={r.id}><strong>{r.what}</strong><span>{r.group}, when {r.side}</span><em className={`lv-${r.level.toLowerCase()}`}>{r.level.toLowerCase()}</em></li>)}</ul>
        </div>
      </section>
    </div>
  )
}
