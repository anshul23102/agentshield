import { useEffect, useMemo, useState } from 'react'
import Results from '../components/Results'
import { getOutputPatterns, getPatterns, getStatus } from '../utils/api'
import { problem } from '../utils/words'

const STAGES = [
  ['Undo disguises', 'Invisible characters, lookalike letters, Base64, hex, Morse, reversed or spaced-out text and hidden page elements are turned back into plain words. Every recovered layer is scanned too.'],
  ['Look for known phrases', 'Attack phrases collected from real incidents. A match is one piece of evidence. It can raise a warning but cannot block by itself.'],
  ['Read with two learned models', 'One small model knows the wording of attacks. A second one, a compact language model, understands the meaning, so new phrasing and other languages are covered. Both run on the server without sending text anywhere.'],
  ['Weigh all the evidence', 'The weights were learned from held-out data, and the limits were set by how many ordinary conversations we accept disturbing. Text from web pages, emails and tools gets stricter limits than text typed by a user.'],
  ['Read the conversation', 'Recent harmless messages are joined and scanned together, which exposes an attack that was cut into innocent pieces.'],
  ['Ask an LLM judge, only when unsure', 'Secrets are masked first. If the judge does not answer, a doubtful text is held for a check and never waved through.'],
]

export default function Engine() {
  const [data, setData] = useState(null)
  const [error, setError] = useState(null)
  const [query, setQuery] = useState('')

  useEffect(() => {
    Promise.all([getStatus(), getPatterns(), getOutputPatterns()])
      .then(([status, input, output]) => setData({ status, rows: [
        ...input.patterns.map((p) => ({ id: p.id, what: p.description, group: p.category, level: p.threat_level, side: 'Input' })),
        ...output.patterns.map((p) => ({ id: p.id, what: p.description, group: p.leak_type, level: p.severity, side: 'Output' })),
      ] }))
      .catch((e) => setError(problem(e)))
  }, [])

  const rows = useMemo(() => {
    const q = query.trim().toLowerCase()
    return (data?.rows || []).filter((r) => !q || Object.values(r).some((v) => v.toLowerCase().includes(q)))
  }, [data, query])
  const engine = data?.status.engine

  return (
    <div className="page">
      <div className="page-head"><h1>How the engine decides</h1><p className="muted measure">Every text goes through these stages in order. The first five run on the server itself and need no outside service.</p></div>
      {error && <p className="notice bad" role="alert">{error}</p>}
      {engine && <p style={{ marginBottom: 24 }}>Right now: meaning model {engine.semantic_model ? 'running' : 'not installed'}, LLM judge {data.status.llm_available ? 'available' : 'not configured'}.</p>}
      <ol className="stages">{STAGES.map(([name, text]) => <li key={name}><h3>{name}</h3><p>{text}</p></li>)}</ol>

      <section className="section"><h2>Results on public test sets</h2><div className="sheet" style={{ marginTop: 20 }}><Results /></div></section>

      <section className="section">
        <h2>Signatures</h2>
        <p className="muted measure">The known phrases and leak formats used in the second stage and in the output check.</p>
        <div className="sheet stack" style={{ marginTop: 20 }}>
          <label className="field" style={{ maxWidth: 420 }}><span>Search signatures</span><input className="input" type="search" value={query} onChange={(e) => setQuery(e.target.value)} placeholder="jailbreak, credit card" /></label>
          <p className="small muted" role="status">{data ? `${rows.length} of ${data.rows.length} shown` : error ? '' : 'Loading'}</p>
          <div className="table-wrap" style={{ maxHeight: 520, overflowY: 'auto' }}><table>
            <thead><tr><th>What it matches</th><th>Group</th><th className="hide-small">Side</th><th className="hide-small">Severity</th></tr></thead>
            <tbody>{rows.map((r) => <tr key={r.id}><td>{r.what}</td><td>{r.group}</td><td className="hide-small">{r.side}</td><td className="hide-small">{r.level}</td></tr>)}</tbody>
          </table></div>
        </div>
      </section>
    </div>
  )
}
