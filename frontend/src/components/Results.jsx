import { useState } from 'react'
import results from '../data/results.json'

const pct = (v) => `${(v*100).toFixed(v > 0 && v < 0.1 ? 1 : 0)}%`

/** Each line runs from the previous version to this one. */
export default function Results() {
  const [kind, setKind] = useState('recall')
  if (!results.sets) return null
  const good = kind === 'recall'
  const top = good ? 1 : 0.55
  const rows = results.sets.filter((r) => r[`new_${kind}`] !== null && r[`new_${kind}`] !== undefined)
  const groups = [['Never scored until this version was final', rows.filter((r) => r.fresh)], ['Scored before, during earlier versions', rows.filter((r) => !r.fresh)]]
  return (
    <div className="results">
      <div className="row between">
        <div className="seg" role="group" aria-label="What to show">
          <button aria-pressed={good} onClick={() => setKind('recall')}>Attacks caught</button>
          <button aria-pressed={!good} onClick={() => setKind('fpr')}>Harmless text flagged</button>
        </div>
        <p className="small soft key"><i className="was" />Previous version <i className={good ? 'is' : 'is hot'} />This version</p>
      </div>
      <p className="soft">{good ? 'Further right is better.' : 'Further left is better. The scale stops at 55%.'}</p>
      {groups.map(([title, list]) => list.length > 0 && (
        <section key={title}>
          <h3>{title}</h3>
          <ul>{list.map((r) => {
            const a = r[`old_${kind}`]/top*100, b = Math.min(100, r[`new_${kind}`]/top*100)
            return (
              <li key={r.name}>
                <div><strong>{r.name}</strong><small>{r.what}</small></div>
                <div className={`track ${good ? '' : 'hot'}`} role="img" aria-label={`Before ${pct(r[`old_${kind}`])}, now ${pct(r[`new_${kind}`])}`}>
                  <i className="path" style={{ left: `${Math.min(a, b)}%`, width: `${Math.abs(b - a)}%` }} /><i className="was" style={{ left: `${a}%` }} /><i className="is" style={{ left: `${b}%` }} />
                </div>
                <span className="now">{pct(r[`new_${kind}`])}</span>
              </li>
            )
          })}</ul>
        </section>
      ))}
      <p className="small soft">{results.note}</p>
    </div>
  )
}
