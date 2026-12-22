import results from '../data/results.json'

const pct = (v) => (v === null || v === undefined ? '' : `${(v * 100).toFixed(v > 0 && v < 0.1 ? 1 : 0)}%`)

function Pair({ before, after, colour }) {
  if (after === null || after === undefined) return <span className="muted">Not applicable</span>
  return (
    <div className="compare">
      <div><b style={{ width: `${before * 100}%`, background: '#a9bccb' }} />{pct(before)}</div>
      <div><b style={{ width: `${after * 100}%`, background: colour }} />{pct(after)}</div>
    </div>
  )
}

/** Scores on public test sets that no training step read. */
export default function Results() {
  if (!results.sets) return null
  const groups = [
    ['Never scored before the final version', results.sets.filter((r) => r.fresh)],
    ['Also looked at during development', results.sets.filter((r) => !r.fresh)],
  ]
  return (
    <div className="table-wrap">
      <p className="small muted" style={{ marginBottom: 20 }}>Grey bar: the previous version. Coloured bar: this version. {results.note}</p>
      <table className="results-table">
        <thead><tr><th>Public test set</th><th style={{ width: '32%' }}>Attacks caught</th><th style={{ width: '32%' }}>Harmless text flagged</th></tr></thead>
        {groups.map(([title, rows]) => (
          <tbody key={title}>
            <tr><th colSpan={3} scope="colgroup" style={{ paddingTop: 24 }}>{title}</th></tr>
            {rows.map((r) => (
              <tr key={r.name}>
                <td><strong>{r.name}</strong><br /><span className="muted small">{r.what}</span></td>
                <td data-label="Attacks caught"><Pair before={r.old_recall} after={r.new_recall} colour="var(--navy)" /></td>
                <td data-label="Harmless text flagged"><Pair before={r.old_fpr} after={r.new_fpr} colour="var(--orange)" /></td>
              </tr>
            ))}
          </tbody>
        ))}
      </table>
    </div>
  )
}
