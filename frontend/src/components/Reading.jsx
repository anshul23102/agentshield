import { DECIDED_BY, VERDICT, method, sentence } from '../utils/words'

export function TrustScale({ score }) {
  return (
    <div className="scale" role="img" aria-label={`Trust ${score} out of 100. 30 or less stops, 60 or less needs a check.`}>
      <i style={{ left: `${score}%` }} />
      <span style={{ left: 0 }}>0</span>
      <span style={{ left: '30%', transform: 'translateX(-50%)' }}>30</span>
      <span style={{ left: '60%', transform: 'translateX(-50%)' }}>60</span>
      <span style={{ right: 0 }}>100, fully trusted</span>
    </div>
  )
}

/** Splits text so that every known attack phrase is its own marked piece. */
function withPhrases(text, phrases) {
  const found = phrases.filter((p) => p.length > 2 && text.includes(p)).sort((a, b) => b.length - a.length)
  if (!found.length) return text
  const pattern = new RegExp(`(${found.map((p) => p.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')).join('|')})`)
  return text.split(pattern).map((part, i) => (i % 2 ? <mark key={i} className="phrase">{part}</mark> : part))
}

export function Specimen({ text, result }) {
  const phrases = result.pattern_matches.filter((m) => m.found_in === 'visible' && m.matched_text.length < 100).map((m) => m.matched_text)
  const flagged = result.action !== 'allow'
  const pieces = flagged && result.segments.length ? result.segments : [{ text: text.slice(0, 6000), risk: 0 }]
  return (
    <div className="specimen" tabIndex={0} aria-label="The scanned text, with suspicious parts marked">
      {pieces.map((p, i) => (p.risk >= 0.35
        ? <mark key={i} style={{ '--heat': 0.12 + p.risk * 0.4 }}>{withPhrases(p.text, phrases)}</mark>
        : <span key={i}>{withPhrases(p.text, phrases)}</span>))}
      <div className="beam" />
    </div>
  )
}

const percent = (logit) => Math.round(100 / (1 + Math.exp(-logit)))

function Meter({ label, logit }) {
  if (logit === null || logit === undefined) return null
  const p = percent(logit)
  return <div className="meter"><span>{label}</span><b><i style={{ width: `${p}%` }} /></b><span>{p}%</span></div>
}

function judgeLine(r) {
  const j = r.llm_analysis
  if (j) return `${j.is_threat ? 'Calls it an attack' : 'Calls it safe'}: ${j.reasoning}`
  if (r.degraded) return 'Was asked but did not answer.'
  if (r.action === 'block') return 'Not asked. The local evidence was already clear.'
  return 'Not asked. The local checks were sure, or the judge is off.'
}

export default function Reading({ text, result }) {
  const { model_scores: m, hidden_content: hidden, pattern_matches: matches, behavioral_flags: flags } = result
  return (
    <div className="stack" style={{ '--gap': '18px' }} aria-live="polite">
      <div>
        <div className="verdict">
          <strong className={`tone-${result.action}`}>{VERDICT[result.action]}</strong>
          <span className="muted">Trust {result.trust_score} of 100, read in {Math.round(result.processing_time_ms)} ms</span>
        </div>
        <TrustScale score={result.trust_score} />
        <p>{DECIDED_BY[result.decided_by]}</p>
      </div>
      <Specimen text={text} result={result} />
      {hidden.length > 0 && (
        <div className="hidden-text stack" style={{ '--gap': '8px' }}>
          <h3>Found underneath the visible text</h3>
          {hidden.map((h, i) => <p key={i}>{h.text} <span className="muted small">(from {method(h.method)})</span></p>)}
        </div>
      )}
      <dl className="evidence">
        <div><dt>Disguises</dt><dd className={hidden.length ? 'hit' : ''}>{hidden.length ? `Undone: ${[...new Set(hidden.map((h) => method(h.method)))].join(', ')}` : 'None found'}</dd></div>
        <div><dt>Known phrases</dt><dd className={matches.length ? 'hit' : ''}>{matches.length ? matches.map((x) => x.description).join('. ') : 'None. The models work without them.'}</dd></div>
        <div><dt>Learned models</dt><dd className="stack" style={{ '--gap': '4px' }}><Meter label="Wording" logit={m.fast} /><Meter label="Meaning" logit={m.semantic} /></dd></div>
        <div><dt>Other signals</dt><dd className={flags.length ? 'hit' : ''}>{flags.length ? flags.map(sentence).join('. ') : 'Nothing unusual'}</dd></div>
        <div><dt>LLM judge</dt><dd>{judgeLine(result)}</dd></div>
      </dl>
    </div>
  )
}
