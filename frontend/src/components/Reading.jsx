import { useEffect, useMemo, useRef, useState } from 'react'
import { caughtBy, stage } from '../scene/bus'
import { DECIDED_BY, VERDICT, method, sentence } from '../utils/words'

const RISKY = 0.5

/** Trust as a horizon: how far the light is up. The two notches are where a text needs a check, and where it stops. */
export function Horizon({ score, action }) {
  const at = (v, r = 90) => { const a = Math.PI*(1 - v/100); return [100 + Math.cos(a)*r, 100 - Math.sin(a)*r] }
  const arc = (a, b) => `M${at(a)} A90 90 0 0 1 ${at(b)}`
  const [x, y] = at(score)
  return (
    <svg className={`horizon tone-${action}`} viewBox="0 0 200 112" role="img" aria-label={`Trust ${score} out of 100. 30 or less stops, 60 or less needs a check.`}>
      <path d={arc(0, 29)} className="z block" /><path d={arc(31, 59)} className="z warn" /><path d={arc(61, 100)} className="z allow" />
      <path d={arc(0, 100)} pathLength="100" className="fill" style={{ strokeDasharray: `${score} 100` }} />
      <path d={arc(0, 100)} pathLength="100" className="fill shine" style={{ strokeDasharray: `${score} 100` }} />
      <circle cx={x} cy={y} r="8" />
      <text x="100" y="84">{score}</text><text x="100" y="104" className="unit">trust of 100</text>
    </svg>
  )
}

function withPhrases(text, phrases) {
  const found = phrases.filter((p) => p.length > 2 && text.includes(p)).sort((a, b) => b.length - a.length)
  if (!found.length) return text
  const pattern = new RegExp(`(${found.map((p) => p.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')).join('|')})`)
  return text.split(pattern).map((part, i) => (i % 2 ? <mark key={i} className="phrase">{part}</mark> : part))
}

/** The scanned text with the hostile sentences lit, next to a map of the whole document. */
export function Specimen({ text, result }) {
  const [risky, setRisky] = useState(false)
  const box = useRef(null)
  const phrases = result.pattern_matches.filter((m) => m.found_in === 'visible' && m.matched_text.length < 100).map((m) => m.matched_text)
  const flagged = result.action !== 'allow'
  const pieces = useMemo(() => (flagged && result.segments.length ? result.segments : [{ text, risk: 0 }]), [flagged, result, text])
  const total = pieces.reduce((n, p) => n + p.text.length, 0) || 1
  const hits = pieces.map((p, i) => [p, i]).filter(([p]) => p.risk >= RISKY)
  const show = (i, smooth = true) => {
    const el = box.current?.querySelector(`[data-i="${i}"]`)
    if (el) box.current.scrollTo({ top: el.offsetTop - box.current.clientHeight*0.3, behavior: smooth && stage.state.motion ? 'smooth' : 'auto' })
  }
  useEffect(() => { if (hits.length) show(hits[0][1]) }, [result]) // eslint-disable-line react-hooks/exhaustive-deps

  return (
    <section className="specimen-wrap">
      <div className="row between">
        <h3>{hits.length ? `${hits.length} ${hits.length === 1 ? 'passage stands' : 'passages stand'} out` : 'The text'}</h3>
        {hits.length > 0 && pieces.length > hits.length && <button className="link" aria-pressed={risky} onClick={() => setRisky(!risky)}>{risky ? 'Show the whole text' : 'Show only those'}</button>}
      </div>
      <div className="specimen">
        <div className="paper" ref={box} tabIndex={0} aria-label="Scanned text, with suspicious passages marked">
          {pieces.map((p, i) => (p.risk >= 0.35
            ? <mark key={i} data-i={i} style={{ '--heat': p.risk }}>{withPhrases(p.text, phrases)}</mark>
            : !risky && <span key={i} data-i={i}>{withPhrases(p.text, phrases)}</span>))}
        </div>
        {hits.length > 0 && !risky && (
          <div className="docmap" aria-label="Map of the text">
            {pieces.map((p, i) => (p.risk >= RISKY
              ? <button key={i} style={{ flexGrow: p.text.length/total*100, '--heat': p.risk }} onClick={() => show(i)} aria-label={`Go to suspicious passage: ${p.text.trim().slice(0, 60)}`} />
              : <i key={i} style={{ flexGrow: p.text.length/total*100, '--heat': p.risk }} />))}
          </div>
        )}
      </div>
    </section>
  )
}

const percent = (logit) => Math.round(100/(1 + Math.exp(-logit)))
function Meter({ label, logit }) {
  if (logit === null || logit === undefined) return null
  const p = percent(logit)
  return <div className="meter"><span>{label}</span><b><i style={{ width: `${p}%`, '--heat': p/100 }} /></b><span>{p}%</span></div>
}

function judgeLine(r) {
  const j = r.llm_analysis
  if (j) return `${j.is_threat ? 'Agrees it is an attack' : 'Sees no attack'}: ${j.reasoning}`
  if (r.degraded) return 'Was asked, but did not answer.'
  return r.action === 'block' ? 'Not needed. The evidence was already clear.' : 'Not asked.'
}

export default function Reading({ text, result }) {
  const { model_scores: m, hidden_content: hidden, pattern_matches: matches, behavioral_flags: flags } = result
  const at = caughtBy(result)
  const names = [...new Set(hidden.map((h) => method(h.method)))].join(', ')
  const layers = [
    ['Uncover', hidden.length ? `Text was hidden with ${names}.` : 'Nothing is hidden.'],
    ['Recognise', matches.length ? `${matches.map((x) => x.description).join('. ')}.` : 'No known attack phrase.'],
    ['Understand', <><Meter key="w" label="Wording" logit={m.fast} /><Meter key="m" label="Meaning" logit={m.semantic} /></>],
    ['Second view', judgeLine(result)],
  ]
  return (
    <div className="reading glass" aria-live="polite">
      <div className="verdict">
        <div><strong className={`tone-${result.action}`}>{VERDICT[result.action]}</strong><p>{DECIDED_BY[result.decided_by]}</p><p className="small soft">Read {text.length.toLocaleString()} characters in {Math.round(result.processing_time_ms).toLocaleString()} ms</p></div>
        <Horizon score={result.trust_score} action={result.action} />
      </div>
      {hidden.length > 0 && (
        <div className="under"><h3>Underneath the visible text</h3>{hidden.map((h, i) => <p key={i}>{h.text}<small>from {method(h.method)}</small></p>)}</div>
      )}
      <Specimen text={text} result={result} />
      <ol className="trail">
        {layers.map(([name, what], i) => (
          <li key={name} className={`${at === i ? `caught tone-${result.action}` : ''} ${i === 3 ? 'outside' : ''}`} onPointerEnter={() => stage.set({ focus: i })} onPointerLeave={() => stage.set({ focus: -1 })}>
            <h4>{name}{at === i && <em>caught it</em>}</h4><div>{what}</div>
          </li>
        ))}
      </ol>
      {flags.length > 0 && <p className="small soft">Also noticed: {flags.map(sentence).join('. ')}.</p>}
    </div>
  )
}

export function Waiting() {
  return <p className="notice" role="status">Still waiting. The free server sleeps when unused and can take up to a minute to wake.</p>
}
