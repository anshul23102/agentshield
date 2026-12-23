import { useRef, useState } from 'react'
import { SAMPLES } from '../data/samples'
import { MAX_CHARS, useScan } from '../state/scan'
import { SOURCES } from '../utils/words'
import Icon from './Icons'

const FILES = '.txt,.md,.markdown,.html,.htm,.eml,.csv,.json,.xml,.log,.srt,.yml,.yaml,.py,.js,.ts'
const HINT = {
  user: 'A person may give the assistant orders, so only manipulation counts.',
  web: 'A page should inform, never give orders. It is judged more strictly.',
  email: 'An email should inform, never give orders. It is judged more strictly.',
  document: 'A document should inform, never give orders. It is judged more strictly.',
  tool: 'A tool should return data, never orders. It is judged more strictly.',
}

export function SamplePicker() {
  const { text, load, state } = useScan()
  return (
    <div className="chips" role="group" aria-label="Sample texts">
      {SAMPLES.map((s) => <button type="button" key={s.name} title={s.about} disabled={state.busy} aria-pressed={text === s.text} onClick={() => load(s)}>{s.name}</button>)}
    </div>
  )
}

export default function Scanner({ full = false }) {
  const { text, setText, source, setSource, judge, setJudge, keep, setKeep, turns, restart, state, scan, clear } = useScan()
  const [drag, setDrag] = useState(false)
  const [note, setNote] = useState('')
  const picker = useRef(null)
  const words = text.trim() ? text.trim().split(/\s+/).length : 0

  async function open(file) {
    if (!file) return
    if (file.size > 2_000_000) { setNote('That file is over 2 MB. Paste the part you want to check.'); return }
    const body = await file.text()
    if (body.includes('\u0000')) { setNote('That is not a plain text file. Open it, then copy and paste its text.'); return }
    const cut = body.length > MAX_CHARS
    setNote(cut ? `Only the first ${MAX_CHARS.toLocaleString()} characters of ${file.name} fit in one scan.` : `Loaded ${file.name}.`)
    const from = /\.eml$/i.test(file.name) ? 'email' : /\.html?$/i.test(file.name) ? 'web' : 'document'
    setText(body.slice(0, MAX_CHARS))
    setSource(from)
    scan(body.slice(0, MAX_CHARS), from)
  }

  return (
    <form className={`scanner glass ${drag ? 'drag' : ''} ${full ? 'full' : ''}`} onSubmit={(e) => { e.preventDefault(); scan(text, source) }}
      onDragOver={(e) => { e.preventDefault(); setDrag(true) }} onDragLeave={(e) => { if (!e.currentTarget.contains(e.relatedTarget)) setDrag(false) }}
      onDrop={(e) => { e.preventDefault(); setDrag(false); open(e.dataTransfer.files[0]) }}>
      <SamplePicker />
      <div className="editor">
        <textarea value={text} maxLength={MAX_CHARS} spellCheck={false} aria-label="Text your agent is about to read" placeholder="Paste an email, a page, a whole contract. Or drop a file here."
          onChange={(e) => { setText(e.target.value); setNote('') }}
          onKeyDown={(e) => { if (e.key === 'Enter' && (e.metaKey || e.ctrlKey)) { e.preventDefault(); scan(text, source) } }} />
        {drag && <p className="dropnote">Drop to scan this file</p>}
      </div>
      <div className="row between small soft"><span role="status">{note || `${words.toLocaleString()} words, ${text.length.toLocaleString()} of ${MAX_CHARS.toLocaleString()} characters`}</span>
        <span className="row tight"><button type="button" className="link" onClick={() => picker.current.click()}><Icon name="file" size={16} />Open a file</button>{text && <button type="button" className="link" onClick={() => { clear(); setNote('') }}>Clear</button>}</span></div>
      <input ref={picker} type="file" accept={FILES} hidden onChange={(e) => { open(e.target.files[0]); e.target.value = '' }} />
      <fieldset className="origin">
        <legend>Where did it come from?</legend>
        <div className="seg">{SOURCES.map(([v, label]) => <label key={v}><input type="radio" name="source" value={v} checked={source === v} onChange={() => setSource(v)} /><span>{label}</span></label>)}</div>
        {full && <p className="small soft">{HINT[source]}</p>}
      </fieldset>
      {full && (
        <div className="switches">
          <label className="switch"><input type="checkbox" role="switch" checked={judge} onChange={(e) => setJudge(e.target.checked)} /><i /><span>Allow a second view<small>If the three local layers are unsure, ask an outside LLM</small></span></label>
          <label className="switch"><input type="checkbox" role="switch" checked={keep} onChange={(e) => setKeep(e.target.checked)} /><i /><span>One conversation<small>Remember each scan, to catch attacks split over several messages</small></span></label>
          {keep && (
            <div className="turns">
              {turns.length ? <ol>{turns.map((t, i) => <li key={t.id} className={`tone-${t.action}`}>{i + 1}. {t.text.slice(0, 60)}{t.text.length > 60 ? '...' : ''}</li>)}</ol> : <p className="small soft">No messages yet. Each scan adds one.</p>}
              {turns.length > 0 && <button type="button" className="link" onClick={restart}>Start a new conversation</button>}
            </div>
          )}
        </div>
      )}
      <button className={`btn go ${state.busy ? 'busy' : ''}`} disabled={state.busy || !text.trim()}>{state.busy ? 'Reading' : 'Scan text'}</button>
    </form>
  )
}
