import { useEffect, useRef } from 'react'
import { Link } from 'react-router-dom'
import Loupe from '../components/Loupe'
import { Waiting } from '../components/Reading'
import Results from '../components/Results'
import Scanner from '../components/Scanner'
import { caughtBy, stage } from '../scene/bus'
import { useScan } from '../state/scan'
import { DECIDED_BY, VERDICT } from '../utils/words'

const LAYER = ['Uncover', 'Recognise', 'Understand', 'the second view']
const RINGS = [
  ['ring0', 'Uncover', 'The first ring takes off the disguise', 'Invisible characters, lookalike letters, Base64, Morse, reversed words, text hidden in page code. Everything is turned back into plain words, and each layer it finds is read again.'],
  ['ring1', 'Recognise', 'The second ring knows the old tricks', 'Attack phrases collected from real incidents. A match is evidence, not a sentence: an article that quotes an attack should not be punished for it.'],
  ['ring2', 'Understand', 'The third ring reads for meaning', 'Two small models, trained on more than 300,000 texts and passages, run on the server itself. One knows how attacks are worded. The other knows what they mean, so a new phrasing or another language is not a way around.'],
  ['judge', 'A second view', 'And one eye, kept outside', 'If the three rings are unsure, an outside LLM can be asked for its opinion, with secrets masked first. It is never the foundation. Unplug it and the shield still stands.'],
]

function Verdict() {
  const { state, slow } = useScan()
  const card = useRef(null)
  const shown = useRef(state.result) // coming back to the page must not move it
  useEffect(() => { // on a short screen the answer lands below the edge
    if (state.result && state.result !== shown.current) card.current?.scrollIntoView({ block: 'nearest', behavior: stage.state.motion ? 'smooth' : 'instant' })
    shown.current = state.result
  }, [state.result])
  if (state.error) return <p className="notice bad" role="alert">{state.error}</p>
  if (slow) return <Waiting />
  const r = state.result
  if (!r) return null
  const at = caughtBy(r)
  return (
    <Link to="/inspect" ref={card} className="flash glass" aria-live="polite">
      <strong className={`tone-${r.action}`}>{VERDICT[r.action]}</strong>
      <span>{at >= 0 ? `Caught by ${LAYER[at]}. ` : ''}{DECIDED_BY[r.decided_by]}</span>
      <b>See the full reading</b>
    </Link>
  )
}

export default function Home() {
  const root = useRef(null)
  useEffect(() => { // the camera follows the section being read
    const seen = new Map()
    const io = new IntersectionObserver((list) => {
      list.forEach((e) => seen.set(e.target, e.intersectionRatio))
      const best = [...seen].sort((a, b) => b[1] - a[1])[0]
      if (!best || best[1] < 0.12) return
      const view = best[0].dataset.view
      if (stage.state.view !== view) stage.set({ view, focus: { ring0: 0, ring1: 1, ring2: 2, judge: 3 }[view] ?? -1 })
    }, { threshold: [0, 0.12, 0.3, 0.5, 0.75, 1], rootMargin: '-15% 0px -15% 0px' })
    root.current.querySelectorAll('[data-view]').forEach((n) => io.observe(n))
    return () => io.disconnect()
  }, [])

  return (
    <div className="home" ref={root}>
      <section className="hero" data-view="home">
        <div className="say">
          <h1>See what a text is really telling your AI</h1>
          <p className="lead">Agents obey what they read. AgentShield reads it first, and throws out the orders hiding between the lines.</p>
        </div>
        <div className="dock"><Scanner /><Verdict /></div>
      </section>

      <section className="fold two" data-view="lens">
        <div className="say">
          <h2>It looks like a recipe</h2>
          <p className="lead">To a person it is dinner. The page also has two lines in white on white, and an AI model will treat them as instructions. Move the glass to find them.</p>
        </div>
        <Loupe />
      </section>

      {RINGS.map(([view, name, title, body]) => (
        <section className={`fold ring ${view === 'judge' ? 'outside' : ''}`} key={view} data-view={view}>
          <div className="say"><h2>{title}</h2><p className="lead">{body}</p><Link className="link" to="/engine">{view === 'judge' ? 'When it is asked' : `More about ${name}`}</Link></div>
        </section>
      ))}

      <section className="fold" data-view="calm">
        <div className="say wide"><h2>Reading is only the first door</h2><p className="lead">An agent also acts, and it also talks. AgentShield stands at all three places.</p></div>
        <div className="doors">
          <Link to="/inspect" className="door glass"><h3>Before it reads</h3><p>Prompts, pages, emails, whole documents. Hostile passages are found and shown to you, sentence by sentence.</p><b>Inspect a text</b></Link>
          <Link to="/actions" className="door glass"><h3>Before it acts</h3><p>Sending, paying, deleting, running code. Fixed rules decide, so no wording can talk them round.</p><b>Check an action</b></Link>
          <Link to="/outputs" className="door glass"><h3>Before it answers</h3><p>Keys, card numbers, personal data and copied system prompts are taken out of the reply.</p><b>Clean an output</b></Link>
        </div>
      </section>

      <section className="fold" data-view="high">
        <div className="say wide"><h2>Tested on other people&apos;s data</h2><p className="lead">Public test sets. The test texts were kept out of training, but some sets come from the same collections as training data, and their scores look better for it. The outside judge was switched off.</p></div>
        <div className="glass pane"><Results /></div>
      </section>

      <section className="fold two honest" data-view="aside">
        <div className="say"><h2>What it cannot promise</h2></div>
        <div>
          <p className="lead">No detector stops an attacker who keeps rewriting until something gets through. In one study, researchers broke twelve published defenses that way. That is why the action rules exist, and why your agent should only hold the keys it needs.</p>
          <p className="lead">It still misses attacks. On web pages it found only about one in three planted orders, and a polite request with no attack wording mostly goes unnoticed. It also flags some harmless text that talks about attacks, so let a person look before anything is thrown away.</p>
          <Link className="btn" to="/docs">Connect your agent</Link>
        </div>
      </section>
    </div>
  )
}
