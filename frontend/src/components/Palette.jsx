import { useEffect, useMemo, useRef, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { SAMPLES } from '../data/samples'
import { usePrefs } from '../state/prefs'
import { useScan } from '../state/scan'
import { PAGES } from './Shell'

/** Every page, sample and setting, one keystroke away. */
export default function Palette({ open, onClose }) {
  const go = useNavigate()
  const { day, motion, toggleDay, toggleMotion } = usePrefs()
  const { load, clear } = useScan()
  const [q, setQ] = useState('')
  const [at, setAt] = useState(0)
  const dialog = useRef(null)
  const list = useRef(null)

  useEffect(() => {
    const d = dialog.current
    if (open && !d.open) { setQ(''); setAt(0); d.showModal() }
    if (!open && d.open) d.close()
  }, [open])

  const items = useMemo(() => [
    ...PAGES.map(([to, label, hint]) => ({ label: `Go to ${label}`, hint, run: () => go(to) })),
    ...SAMPLES.map((s) => ({ label: `Scan sample: ${s.name}`, hint: s.about, run: () => { go('/inspect'); load(s) } })),
    { label: 'Scan my own text', hint: 'Opens an empty scanner', run: () => { clear(); go('/inspect') } },
    { label: day ? 'Switch to night' : 'Switch to day', hint: 'Theme', run: toggleDay },
    { label: motion ? 'Turn motion off' : 'Turn motion on', hint: 'Freezes or starts the 3D scene', run: toggleMotion },
  ], [go, load, clear, day, motion, toggleDay, toggleMotion])
  const shown = items.filter((i) => `${i.label} ${i.hint}`.toLowerCase().includes(q.trim().toLowerCase()))
  const run = (i) => { if (i) { onClose(); i.run() } }

  function key(e) {
    const step = { ArrowDown: 1, ArrowUp: -1 }[e.key]
    if (step && shown.length) {
      e.preventDefault()
      const n = (at + step + shown.length) % shown.length
      setAt(n)
      list.current?.children[n]?.scrollIntoView({ block: 'nearest' })
    }
    if (e.key === 'Enter') { e.preventDefault(); run(shown[at]) }
  }

  return (
    <dialog ref={dialog} className="palette glass" aria-label="Command menu" onClose={onClose} onClick={(e) => e.target === dialog.current && onClose()}>
      <input autoFocus value={q} onChange={(e) => { setQ(e.target.value); setAt(0) }} onKeyDown={key} placeholder="Where to, or what to scan?" aria-label="Search commands"
        role="combobox" aria-expanded="true" aria-controls="commands" aria-activedescendant={shown[at] ? `cmd-${at}` : undefined} />
      <ul id="commands" role="listbox" ref={list}>
        {shown.map((i, n) => <li key={i.label} id={`cmd-${n}`} role="option" aria-selected={n === at} onPointerMove={() => setAt(n)} onClick={() => run(i)}><strong>{i.label}</strong><span>{i.hint}</span></li>)}
        {!shown.length && <li className="soft">Nothing matches. Try a page name or "sample".</li>}
      </ul>
    </dialog>
  )
}
