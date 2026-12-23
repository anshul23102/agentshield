import { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState } from 'react'
import { SAMPLES } from '../data/samples'
import { stage } from '../scene/bus'
import { inspect } from '../utils/api'
import { problem } from '../utils/words'

const Scan = createContext(null)
const newSession = () => `web-${crypto.randomUUID()}`
export const MAX_CHARS = 50000

/** One scan for the whole app: start it on the front page, read it in full under Inspect. */
export function ScanProvider({ children }) {
  const [text, setText] = useState(SAMPLES[0].text)
  const [source, setSource] = useState(SAMPLES[0].source)
  const [judge, setJudge] = useState(true)
  const [turns, setTurns] = useState([]) // conversation mode: what was sent so far
  const [keep, setKeepState] = useState(false)
  const [state, setState] = useState({})
  const [slow, setSlow] = useState(false)
  const session = useRef(newSession())
  const request = useRef(0)

  useEffect(() => {
    if (!state.busy) { setSlow(false); return undefined }
    const t = setTimeout(() => setSlow(true), 4000)
    return () => clearTimeout(t)
  }, [state.busy])

  const scan = useCallback(async (value, from) => {
    if (!value.trim()) return
    const id = ++request.current
    setState((s) => ({ ...s, busy: true, error: null }))
    stage.scan(value)
    try {
      const result = await inspect(value, { sessionId: keep ? session.current : newSession(), skipLlm: !judge, source: from })
      if (id !== request.current) return // a newer scan has started
      setState({ result, scanned: value, source: from, id })
      stage.result(value, result)
      if (keep) setTurns((t) => [...t, { text: value, action: result.action, id }])
    } catch (err) {
      if (id !== request.current) return
      setState({ error: problem(err) })
      stage.set({ result: null })
    }
  }, [keep, judge])

  const load = useCallback((s) => { setText(s.text); setSource(s.source); scan(s.text, s.source) }, [scan])
  const restart = useCallback(() => { session.current = newSession(); setTurns([]) }, [])
  const setKeep = useCallback((v) => { setKeepState(v); restart() }, [restart])
  const clear = useCallback(() => { request.current++; setText(''); setState({}); stage.set({ text: '', result: null }) }, [])

  const value = useMemo(() => ({ text, setText, source, setSource, judge, setJudge, keep, setKeep, turns, restart, state, slow, scan, load, clear }),
    [text, source, judge, keep, setKeep, turns, restart, state, slow, scan, load, clear])
  return <Scan.Provider value={value}>{children}</Scan.Provider>
}
export const useScan = () => useContext(Scan)
