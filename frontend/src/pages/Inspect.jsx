import Reading, { Waiting } from '../components/Reading'
import Scanner from '../components/Scanner'
import { useScan } from '../state/scan'

export default function Inspect() {
  const { state, slow } = useScan()
  return (
    <div className="page">
      <h1>Inspect a text</h1>
      <div className="bench">
        <Scanner full />
        <section className="side" aria-label="Scan result">
          {state.error && <p className="notice bad" role="alert">{state.error}</p>}
          {slow && <Waiting />}
          {state.result ? <Reading key={state.id} text={state.scanned} result={state.result} />
            : !state.error && !slow && <div className="empty"><h2>{state.busy ? 'Reading' : 'Put something through the glass'}</h2><p>{state.busy ? '' : 'Choose a sample, paste your own text, or drop a file. You will see the verdict, the passages behind it, and which layer caught them.'}</p></div>}
        </section>
      </div>
    </div>
  )
}
