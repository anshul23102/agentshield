import Scanner from '../components/Scanner'

export default function Inspect() {
  return (
    <div className="page">
      <div className="page-head"><h1>Inspect text</h1><p className="measure muted">Scan anything your agent might read. Turn on conversation mode to see attacks that are split across several messages.</p></div>
      <Scanner conversation />
    </div>
  )
}
