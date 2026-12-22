import { Link } from 'react-router-dom'
import Results from '../components/Results'
import Scanner from '../components/Scanner'

export default function Home() {
  return (
    <div className="page">
      <div className="hero">
        <h1>Text can carry orders. Scan it before your AI agent reads it.</h1>
        <p className="muted">AgentShield looks for hidden and hostile instructions in prompts, web pages, emails and tool results, and shows you exactly what it found. The scanner below is the real one.</p>
      </div>
      <Scanner />

      <section className="section">
        <h2>Three checkpoints around one agent</h2>
        <div className="table-wrap" style={{ marginTop: 20 }}>
          <table>
            <thead><tr><th>When</th><th>What it checks</th><th>What it can do</th></tr></thead>
            <tbody>
              <tr><td><Link to="/inspect">Before the agent reads</Link></td><td>Disguised, planted or manipulative instructions, in English and many other languages</td><td>Pass, ask for a check, or stop</td></tr>
              <tr><td><Link to="/actions">Before the agent acts</Link></td><td>Whether a tool call sends, deletes, pays or runs something after reading outside content</td><td>Allow, ask a person, or refuse</td></tr>
              <tr><td><Link to="/outputs">Before the user sees the answer</Link></td><td>Keys, card and ID numbers, personal data, and leaked system prompts</td><td>Remove them from the text</td></tr>
            </tbody>
          </table>
        </div>
      </section>

      <section className="section">
        <h2>How well it works, measured on public data</h2>
        <p className="measure muted">These sets were written by other people and kept out of training. Scores are for the engine on its own, without the LLM judge.</p>
        <div className="sheet" style={{ marginTop: 20 }}><Results /></div>
      </section>

      <section className="section">
        <h2>What it cannot do</h2>
        <p className="measure">No detector stops an attacker who keeps rewriting until something gets through. In one study, researchers broke twelve published defenses that way. That is why AgentShield also checks actions with fixed rules that no wording can talk around. Use both, and give your agent only the access it needs.</p>
        <p className="measure">It is also too careful with email. About one in five real business emails gets a warning, so let a person look before anything is thrown away.</p>
        <p style={{ marginTop: 20 }}><Link className="btn" to="/docs">Add it to your agent</Link></p>
      </section>
    </div>
  )
}
