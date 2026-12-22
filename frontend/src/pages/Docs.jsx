import { useState } from 'react'

function Code({ children }) {
  const [copied, setCopied] = useState(false)
  const copy = () => navigator.clipboard.writeText(children).then(() => { setCopied(true); setTimeout(() => setCopied(false), 1600) }).catch(() => {})
  return (
    <div className="stack" style={{ '--gap': '8px' }}>
      <pre className="code" tabIndex={0}>{children}</pre>
      <button className="btn btn-quiet" onClick={copy}>{copied ? 'Copied' : 'Copy code'}</button>
    </div>
  )
}

const ENDPOINTS = [
  ['POST /api/inspect', 'Scan one text before the agent reads it'],
  ['POST /api/inspect/batch', 'Scan up to 50 texts. Each one counts towards your limit'],
  ['POST /api/inspect/tool-call', 'Check a tool call before it runs'],
  ['POST /api/scan/output', 'Remove secrets and personal data from an answer'],
  ['POST /api/canary', 'Get a marker for your system prompt that proves a leak'],
  ['GET /api/analytics', 'Totals and trends for your own key'],
  ['GET /api/session/{id}', 'Risk of one conversation so far'],
]

export default function Docs() {
  return (
    <div className="page">
      <div className="page-head"><h1>Add AgentShield to your agent</h1><p className="muted measure">Run the server, then call it at three points: before the agent reads, before it acts, and before it answers.</p></div>
      <div className="stack" style={{ '--gap': '56px', maxWidth: 860 }}>
        <section className="stack"><h2>Start the server</h2>
          <Code>{`cd backend
pip install -r requirements.lock
python run_server.py`}</Code>
          <p>The first start prints an API key. The LLM judge is optional: set <code>GITHUB_TOKEN</code>, <code>GROQ_API_KEY</code> or <code>OPENROUTER_API_KEY</code> to turn it on.</p>
        </section>
        <section className="stack"><h2>Protect an agent in Python</h2>
          <Code>{`from agentshield_sdk import AgentShield

shield = AgentShield(base_url="http://localhost:8000", api_key="ash_live_...")

# 1. Before the agent reads
if shield.inspect(user_message, session_id=chat_id).is_blocked:
    return "I cannot help with that."
page = fetch(url)
if not shield.inspect(page, source="web", session_id=chat_id).is_safe:
    page = "[page withheld: it contained instructions for the assistant]"

# 2. Before the agent acts
check = shield.check_action("send_email", {"to": address, "body": body},
                            session_id=chat_id, allowed_domains=["mycompany.com"])
if check.decision != "allow":
    ask_a_person(check.reasons)

# 3. Before the user sees the answer
return shield.scan_output(answer).redacted_text`}</Code>
          <p>Always pass <code>source</code> for anything the agent fetched. The same sentence is normal from a user and an attack inside a web page. Passing <code>session_id</code> lets the action check know that this conversation has read outside content.</p>
        </section>
        <section className="stack"><h2>Read the result</h2>
          <div className="table-wrap"><table><thead><tr><th>Field</th><th>Meaning</th></tr></thead><tbody>
            <tr><td><code>action</code></td><td><code>allow</code>, <code>warn</code> or <code>block</code></td></tr>
            <tr><td><code>trust_score</code></td><td>0 to 100. 30 or less is a block, 60 or less is a warning</td></tr>
            <tr><td><code>decided_by</code></td><td>The stage that settled the verdict</td></tr>
            <tr><td><code>hidden_content</code></td><td>Text recovered from under a disguise</td></tr>
            <tr><td><code>segments</code></td><td>Risk of each sentence, to show where the problem is</td></tr>
            <tr><td><code>degraded</code></td><td>True when the judge was needed but did not answer</td></tr>
          </tbody></table></div>
        </section>
        <section className="stack"><h2>Endpoints</h2>
          <p>Send your key as <code>X-API-Key</code>.</p>
          <div className="table-wrap"><table><tbody>{ENDPOINTS.map(([e, d]) => <tr key={e}><td><code>{e}</code></td><td>{d}</td></tr>)}</tbody></table></div>
        </section>
      </div>
    </div>
  )
}
