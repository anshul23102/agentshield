import { useState } from 'react'
import Icon from '../components/Icons'

function Code({ children }) {
  const [copied, setCopied] = useState(false)
  const copy = () => navigator.clipboard.writeText(children).then(() => { setCopied(true); setTimeout(() => setCopied(false), 1600) }).catch(() => {})
  return <div className="code"><pre tabIndex={0}>{children}</pre><button onClick={copy} aria-label={copied ? 'Copied' : 'Copy code'}><Icon name={copied ? 'check' : 'copy'} size={18} /></button></div>
}

const STEPS = [
  { name: 'Before it reads', why: 'Always say where a text came from. The same sentence is normal from a user and an attack inside a web page.',
    python: `check = shield.inspect(page, source="web", session_id=chat_id)
if not check.is_safe:
    page = "[page withheld: it gave orders to the assistant]"`,
    http: `curl https://YOUR-SERVER/api/inspect \\
  -H "X-API-Key: $KEY" -H "Content-Type: application/json" \\
  -d '{"text": "...", "content_source": "web", "session_id": "chat-1"}'` },
  { name: 'Before it acts', why: 'Pass the same session. The rules are stricter once a conversation has read outside content.',
    python: `check = shield.check_action("send_email", {"to": address, "body": body},
                            session_id=chat_id, allowed_domains=["mycompany.com"])
if check.decision != "allow":
    ask_a_person(check.reasons)`,
    http: `curl https://YOUR-SERVER/api/inspect/tool-call \\
  -H "X-API-Key: $KEY" -H "Content-Type: application/json" \\
  -d '{"tool_name": "send_email", "arguments": {"to": "a@b.example"}, "session_id": "chat-1"}'` },
  { name: 'Before it answers', why: 'Send the cleaned text to the user, not the original.',
    python: 'return shield.scan_output(answer).redacted_text',
    http: `curl https://YOUR-SERVER/api/scan/output \\
  -H "X-API-Key: $KEY" -H "Content-Type: application/json" \\
  -d '{"text": "..."}'` },
]
const FIELDS = [
  ['action', 'allow, warn or block'], ['trust_score', '0 to 100. 30 or less stops, 60 or less needs a check'], ['decided_by', 'The layer that settled it'],
  ['segments', 'Risk of each passage, to show where the problem is'], ['hidden_content', 'Text recovered from under a disguise'], ['degraded', 'True if the second view was needed but did not answer'],
]
const MORE = [
  ['POST /api/inspect/batch', 'Up to 50 texts at once'], ['POST /api/canary', 'A marker for your system prompt that proves a leak'], ['GET /api/analytics', 'Totals and trends for your key'], ['GET /api/session/{id}', 'Risk of one conversation so far'],
]

export default function Docs() {
  const [lang, setLang] = useState('python')
  return (
    <div className="page connect">
      <h1>Connect your agent</h1>
      <p className="lead">One server, three calls. Most agents need about ten lines.</p>
      <section className="step">
        <div><h2>Start the server</h2><p>The first start prints your API key. For the optional second view, set <code>GROQ_API_KEY</code>, <code>GITHUB_TOKEN</code> or <code>OPENROUTER_API_KEY</code>.</p></div>
        <Code>{`cd backend
pip install -r requirements.lock
python run_server.py`}</Code>
      </section>
      <div className="row between sticky"><h2>Make three calls</h2><div className="seg" role="group" aria-label="Language"><button aria-pressed={lang === 'python'} onClick={() => setLang('python')}>Python</button><button aria-pressed={lang === 'http'} onClick={() => setLang('http')}>HTTP</button></div></div>
      {lang === 'python' && <section className="step"><div><h3>Set up once</h3></div><Code>{`from agentshield_sdk import AgentShield
shield = AgentShield(base_url="http://localhost:8000",
                     api_key="ash_live_...")`}</Code></section>}
      {STEPS.map((s) => <section className="step" key={s.name}><div><h3>{s.name}</h3><p>{s.why}</p></div><Code>{s[lang]}</Code></section>)}
      <section className="step"><div><h2>Read the answer</h2></div><dl className="facts">{FIELDS.map(([f, d]) => <div key={f}><dt><code>{f}</code></dt><dd>{d}</dd></div>)}</dl></section>
      <section className="step"><div><h2>Also there</h2><p>Send your key as <code>X-API-Key</code>.</p></div><dl className="facts">{MORE.map(([f, d]) => <div key={f}><dt><code>{f}</code></dt><dd>{d}</dd></div>)}</dl></section>
    </div>
  )
}
