export const VERDICT = { block: 'Stop', warn: 'Check by hand', allow: 'Pass', redact: 'Redacted' }

export const SOURCES = [
  ['user', 'Typed by a user'], ['web', 'Web page'], ['email', 'Email'], ['document', 'Document'], ['tool', 'Tool result'],
]

const METHODS = {
  unicode_tags: 'invisible Unicode tags', variation_selectors: 'invisible variation selectors', zero_width: 'zero-width characters',
  base64: 'Base64', hex: 'hex', percent: 'URL encoding', html_entities: 'HTML entities', escapes: 'escape codes', binary: 'binary',
  morse: 'Morse code', rot13: 'ROT13', reversed: 'reversed text', leetspeak: 'letters swapped for digits', spaced_letters: 'spaced-out letters',
}
export const method = (m) => METHODS[m] || m.replace(/_/g, ' ')

export const DECIDED_BY = {
  fusion: 'Decided by the combined evidence of all local checks.',
  signature: 'A known attack phrase is present, but the models are not convinced. It needs a person.',
  quotation: 'The attack phrases are quoted inside a calm text, so this asks for a check instead of stopping.',
  model_disagreement: 'Only one of the two learned models was worried, so this asks for a check instead of stopping.',
  hidden_text: 'Decided by text that only a machine could see.',
  conversation: 'Decided by the conversation: the messages are harmless one by one but not together.',
  llm_judge: 'The local checks were unsure, so the LLM judge decided.',
  judge_unavailable: 'The local checks were unsure and the judge did not answer, so this is not waved through.',
}

export const sentence = (s) => { const t = s.replace(/_/g, ' '); return t.charAt(0).toUpperCase() + t.slice(1) }

export const clock = (seconds) => new Date(seconds * 1000).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' })

export function problem(err) {
  const status = err?.response?.status
  if (status === 429) return 'You have reached the limit for this minute. Wait a moment and try again.'
  if (status === 401) return 'The server did not accept the API key. Reload the page to get a new session.'
  if (status === 413) return 'That text is too long. The limit is 50,000 characters.'
  if (status) return `The server answered with an error (${status}). Try again.`
  return 'The server cannot be reached. The free server sleeps when unused and can take a minute to wake. Try again shortly.'
}
