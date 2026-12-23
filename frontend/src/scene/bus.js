// The page talks to the 3D scene through this small store. The scene loads late
// and may not load at all, so the page never waits for it or depends on it.
const state = { view: 'home', text: '', result: null, scan: 0, day: false, motion: true, focus: -1 }
const listeners = new Set()

export const stage = {
  state,
  set(patch) {
    Object.assign(state, patch)
    listeners.forEach((f) => f(patch))
  },
  on(f) { listeners.add(f); return () => listeners.delete(f) },
  view: (view) => stage.set({ view }),
  scan: (text) => stage.set({ text, result: null, scan: state.scan + 1 }),
  result: (text, result) => stage.set({ text, result }),
}

/** Which of the three rings caught it: 0 uncover, 1 recognise, 2 understand, 3 the outside judge, -1 none. */
export function caughtBy(r) {
  if (!r || r.action === 'allow') return -1
  if (r.decided_by === 'llm_judge') return 3
  if (r.hidden_content?.length) return 0
  if (r.pattern_matches?.some((m) => ['critical', 'high'].includes(m.threat_level))) return 1
  return 2
}
