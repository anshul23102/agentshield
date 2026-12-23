import { createContext, useCallback, useContext, useEffect, useMemo, useState } from 'react'
import { stage } from '../scene/bus'

const Prefs = createContext(null)
const read = (k) => { try { return localStorage.getItem(k) } catch { return null } }
const save = (k, v) => { try { localStorage.setItem(k, v) } catch { /* private mode: the choice lasts for this visit */ } }
const still = () => window.matchMedia('(prefers-reduced-motion: reduce)').matches

/** Runs before the first paint, so the page never flashes the wrong theme. */
export function applyStoredTheme() {
  const day = read('ash-theme') === 'day'
  document.documentElement.dataset.theme = day ? 'day' : 'night'
  const motion = read('ash-motion') ? read('ash-motion') === 'on' : !still()
  document.documentElement.dataset.motion = motion ? 'on' : 'off'
  Object.assign(stage.state, { day, motion })
}

export function PrefsProvider({ children }) {
  const [day, setDay] = useState(stage.state.day)
  const [motion, setMotion] = useState(stage.state.motion)

  useEffect(() => {
    document.documentElement.dataset.theme = day ? 'day' : 'night'
    document.querySelector('meta[name=theme-color]')?.setAttribute('content', day ? '#e0e9e8' : '#060d0f')
    stage.set({ day })
  }, [day])
  useEffect(() => { document.documentElement.dataset.motion = motion ? 'on' : 'off'; stage.set({ motion }) }, [motion])

  const toggleDay = useCallback(() => setDay((d) => { save('ash-theme', d ? 'night' : 'day'); return !d }), [])
  const toggleMotion = useCallback(() => setMotion((m) => { save('ash-motion', m ? 'off' : 'on'); return !m }), [])
  const value = useMemo(() => ({ day, motion, toggleDay, toggleMotion }), [day, motion, toggleDay, toggleMotion])
  return <Prefs.Provider value={value}>{children}</Prefs.Provider>
}
export const usePrefs = () => useContext(Prefs)
