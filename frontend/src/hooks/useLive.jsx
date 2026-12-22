import { createContext, useCallback, useContext, useEffect, useMemo, useState } from 'react'
import { getRecentEvents } from '../utils/api'
import { useWebSocket } from './useWebSocket'

const LiveContext = createContext(null)
const KEEP = 100

const fromRow = (e) => ({ ...e, timestamp: e.timestamp, key: `db-${e.id}` })

/** One live connection for the whole app, so the feed survives page changes. */
export function LiveProvider({ children }) {
  const [events, setEvents] = useState([])
  const [revision, setRevision] = useState(0)

  const onMessage = useCallback((msg) => {
    if (msg.type !== 'threat_event' && msg.type !== 'leak_event') return
    setRevision((n) => n + 1)
    setEvents((list) => [{ ...msg, key: `live-${msg.timestamp}-${Math.random()}` }, ...list].slice(0, KEEP))
  }, [])
  const { connected } = useWebSocket(onMessage)

  useEffect(() => {
    getRecentEvents(KEEP)
      .then((r) => setEvents((list) => {
        const oldestLive = list.length ? Math.min(...list.map((e) => e.timestamp)) - 1 : Infinity
        return [...list, ...r.events.map(fromRow).filter((e) => e.timestamp < oldestLive)].slice(0, KEEP)
      }))
      .catch(() => {}) // the Activity page reports connection trouble itself
  }, [])

  const value = useMemo(() => ({ events, connected, revision }), [events, connected, revision])
  return <LiveContext.Provider value={value}>{children}</LiveContext.Provider>
}

export const useLive = () => useContext(LiveContext)
