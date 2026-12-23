import { useEffect, useRef, useState } from 'react'

/** The 3D city behind every page. It is decoration for the eye only: nothing on the page needs it. */
export default function Stage() {
  const ref = useRef(null)
  const [ready, setReady] = useState(false)
  useEffect(() => {
    let stop = null, gone = false
    import('./world').then(({ createWorld }) => {
      if (gone) return
      try { performance.mark('scene-start'); stop = createWorld(ref.current, () => { performance.measure('scene-build', 'scene-start'); setReady(true) }) } catch { /* no WebGL: the painted backdrop stays */ }
    }).catch(() => {})
    return () => { gone = true; stop?.() }
  }, [])
  return <div className="stage" aria-hidden="true"><canvas ref={ref} className={ready ? 'on' : ''} /></div>
}
