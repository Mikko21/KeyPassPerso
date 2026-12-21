import { useEffect } from 'react'

/** Locks after inactivity; activity = pointer, key, scroll, focus. */
export function useAutoLock(active: boolean, ms: number, lock: () => void) {
  useEffect(() => {
    if (!active || ms <= 0) return
    let last = Date.now()
    const bump = () => {
      last = Date.now()
    }
    const events = ['pointerdown', 'keydown', 'wheel', 'touchstart', 'focus'] as const
    events.forEach((e) => window.addEventListener(e, bump, { passive: true }))
    const id = window.setInterval(() => {
      if (Date.now() - last >= ms) lock()
    }, 5_000)
    return () => {
      events.forEach((e) => window.removeEventListener(e, bump))
      window.clearInterval(id)
    }
  }, [active, ms, lock])
}
