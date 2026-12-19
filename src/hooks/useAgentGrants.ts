// Agent access management, split out of the vault provider: keeps the server-side grants (sealed
// credentials) in step with the encrypted vault, and exposes the create/update/revoke operations.

import { useCallback, useMemo, useRef, type RefObject } from 'react'
import { api, type AgentLogEvent } from '../lib/api'
import { buildGrant, effectiveExpiry, generateAgentToken, grantSignature } from '../lib/agents'
import type { SessionKeys } from '../lib/crypto'
import type { AgentAccess, VaultData } from '../lib/types'

export interface AgentInput {
  id?: string
  name: string
  entryIds: string[]
  expiresAt: number
  mode: 'read' | 'submit'
  submitPaths: string[]
  subdomains: boolean
}

export interface AgentOps {
  saveAgent(input: AgentInput): Promise<string | null>
  revokeAgent(id: string): Promise<void>
  agentLog(): Promise<AgentLogEvent[]>
}

interface Deps {
  dataRef: RefObject<VaultData | null>
  requireSession: () => { keys: SessionKeys; session: string }
  mutate: (fn: (d: VaultData) => VaultData) => void
}

export function useAgentGrants() {
  // Last grant signature pushed per agent, to re-seal shared entries only when they change.
  const sigRef = useRef(new Map<string, string>())

  const reset = useCallback((d: VaultData) => {
    sigRef.current = new Map((d.agents ?? []).map((a) => [a.id, grantSignature(a, d.entries)]))
  }, [])

  /** Re-seals the credentials shared with agents whose entries or settings changed since the last push. */
  const sync = useCallback(async (d: VaultData | null, authKey: string, session: string) => {
    if (!d) return
    for (const a of d.agents ?? []) {
      const sig = grantSignature(a, d.entries)
      if (sigRef.current.get(a.id) === sig || effectiveExpiry(a) < Date.now()) continue
      try {
        await api.agentSave(authKey, session, await buildGrant(a, d.entries))
        sigRef.current.set(a.id, sig)
      } catch (err) {
        console.error('agent grant sync failed', err)
      }
    }
  }, [])

  /** All agents were revoked server-side (e.g. "disconnect every device"): forget them locally. */
  const forgetAll = useCallback((mutate: Deps['mutate']) => {
    sigRef.current.clear()
    mutate((v) => {
      const now = Date.now()
      const deleted = { ...v.deleted }
      for (const a of v.agents ?? []) deleted[a.id] = now
      return { ...v, agents: [], deleted }
    })
  }, [])

  const ops = useCallback(
    ({ dataRef, requireSession, mutate }: Deps): AgentOps => ({
      saveAgent: async (input) => {
        const { keys, session } = requireSession()
        const d = dataRef.current!
        const now = Date.now()
        const existing = (d.agents ?? []).find((a) => a.id === input.id)
        const settings = {
          name: input.name,
          entryIds: input.entryIds,
          expiresAt: input.expiresAt,
          mode: input.mode,
          submitPaths: input.mode === 'submit' ? input.submitPaths : [],
          subdomains: input.subdomains,
          updatedAt: now,
        }
        const access: AgentAccess = existing
          ? { ...existing, ...settings }
          : { id: crypto.randomUUID(), token: generateAgentToken(), createdAt: now, ...settings }
        await api.agentSave(keys.authKey, session, await buildGrant(access, d.entries))
        sigRef.current.set(access.id, grantSignature(access, d.entries))
        mutate((v) => ({ ...v, agents: [...(v.agents ?? []).filter((a) => a.id !== access.id), access] }))
        return existing ? null : access.token
      },
      revokeAgent: async (id) => {
        const { keys, session } = requireSession()
        await api.agentRevoke(keys.authKey, session, id)
        sigRef.current.delete(id)
        mutate((v) => ({ ...v, agents: (v.agents ?? []).filter((a) => a.id !== id), deleted: { ...v.deleted, [id]: Date.now() } }))
      },
      agentLog: async () => {
        const { keys, session } = requireSession()
        return (await api.agents(keys.authKey, session)).log
      },
    }),
    [],
  )

  return useMemo(() => ({ reset, sync, forgetAll, ops }), [reset, sync, forgetAll, ops])
}
