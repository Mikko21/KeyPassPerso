// Agent access tokens and credential sealing. Must stay byte-compatible with api/_lib/agents.ts:
// key = HKDF-SHA256(token as UTF-8, 32 zero bytes salt, "kpp-agent-v1"), cipher = AES-256-GCM.

import { hostOf } from './categories'
import { randomBytes, toB64 } from './crypto'
import type { AgentAccess, Entry } from './types'

const enc = new TextEncoder()

export function generateAgentToken(): string {
  const b64 = toB64(randomBytes(32)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
  return `kpa_${b64}`
}

export async function hashToken(token: string): Promise<string> {
  const d = await crypto.subtle.digest('SHA-256', enc.encode(token))
  return Array.from(new Uint8Array(d), (b) => b.toString(16).padStart(2, '0')).join('')
}

async function agentKey(token: string): Promise<CryptoKey> {
  const ikm = await crypto.subtle.importKey('raw', enc.encode(token), 'HKDF', false, ['deriveKey'])
  return crypto.subtle.deriveKey(
    { name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(32), info: enc.encode('kpp-agent-v1') },
    ikm,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt'],
  )
}

export async function sealForAgent(value: unknown, token: string): Promise<{ iv: string; ct: string }> {
  const iv = randomBytes(12)
  const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, await agentKey(token), enc.encode(JSON.stringify(value)))
  return { iv: toB64(iv), ct: toB64(new Uint8Array(ct)) }
}

/** Entries an agent can log in with: they need an https site (or a bare domain) and a password. */
export function isShareable(e: Entry): boolean {
  return !!e.password && !!hostOf(e.url) && (!e.url.includes('://') || e.url.toLowerCase().startsWith('https://'))
}

export const MAX_AGENT_DAYS = 90
const MAX_AGENT_MS = MAX_AGENT_DAYS * 24 * 3600 * 1000

/** Every access expires: legacy "never" accesses are capped at 90 days after creation. */
export function effectiveExpiry(access: AgentAccess): number {
  const cap = access.createdAt + MAX_AGENT_MS
  return access.expiresAt === null ? cap : Math.min(access.expiresAt, cap, Date.now() + MAX_AGENT_MS)
}

/** One path per line or comma; keeps only absolute paths without query string. */
export function parseSubmitPaths(input: string): string[] {
  return [
    ...new Set(
      input
        .split(/[\n,]/)
        .map((p) => p.trim())
        .filter(Boolean)
        .map((p) => (p.startsWith('/') ? p : `/${p}`))
        .filter((p) => /^\/[^\s?#]{0,200}$/.test(p)),
    ),
  ].slice(0, 20)
}

function loginUrlOf(e: Entry): string {
  return e.url.includes('://') ? e.url : `https://${e.url}`
}

/** Server-side grant: only sealed credentials and the token hash, never the token itself. */
export async function buildGrant(access: AgentAccess, entries: Entry[]) {
  const shared = entries.filter((e) => access.entryIds.includes(e.id) && isShareable(e))
  return {
    id: access.id,
    name: access.name,
    tokenHash: await hashToken(access.token),
    createdAt: access.createdAt,
    expiresAt: effectiveExpiry(access),
    mode: access.mode === 'submit' ? 'submit' : 'read',
    submitPaths: access.mode === 'submit' ? (access.submitPaths ?? []) : [],
    subdomains: access.subdomains === true,
    entries: await Promise.all(
      shared.map(async (e) => ({
        entryId: e.id,
        title: e.title,
        host: hostOf(e.url).toLowerCase(),
        loginUrl: loginUrlOf(e),
        // Least privilege: the site's own TOTP secret is never shared with an agent.
        sealed: await sealForAgent({ username: e.username, password: e.password }, access.token),
      })),
    ),
  }
}

/** Changes to this signature mean the server-side grant must be re-sealed. */
export function grantSignature(access: AgentAccess, entries: Entry[]): string {
  const parts = access.entryIds.map((id) => `${id}:${entries.find((e) => e.id === id)?.updatedAt ?? 0}`)
  return `${access.name}|${access.expiresAt}|${access.mode ?? 'read'}|${(access.submitPaths ?? []).join(' ')}|${access.subdomains ? 1 : 0}|${parts.join(',')}`
}

export const MCP_URL = `${typeof location !== 'undefined' ? location.origin : 'https://keypassperso.vercel.app'}/api/mcp`
