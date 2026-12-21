// Agent access: credentials shared with an AI agent, sealed under a key derived from the agent's
// access token. The server stores only sha256(token) and ciphertext, so it can open a shared entry
// only while serving a request that carries the token. The main vault is never involved.

import { createCipheriv, createDecipheriv, createHash, hkdfSync, randomBytes } from 'node:crypto'
import { del, list } from '@vercel/blob'
import { readJson, removeJson, writeJson } from './store.js'
import type { Cookie } from './web.js'

const AGENTS_PATH = 'kpp/agents.json'
const LEGACY_LOG_PATH = 'kpp/agent-log.json'
const LOG_PREFIX = 'kpp/agent-log/'
const SESSION_PREFIX = 'kpp/agent-sessions/'
const LOG_KEEP = 500
const LOG_SHOW = 100
export const SESSION_TTL_MS = 30 * 60 * 1000
export const MAX_GRANT_TTL_MS = 90 * 24 * 3600 * 1000

export interface SealedBox {
  iv: string
  ct: string
}

export interface SharedEntry {
  entryId: string
  title: string
  host: string // allowed domain
  loginUrl: string // pinned login page; the agent cannot choose another one
  sealed: SealedBox // { username, password } as JSON
}

export type AgentMode = 'read' | 'submit'

export interface AgentGrant {
  id: string
  name: string
  tokenHash: string
  createdAt: number
  expiresAt: number
  mode: AgentMode // 'read': site_submit refused
  submitPaths: string[] // path prefixes site_submit may post to (mode 'submit' only)
  subdomains: boolean // also allow subdomains of each entry's host
  entries: SharedEntry[]
}

export interface Credential {
  username: string
  password: string
  url?: string // grants sealed before login pinning
}

export interface LogEvent {
  at: number
  agentId: string
  agentName: string
  tool: string
  entry?: string
  url?: string // origin + path only, never the query string
  method?: string
  fields?: Record<string, string> // submitted form fields, sensitive values redacted
  ok: boolean
  detail?: string
}

export function tokenHash(token: string): string {
  return createHash('sha256').update(token).digest('hex')
}

/** Must match src/lib/agents.ts: HKDF-SHA256(token bytes, zero salt, "kpp-agent-v1") -> AES-256-GCM. */
function agentKey(token: string): Buffer {
  return Buffer.from(hkdfSync('sha256', Buffer.from(token, 'utf8'), Buffer.alloc(32), 'kpp-agent-v1', 32))
}

export function openBox<T>(box: SealedBox, token: string): T {
  const buf = Buffer.from(box.ct, 'base64')
  const d = createDecipheriv('aes-256-gcm', agentKey(token), Buffer.from(box.iv, 'base64'))
  d.setAuthTag(buf.subarray(buf.length - 16))
  return JSON.parse(Buffer.concat([d.update(buf.subarray(0, buf.length - 16)), d.final()]).toString('utf8')) as T
}

export function sealBox(value: unknown, token: string): SealedBox {
  const iv = randomBytes(12)
  const c = createCipheriv('aes-256-gcm', agentKey(token), iv)
  const ct = Buffer.concat([c.update(JSON.stringify(value), 'utf8'), c.final(), c.getAuthTag()])
  return { iv: iv.toString('base64'), ct: ct.toString('base64') }
}

// ---------- Grants ----------

/** Fills safe defaults for grants stored before read-only mode, pinning and mandatory expiry existed. */
function normalizeGrant(g: Partial<AgentGrant> & Pick<AgentGrant, 'id' | 'tokenHash' | 'entries'>): AgentGrant {
  const createdAt = g.createdAt || 0
  const cap = createdAt + MAX_GRANT_TTL_MS
  return {
    id: g.id,
    name: g.name ?? 'Agent',
    tokenHash: g.tokenHash,
    createdAt,
    expiresAt: g.expiresAt ? Math.min(g.expiresAt, cap) : cap,
    mode: g.mode === 'submit' ? 'submit' : 'read',
    submitPaths: Array.isArray(g.submitPaths) ? g.submitPaths : [],
    subdomains: g.subdomains === true,
    entries: g.entries.map((e) => ({ ...e, loginUrl: e.loginUrl ?? '' })),
  }
}

export async function loadGrants() {
  const loaded = await readJson<{ agents: AgentGrant[] }>(AGENTS_PATH)
  return { agents: (loaded?.value.agents ?? []).map(normalizeGrant), etag: loaded?.etag ?? null }
}

export async function updateGrants(fn: (agents: AgentGrant[]) => AgentGrant[]): Promise<AgentGrant[]> {
  for (let attempt = 0; attempt < 3; attempt++) {
    const { agents, etag } = await loadGrants()
    const next = fn(agents)
    if (await writeJson(AGENTS_PATH, { agents: next }, etag)) return next
  }
  throw new Error('Conflit, réessaie')
}

export async function findGrant(token: string): Promise<AgentGrant | null> {
  const h = tokenHash(token)
  const { agents } = await loadGrants()
  const grant = agents.find((a) => a.tokenHash === h)
  if (!grant || grant.expiresAt < Date.now()) return null
  return grant
}

// ---------- Usage log: append-only, one blob per event ----------
// Names sort newest first (inverted timestamp), so concurrent calls never overwrite each other.

function logPath(at: number): string {
  return `${LOG_PREFIX}${String(9_999_999_999_999 - at).padStart(13, '0')}-${randomBytes(4).toString('hex')}.json`
}

export async function loadLog(): Promise<LogEvent[]> {
  const { blobs } = await list({ prefix: LOG_PREFIX, limit: LOG_SHOW })
  const paths = blobs.map((b) => b.pathname).sort()
  const events = (await Promise.all(paths.map((p) => readJson<LogEvent>(p).then((r) => r?.value ?? null).catch(() => null)))).filter(
    (e): e is LogEvent => e !== null,
  )
  const legacy = (await readJson<{ events: LogEvent[] }>(LEGACY_LOG_PATH).catch(() => null))?.value.events ?? []
  return [...events, ...legacy].sort((a, b) => b.at - a.at).slice(0, LOG_SHOW)
}

/** Best-effort append; logging must never break a tool call. */
export async function appendLog(ev: LogEvent): Promise<void> {
  try {
    await writeJson(logPath(ev.at), ev, null)
    // Occasional pruning keeps the newest LOG_KEEP events.
    if (Math.random() < 0.05) {
      const { blobs } = await list({ prefix: LOG_PREFIX, limit: 1000 })
      const old = blobs.map((b) => b.pathname).sort().slice(LOG_KEEP)
      if (old.length) await del(old)
    }
  } catch (err) {
    console.error('agent log failed', err)
  }
}

// ---------- Browsing sessions (cookie jars), sealed under the agent key ----------

export interface SiteSession {
  agentId: string
  entryId: string
  host: string
  cookies: Cookie[]
  password: string // kept only to redact it from any page returned to the agent
  username: string
  expiresAt: number
}

function sessionPath(handle: string): string {
  return `${SESSION_PREFIX}${tokenHash(handle)}.json`
}

export function newHandle(): string {
  return `kps_${randomBytes(18).toString('base64url')}`
}

export async function saveSession(handle: string, s: SiteSession, token: string): Promise<void> {
  const path = sessionPath(handle)
  const existing = await readJson<SealedBox>(path)
  await writeJson(path, sealBox(s, token), existing?.etag ?? null)
}

export async function dropSession(handle: string): Promise<void> {
  await removeJson(sessionPath(handle))
}

export async function loadSession(handle: string, token: string): Promise<SiteSession | null> {
  const loaded = await readJson<SealedBox>(sessionPath(handle))
  if (!loaded) return null
  try {
    const s = openBox<SiteSession>(loaded.value, token)
    if (s.expiresAt < Date.now()) {
      await removeJson(sessionPath(handle))
      return null
    }
    // Sessions saved before the Domain/Path-aware jar held a plain name->value map.
    return { ...s, cookies: Array.isArray(s.cookies) ? s.cookies : [], username: s.username ?? '' }
  } catch {
    return null // sealed for another agent
  }
}

/** Deletes every browsing session (used when all agents are revoked). */
export async function dropAllSessions(): Promise<void> {
  const { blobs } = await list({ prefix: SESSION_PREFIX, limit: 1000 })
  if (blobs.length) await del(blobs.map((b) => b.pathname))
}
