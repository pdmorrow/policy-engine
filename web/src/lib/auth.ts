// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 Peter Morrow <pdmorrow@gmail.com>

// API token storage for the policy-engine web UI. See docs/authentication.md.
//
// Auth is optional on the engine: when POLICY_ENGINE_API_TOKEN is unset the UI
// never sees a 401 and never asks for a token. When it is set, the first 401
// raises the token prompt; the token then rides in `Authorization: Bearer` on
// GraphQL requests and in `?token=` on WebSocket URLs (browsers can't set
// headers on a WS upgrade).
//
// The token lives in localStorage so it survives a reload. localStorage is
// XSS-reachable; the UI renders no user-supplied HTML, and the token grants
// nothing beyond what the UI itself can already do.

const TOKEN_KEY = 'policy_engine_api_token'
export const AUTH_REQUIRED_EVENT = 'policy-engine-auth-required'
export const AUTH_CHANGED_EVENT = 'policy-engine-auth-changed'

export function getToken(): string | null {
  return localStorage.getItem(TOKEN_KEY)
}

export function setToken(token: string) {
  localStorage.setItem(TOKEN_KEY, token)
  window.dispatchEvent(new Event(AUTH_CHANGED_EVENT))
}

/** Drop the stored token and ask the root to show the token prompt. */
export function requireToken() {
  localStorage.removeItem(TOKEN_KEY)
  window.dispatchEvent(new Event(AUTH_REQUIRED_EVENT))
}

/** Build a same-origin WebSocket URL, with `?token=` when a token is stored. */
export function wsUrl(path: string): string {
  const protocol = window.location.protocol === 'https:' ? 'wss:' : 'ws:'
  const url = new URL(`${protocol}//${window.location.host}${path}`)
  const token = getToken()
  if (token) url.searchParams.set('token', token)
  return url.toString()
}

/** Check `token` against the engine; true if it is accepted. */
export async function verifyToken(token: string): Promise<{ ok: boolean; error?: string }> {
  let resp: Response
  try {
    resp = await fetch('/graphql', {
      method: 'POST',
      headers: { 'content-type': 'application/json', authorization: `Bearer ${token}` },
      body: JSON.stringify({ query: '{ __typename }' }),
    })
  } catch (e) {
    return { ok: false, error: `network error: ${e instanceof Error ? e.message : String(e)}` }
  }
  if (resp.status === 401) return { ok: false, error: 'invalid token' }
  if (!resp.ok) return { ok: false, error: `server error (${resp.status})` }
  return { ok: true }
}
