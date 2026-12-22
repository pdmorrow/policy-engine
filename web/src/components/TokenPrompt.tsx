// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 Peter Morrow <pdmorrow@gmail.com>

import { useState } from 'react'
import { setToken, verifyToken } from '../lib/auth'

/** Shown when the engine requires an API token (POLICY_ENGINE_API_TOKEN). */
export function TokenPrompt({ onSuccess }: { onSuccess: () => void }) {
  const [token, setTokenInput] = useState('')
  const [error, setError] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)

  const submit = async (e: React.FormEvent) => {
    e.preventDefault()
    const t = token.trim()
    if (!t) return
    setBusy(true)
    setError(null)
    const res = await verifyToken(t)
    setBusy(false)
    if (res.ok) {
      setToken(t)
      onSuccess()
    } else {
      setError(res.error ?? 'invalid token')
    }
  }

  return (
    <div className="min-h-screen bg-gray-900 text-white flex items-center justify-center">
      <form onSubmit={submit} className="bg-gray-800 border border-gray-700 rounded-lg p-6 w-full max-w-sm space-y-4">
        <h1 className="text-xl font-bold">Policy Engine</h1>
        <p className="text-sm text-gray-400">
          This engine requires an API token (<code>POLICY_ENGINE_API_TOKEN</code>).
        </p>
        <input
          type="password"
          autoFocus
          autoComplete="current-password"
          value={token}
          onChange={(e) => setTokenInput(e.target.value)}
          placeholder="API token"
          className="w-full px-3 py-2 rounded bg-gray-900 border border-gray-600 focus:outline-none focus:border-blue-500"
        />
        {error && <p className="text-sm text-red-400">{error}</p>}
        <button
          type="submit"
          disabled={busy || !token.trim()}
          className="w-full py-2 rounded bg-blue-600 hover:bg-blue-500 disabled:opacity-50"
        >
          {busy ? 'Checking…' : 'Continue'}
        </button>
      </form>
    </div>
  )
}
