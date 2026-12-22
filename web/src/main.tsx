// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 Peter Morrow <pdmorrow@gmail.com>

// Entry point: defines the root <Root> component alongside bootstrap/render
// code, so the fast-refresh "only export components" rule doesn't apply here.
/* eslint-disable react-refresh/only-export-components */

import { StrictMode, useEffect, useState } from 'react'
import { createRoot } from 'react-dom/client'
import { ApolloClient, ApolloProvider, HttpLink, InMemoryCache, from } from '@apollo/client'
import { setContext } from '@apollo/client/link/context'
import { onError } from '@apollo/client/link/error'
import './index.css'
import App from './App'
import { TokenPrompt } from './components/TokenPrompt'
import { AUTH_CHANGED_EVENT, AUTH_REQUIRED_EVENT, getToken, requireToken } from './lib/auth'

const httpLink = new HttpLink({ uri: '/graphql' })

// Send the stored API token, if any, on every GraphQL request.
const authLink = setContext((_, { headers }) => {
  const token = getToken()
  return {
    headers: {
      ...headers,
      ...(token ? { authorization: `Bearer ${token}` } : {}),
    },
  }
})

// A 401 means the engine requires a token and we have none or a wrong one:
// drop it and show the token prompt. actix returns the 401 as an HTTP status,
// which Apollo surfaces as a networkError.
const authErrorLink = onError(({ networkError }) => {
  const status =
    networkError && 'statusCode' in networkError
      ? (networkError as { statusCode?: number }).statusCode
      : undefined
  if (status === 401) {
    requireToken()
  }
})

// keyFields: false — these types have no stable id field; store inline in ROOT_QUERY
const client = new ApolloClient({
  link: from([authErrorLink, authLink, httpLink]),
  cache: new InMemoryCache({
    typePolicies: {
      EthertypeStatsOutput: { keyFields: false },
      NonIpSenderOutput: { keyFields: false },
    },
  }),
})

function Root() {
  const [needsToken, setNeedsToken] = useState(false)

  useEffect(() => {
    const onRequired = () => setNeedsToken(true)
    const onChanged = () => setNeedsToken(false)
    window.addEventListener(AUTH_REQUIRED_EVENT, onRequired)
    window.addEventListener(AUTH_CHANGED_EVENT, onChanged)
    return () => {
      window.removeEventListener(AUTH_REQUIRED_EVENT, onRequired)
      window.removeEventListener(AUTH_CHANGED_EVENT, onChanged)
    }
  }, [])

  if (needsToken) {
    return <TokenPrompt onSuccess={() => setNeedsToken(false)} />
  }
  return (
    <ApolloProvider client={client}>
      <App />
    </ApolloProvider>
  )
}

createRoot(document.getElementById('root')!).render(
  <StrictMode>
    <Root />
  </StrictMode>,
)
