import crypto from 'crypto'

/* global WIKI */

const REQUEST_TIMEOUT_MS = 15000

export default class TelegramAuthentication {
  strategyId: string
  conf: Record<string, any>
  module?: string

  constructor(strategyId: string, conf: Record<string, any>) {
    this.strategyId = strategyId
    this.conf = conf
  }

  private settings(): { clientId: string; clientSecret: string; apiBase: string } {
    const clientId = String(this.conf.clientId || '').trim()
    const clientSecret = String(this.conf.clientSecret || '').trim()
    if (!clientId || !clientSecret) {
      WIKI.logger.warn(`Telegram strategy ${this.strategyId} is not configured: Client ID and Client Secret are required.`)
      throw new Error('ERR_STRATEGY_MISCONFIGURED')
    }
    return { clientId, clientSecret, apiBase: this.apiBase }
  }

  private get apiBase(): string {
    const custom = String(this.conf.customApiUrl || '').trim()
    if (!custom) {
      return 'https://oauth.telegram.org'
    }
    try {
      const parsed = new URL(custom)
      const prefix = parsed.pathname.replace(/\/$/, '')
      return `${parsed.protocol}//${parsed.hostname}${parsed.port ? `:${parsed.port}` : ''}${prefix}`
    } catch (err: any) {
      WIKI.logger.error(`[Telegram] Invalid customApiUrl provided: "${custom}". Falling back to default.`, err.message)
      return 'https://oauth.telegram.org'
    }
  }

  private async reach(url: string, init: RequestInit = {}): Promise<Response> {
    try {
      return await fetch(url, { ...init, signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS) })
    } catch (err: any) {
      WIKI.logger.warn(`[Telegram] could not reach ${url}: ${err.message}`)
      throw new Error('ERR_PROVIDER_REQUEST_FAILED')
    }
  }

  async authorizationUrl({ redirectUri, state, codeChallenge }: any): Promise<string> {
    const { clientId, apiBase } = this.settings()

    if (!redirectUri) {
      WIKI.logger.warn(`Telegram strategy ${this.strategyId}: redirectUri was not provided by Wiki.js.`)
      throw new Error('ERR_STRATEGY_MISCONFIGURED')
    }

    const params = new URLSearchParams({
      client_id: clientId,
      redirect_uri: String(redirectUri),
      response_type: 'code',
      scope: 'openid profile',
      state: String(state || '')
    })

    if (codeChallenge) {
      params.set('code_challenge', String(codeChallenge))
      params.set('code_challenge_method', 'S256')
    }

    // Telegram OIDC ожидает %20 вместо + в scope
    const queryString = params.toString().replace(/\+/g, '%20')
    const redirectURL = `${apiBase}/auth?${queryString}`

    WIKI.logger.info(`[Telegram] Redirecting to: ${redirectURL}`)
    return redirectURL
  }

  async profile({ code, redirectUri, codeVerifier }: any): Promise<any> {
    const { clientId, clientSecret, apiBase } = this.settings()

    if (!code) {
      throw new Error('ERR_NO_AUTHORIZATION_CODE')
    }

    const tokenURL = `${apiBase}/token`

    const postData = new URLSearchParams({
      grant_type: 'authorization_code',
      code: String(code),
      redirect_uri: String(redirectUri || ''),
      client_id: clientId,
      ...(codeVerifier ? { code_verifier: String(codeVerifier) } : {})
    }).toString()

    const basicAuth = Buffer.from(`${clientId}:${clientSecret}`).toString('base64')

    const tokenResp = await this.reach(tokenURL, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
        'Content-Length': String(Buffer.byteLength(postData)),
        Authorization: `Basic ${basicAuth}`,
        Accept: 'application/json',
        'User-Agent': 'Wiki.js'
      },
      body: postData
    })

    const body = await tokenResp.text()

    if (!tokenResp.ok) {
      WIKI.logger.error(`[Telegram] HTTP Error ${tokenResp.status}: ${body}`)
      throw new Error(`Telegram API error (${tokenResp.status})`)
    }

    const tokenData = JSON.parse(body)
    if (!tokenData.id_token) {
      throw new Error('No ID token received')
    }

    const payload = decodeJWT(tokenData.id_token)
    if (!payload) {
      throw new Error('Failed to decode ID token')
    }

    const rawId = payload.sub || payload.id
    if (!rawId) {
      throw new Error('Telegram account ID is missing from the ID token')
    }

    const telegramId = String(rawId)
    const username = payload.preferred_username ? String(payload.preferred_username).trim() : ''
    const name = payload.name && String(payload.name).trim() ? String(payload.name).trim() : (username || `User ${telegramId}`)
    const picture = payload.picture ? String(payload.picture).trim() : ''

    const cleanIdentifier = username
      ? username.toLowerCase().replace(/[^a-z0-9_]/g, '_')
      : `tg_${telegramId}`
    const generatedEmail = `${cleanIdentifier}@telegram.org`

    const profile = {
      id: telegramId,
      email: generatedEmail,
      displayName: name,
      picture,
      provider: 'telegram'
    }

    WIKI.logger.info(`[Telegram] Profile: ${profile.displayName} <${generatedEmail}>`)
    return profile
  }
}

function decodeJWT(token: string): Record<string, any> | null {
  try {
    const parts = token.split('.')
    if (parts.length !== 3) return null
    const base64 = parts[1].replace(/-/g, '+').replace(/_/g, '/')
    return JSON.parse(Buffer.from(base64, 'base64').toString('utf8'))
  } catch (err: any) {
    WIKI.logger.error(`[Telegram] JWT decode error:`, err.message)
    return null
  }
}
