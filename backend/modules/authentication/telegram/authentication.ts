import { createRemoteJWKSet, jwtVerify } from 'jose'

/* global WIKI */

const REQUEST_TIMEOUT_MS = 15000
const DEFAULT_API_BASE = 'https://oauth.telegram.org'

// Кешируем JWKS-резолверы по базовому URL
const jwksCache = new Map<string, ReturnType<typeof createRemoteJWKSet>>()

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
      WIKI.logger.warn(
        `Telegram strategy ${this.strategyId} is not configured: Client ID and Client Secret are required.`
      )
      throw new Error('ERR_STRATEGY_MISCONFIGURED')
    }

    return { clientId, clientSecret, apiBase: this.apiBase }
  }

  private get apiBase(): string {
    const custom = String(this.conf.customApiUrl || '').trim()
    if (!custom) {
      return DEFAULT_API_BASE
    }

    try {
      const parsed = new URL(custom)
      const prefix = parsed.pathname.replace(/\/$/, '')
      return `${parsed.protocol}//${parsed.hostname}${parsed.port ? `:${parsed.port}` : ''}${prefix}`
    } catch (err: any) {
      WIKI.logger.error(
        `[Telegram] Invalid customApiUrl provided: "${custom}". Falling back to default.`,
        err.message
      )
      return DEFAULT_API_BASE
    }
  }

  private getJWKS(apiBase: string) {
    let jwks = jwksCache.get(apiBase)
    if (!jwks) {
      jwks = createRemoteJWKSet(new URL(`${apiBase}/.well-known/jwks.json`))
      jwksCache.set(apiBase, jwks)
    }
    return jwks
  }

  private async reach(url: string, init: RequestInit = {}): Promise<Response> {
    try {
      return await fetch(url, {
        ...init,
        signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS)
      })
    } catch (err: any) {
      WIKI.logger.warn(`[Telegram] Could not reach ${url}: ${err.message}`)
      throw new Error('ERR_PROVIDER_REQUEST_FAILED')
    }
  }

  async authorizationUrl({ redirectUri, state, codeChallenge }: any): Promise<string> {
    const { clientId, apiBase } = this.settings()

    if (!redirectUri) {
      WIKI.logger.warn(`Telegram strategy ${this.strategyId}: redirectUri was not provided by Wiki.js.`)
      throw new Error('ERR_STRATEGY_MISCONFIGURED')
    }

    if (!state) {
      WIKI.logger.warn(`Telegram strategy ${this.strategyId}: state parameter is missing.`)
      throw new Error('ERR_INVALID_STATE')
    }

    const params = new URLSearchParams({
      client_id: clientId,
      redirect_uri: String(redirectUri),
      response_type: 'code',
      scope: 'openid profile',
      state: String(state)
    })

    if (codeChallenge) {
      params.set('code_challenge', String(codeChallenge))
      params.set('code_challenge_method', 'S256')
    }

    // Telegram OIDC требует %20 вместо + для разделения scope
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
    const postParams = new URLSearchParams({
      grant_type: 'authorization_code',
      code: String(code),
      redirect_uri: String(redirectUri || ''),
      client_id: clientId
    })

    if (codeVerifier) {
      postParams.set('code_verifier', String(codeVerifier))
    }

    const basicAuth = Buffer.from(`${clientId}:${clientSecret}`).toString('base64')

    const tokenResp = await this.reach(tokenURL, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
        Authorization: `Basic ${basicAuth}`,
        Accept: 'application/json',
        'User-Agent': 'Wiki.js'
      },
      body: postParams.toString()
    })

    const rawBody = await tokenResp.text()

    if (!tokenResp.ok) {
      WIKI.logger.error(`[Telegram] HTTP Error ${tokenResp.status}: ${rawBody}`)
      throw new Error(`Telegram API error (${tokenResp.status})`)
    }

    let tokenData: Record<string, any>
    try {
      tokenData = JSON.parse(rawBody)
    } catch (err: any) {
      WIKI.logger.error(`[Telegram] Failed to parse token response as JSON: ${rawBody}`)
      throw new Error('ERR_INVALID_PROVIDER_RESPONSE')
    }

    if (!tokenData.id_token || typeof tokenData.id_token !== 'string') {
      throw new Error('No ID token received from Telegram')
    }

    // Криптографическая проверка подписи, issuer, audience и срока действия токена
    let payload: Record<string, any>
    try {
      const JWKS = this.getJWKS(apiBase)
      const verified = await jwtVerify(tokenData.id_token, JWKS, {
        issuer: apiBase,
        audience: clientId
      })
      payload = verified.payload
    } catch (err: any) {
      WIKI.logger.error(`[Telegram] ID token verification failed: ${err.message}`)
      throw new Error('ERR_INVALID_ID_TOKEN')
    }

    // Используем постоянный числовой ID пользователя Telegram (или sub как fallback)
    const rawId = payload.id ?? payload.sub
    if (!rawId) {
      throw new Error('Telegram account ID is missing from the ID token')
    }

    const telegramId = String(rawId)
    const username =
      typeof payload.preferred_username === 'string' ? payload.preferred_username.trim() : ''

    // Запрещаем вход пользователям без установленного @username
    if (!username) {
      WIKI.logger.warn(`[Telegram] Login denied for ID ${telegramId}: username is required.`)
      throw new Error('ERR_AUTH_USERNAME_REQUIRED')
    }

    const displayName =
      typeof payload.name === 'string' && payload.name.trim()
        ? payload.name.trim()
        : username
    const picture = typeof payload.picture === 'string' ? payload.picture.trim() : ''

    const cleanIdentifier = username.toLowerCase().replace(/[^a-z0-9_]/g, '_')
    const generatedEmail = `${cleanIdentifier}@telegram.org`

    const profile = {
      id: telegramId,
      email: generatedEmail,
      displayName,
      picture,
      provider: 'telegram'
    }

    WIKI.logger.info(`[Telegram] Authenticated profile: ${profile.displayName} <${generatedEmail}>`)
    return profile
  }
}
