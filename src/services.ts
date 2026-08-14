import type { Config } from './config'
import { Providers, type RaysecHttpClient } from './providers'
import type { Target, QueryOptions, ProviderResult } from './types'

export function classify(input: string): Target {
  const value = input.trim()
  if (!value) throw new Error('目标不能为空。')
  if (/^CVE-\d{4}-\d{4,}$/i.test(value)) return { type: 'cve', value: value.toUpperCase() }
  if (/^[a-f\d]{32}$|^[a-f\d]{40}$|^[a-f\d]{64}$/i.test(value)) return { type: 'hash', value: value.toLowerCase() }
  if (/^https?:\/\//i.test(value)) {
    try {
      const url = new URL(value)
      if (url.protocol === 'http:' || url.protocol === 'https:') return { type: 'url', value: url.toString() }
    } catch {}
    throw new Error('URL 必须是包含有效主机名的 HTTP 或 HTTPS 地址。')
  }
  if (/^(?:\d{1,3}\.){3}\d{1,3}$/.test(value)) {
    if (value.split('.').every((part) => Number(part) <= 255)) return { type: 'ip', value }
    throw new Error('IPv4 地址中的每一段必须在 0 到 255 之间。')
  }
  if (/^[a-z\d](?:[a-z\d-]{0,61}[a-z\d])?(?:\.[a-z\d](?:[a-z\d-]{0,61}[a-z\d])?)+$/i.test(value)) return { type: 'domain', value: value.toLowerCase() }
  throw new Error('无法识别目标，请输入 IP、域名、URL、文件哈希或 CVE 编号。')
}

export class RaysecService {
  private readonly providers: Providers
  private readonly cache = new Map<string, { expires: number, value: ProviderResult[] }>()
  constructor(private readonly config: Config, http?: RaysecHttpClient) { this.providers = new Providers(config, http) }

  async query(target: Target, options: QueryOptions = {}) {
    const key = `${target.type}:${target.ecosystem || ''}:${target.value}:${target.version || ''}:${options.analyze ? 'analyze' : ''}`
    const cached = this.cache.get(key)
    if (cached && cached.expires > Date.now()) return cached.value
    const value = await this.providers.query(target, options)
    if (this.config.cacheTtlMinutes > 0) this.cache.set(key, { expires: Date.now() + this.config.cacheTtlMinutes * 60_000, value })
    return value
  }
}
