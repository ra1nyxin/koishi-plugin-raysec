import axios, { type AxiosAdapter, type AxiosInstance, type AxiosRequestConfig } from 'axios'
import { ProxyAgent } from 'proxy-agent'
import type { Config } from './config'
import type { ProviderResult, Target } from './types'

const retryableCodes = new Set(['ECONNABORTED', 'ECONNRESET', 'ECONNREFUSED', 'ENETUNREACH', 'ETIMEDOUT'])

function retryDelay(error: any, attempt: number) {
  const retryAfter = error?.response?.headers?.['retry-after']
  const seconds = typeof retryAfter === 'string' ? Number(retryAfter) : Number.NaN
  if (Number.isFinite(seconds) && seconds >= 0) return Math.min(seconds * 1000, 30_000)
  return Math.min(500 * 2 ** attempt, 8_000)
}

export function isRetryable(error: any) {
  const status = error?.response?.status
  return status === 408 || status === 429 || status >= 500 || retryableCodes.has(error?.code)
}

export class RaysecHttpClient {
  private readonly api: AxiosInstance
  private readonly retries: number

  constructor(config: Pick<Config, 'requestTimeout' | 'requestRetries' | 'proxyMode' | 'proxyUrl'>, adapter?: AxiosAdapter) {
    const proxyUrl = config.proxyUrl?.trim()
    if (config.proxyMode === 'config' && !proxyUrl) throw new Error('proxyMode 为 config 时必须填写 proxyUrl。')
    const agent = config.proxyMode === 'environment'
      ? new ProxyAgent()
      : config.proxyMode === 'config'
        ? new ProxyAgent({ getProxyForUrl: () => proxyUrl! })
        : undefined
    this.api = axios.create({
      timeout: config.requestTimeout,
      adapter,
      proxy: false,
      httpAgent: agent,
      httpsAgent: agent,
      headers: { Accept: 'application/json', 'User-Agent': 'koishi-plugin-raysec/0.0.1' },
    })
    this.retries = config.requestRetries
  }

  async request<T = any>(config: AxiosRequestConfig): Promise<T> {
    for (let attempt = 0; ; attempt++) {
      try {
        const response = await this.api.request<T>(config)
        return response.data
      } catch (error) {
        if (attempt >= this.retries || !isRetryable(error)) throw error
        await new Promise<void>((resolve) => setTimeout(resolve, retryDelay(error, attempt)))
      }
    }
  }
}

export class Providers {
  private readonly http: RaysecHttpClient
  private kev?: { fetchedAt: number, ids: Set<string> }

  constructor(private readonly config: Config, http?: RaysecHttpClient) { this.http = http || new RaysecHttpClient(config) }

  async query(target: Target, options: { analyze?: boolean } = {}): Promise<ProviderResult[]> {
    const jobs: Array<{ source: string, task: Promise<ProviderResult | null> }> = []
    if (['ip', 'domain', 'hash', 'url'].includes(target.type)) jobs.push({ source: 'VirusTotal', task: this.virustotal(target, options.analyze) })
    if (target.type === 'cve') {
      jobs.push({ source: 'NVD', task: this.nvd(target) })
      if (this.config.enableOsv) jobs.push({ source: 'OSV', task: this.osvCve(target) })
      if (this.config.enableCisaKev) jobs.push({ source: 'CISA KEV', task: this.cisaKev(target) })
    }
    if (target.type === 'package' && this.config.enableOsv) jobs.push({ source: 'OSV', task: this.osvPackage(target) })
    const settled = await Promise.allSettled(jobs.map((job) => job.task))
    return settled.flatMap((item, index) => {
      if (item.status === 'fulfilled') return item.value ? [item.value] : []
      return [this.failure(jobs[index].source, item.reason)]
    })
  }

  private async virustotal(target: Target, analyze = false): Promise<ProviderResult> {
    if (!this.config.virustotalKey) return { source: 'VirusTotal', summary: ['未配置 API Key'] }
    const headers = { 'x-apikey': this.config.virustotalKey }
    if (target.type === 'url' && analyze && this.config.enableUrlAnalyze) {
      const body = new URLSearchParams({ url: target.value })
      const data = await this.http.request<any>({ method: 'POST', url: 'https://www.virustotal.com/api/v3/urls', data: body.toString(), headers: { ...headers, 'content-type': 'application/x-www-form-urlencoded' } })
      return { source: 'VirusTotal', summary: [`已提交 URL 分析任务：${data?.data?.id || '未知'}`], url: `https://www.virustotal.com/gui/url/${this.urlId(target.value)}` }
    }
    const path = target.type === 'ip' ? `ip_addresses/${target.value}` : target.type === 'domain' ? `domains/${target.value}` : target.type === 'hash' ? `files/${target.value}` : `urls/${this.urlId(target.value)}`
    const data = await this.http.request<any>({ url: `https://www.virustotal.com/api/v3/${path}`, headers })
    const attrs = data?.data?.attributes || {}
    const stats = attrs.last_analysis_stats
    const summary = stats ? [`恶意 ${stats.malicious || 0}，可疑 ${stats.suspicious || 0}，无害 ${stats.harmless || 0}`] : ['已取得对象信息']
    if (attrs.reputation !== undefined) summary.push(`信誉分：${attrs.reputation}`)
    return { source: 'VirusTotal', summary, url: `https://www.virustotal.com/gui/${target.type}/${target.value}` }
  }

  private async nvd(target: Target): Promise<ProviderResult> {
    const headers = this.config.nvdKey ? { apiKey: this.config.nvdKey } : undefined
    const data = await this.http.request<any>({ url: 'https://services.nvd.nist.gov/rest/json/cves/2.0', params: { cveId: target.value }, headers })
    const cve = data?.vulnerabilities?.[0]?.cve
    if (!cve) return { source: 'NVD', summary: ['未找到记录'] }
    const desc = cve.descriptions?.find((item: any) => item.lang === 'en')?.value || '无描述'
    const metric = cve.metrics?.cvssMetricV31?.[0]?.cvssData || cve.metrics?.cvssMetricV2?.[0]?.cvssData
    return { source: 'NVD', title: cve.id, summary: [`${desc.slice(0, 240)}${desc.length > 240 ? '…' : ''}`, metric ? `CVSS ${metric.baseScore} (${metric.baseSeverity || '未知'})` : '暂无 CVSS'], url: `https://nvd.nist.gov/vuln/detail/${cve.id}` }
  }

  private async osvCve(target: Target): Promise<ProviderResult> {
    const data = await this.http.request<any>({ url: `https://api.osv.dev/v1/vulns/${encodeURIComponent(target.value)}` })
    const aliases = (data?.aliases || []).filter((id: string) => id !== target.value)
    const affected = data?.affected?.length || 0
    return { source: 'OSV', summary: [affected ? `受影响软件包：${affected} 个` : '未列出受影响软件包', aliases.length ? `关联编号：${aliases.slice(0, 5).join('、')}` : '未提供其它关联编号'], url: `https://osv.dev/vulnerability/${target.value}` }
  }

  private async osvPackage(target: Target): Promise<ProviderResult> {
    const packageQuery: any = { package: { name: target.value, ecosystem: target.ecosystem } }
    if (target.version) packageQuery.version = target.version
    const data = await this.http.request<any>({ method: 'POST', url: 'https://api.osv.dev/v1/query', data: packageQuery })
    const vulns = data?.vulns || []
    return { source: 'OSV', summary: [vulns.length ? `发现漏洞：${vulns.length} 条` : '未发现漏洞'], url: 'https://osv.dev/list' }
  }

  private async cisaKev(target: Target): Promise<ProviderResult> {
    if (!this.kev || Date.now() - this.kev.fetchedAt > 6 * 60 * 60 * 1000) {
      const data = await this.http.request<any>({ url: this.config.cisaKevUrl })
      this.kev = { fetchedAt: Date.now(), ids: new Set((data?.vulnerabilities || []).map((item: any) => item.cveID)) }
    }
    return { source: 'CISA KEV', summary: [this.kev.ids.has(target.value) ? '已列入已知被利用漏洞目录' : '未列入 CISA KEV 目录'], url: 'https://www.cisa.gov/known-exploited-vulnerabilities-catalog' }
  }

  private urlId(value: string) {
    return Buffer.from(value).toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
  }

  private failure(source: string, error: any): ProviderResult {
    const status = error?.response?.status
    const message = status === 401 ? '认证失败，请检查插件配置中的 API Key。'
      : status === 403 ? '访问被上游服务拒绝。'
        : status === 404 ? '未找到对应记录。'
          : status === 429 ? '请求频率受限，请稍后重试。'
            : status >= 500 ? '上游服务暂时不可用。'
              : error?.code === 'ECONNABORTED' || error?.code === 'ETIMEDOUT' ? '请求超时。'
                : '请求失败，请稍后重试。'
    return { source, summary: [message], failed: true }
  }
}
