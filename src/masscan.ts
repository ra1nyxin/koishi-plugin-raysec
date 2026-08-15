import { execFile } from 'node:child_process'
import { resolve4 } from 'node:dns/promises'
import { stat } from 'node:fs/promises'
import { basename, dirname, isAbsolute, join, win32 } from 'node:path'
import { promisify } from 'node:util'
import type { Config } from './config'
import { expandNmapPath } from './nmap'

const execFileAsync = promisify(execFile)

export type MasscanMode = 'basic' | 'quick' | 'full' | 'banner' | 'discover'

export interface MasscanResult {
  mode: MasscanMode
  target: string
  command: string
  output: string
}

export interface ResolvedMasscanTarget {
  display: string
  addresses: string[]
}

export interface MasscanRunOptions {
  rate?: number
  wait?: number
}

const quickPorts = '21,22,23,25,53,80,110,135,139,143,443,445,3389,3306,5432,6379,8080,8443'

function isIpv4(value: string) {
  return /^(?:\d{1,3}\.){3}\d{1,3}$/.test(value) && value.split('.').every((part) => Number(part) <= 255)
}

function isDomain(value: string) {
  return /^[a-z\d](?:[a-z\d-]{0,61}[a-z\d])?(?:\.[a-z\d](?:[a-z\d-]{0,61}[a-z\d])?)+$/i.test(value)
}

export function normalizeMasscanTarget(input: string) {
  const value = input.trim()
  if (!value || /^-/.test(value) || /[\0\r\n\s]/.test(value)) throw new Error('目标不能为空、不能以 - 开头，也不能包含空白或换行字符。')
  try {
    if (/^[a-z][a-z\d+.-]*:\/\//i.test(value)) {
      const url = new URL(value)
      if (url.protocol !== 'http:' && url.protocol !== 'https:') throw new Error()
      if (!url.hostname) throw new Error()
      return url.hostname
    }
  } catch {
    throw new Error('URL 必须是有效的 HTTP 或 HTTPS 地址。')
  }
  if (isIpv4(value) || isDomain(value)) return value.toLowerCase()
  const cidr = value.match(/^((?:\d{1,3}\.){3}\d{1,3})\/(\d{1,2})$/)
  if (cidr && isIpv4(cidr[1]) && Number(cidr[2]) <= 32) return value
  throw new Error('目标必须是有效的 IPv4 地址、IPv4 CIDR、域名或 HTTP/HTTPS URL。')
}

export async function resolveMasscanTarget(
  input: string,
  resolveIpv4: (hostname: string) => Promise<string[]> = resolve4,
): Promise<ResolvedMasscanTarget> {
  const target = normalizeMasscanTarget(input)
  if (isIpv4(target) || target.includes('/')) return { display: target, addresses: [target] }
  try {
    const addresses = [...new Set((await resolveIpv4(target)).filter(isIpv4))]
    if (addresses.length) return { display: target, addresses }
  } catch {
    // Use the same user-facing error for lookup failures and empty A records.
  }
  throw new Error(`无法将域名解析为 IPv4 地址：${target}`)
}

export function getMasscanCandidates(
  config: Pick<Config, 'masscanPath' | 'masscanDefaultPaths'>,
  env: NodeJS.ProcessEnv = process.env,
) {
  const seen = new Set<string>()
  return [env.MASSCAN_PATH, config.masscanPath, ...config.masscanDefaultPaths].flatMap((candidate) => {
    if (!candidate) return []
    const value = expandNmapPath(candidate, env)
    if (!value) return []
    const key = process.platform === 'win32' ? value.toLowerCase() : value
    if (seen.has(key)) return []
    seen.add(key)
    return [value]
  })
}

export function buildMasscanArgs(mode: MasscanMode, target: string, options: MasscanRunOptions = {}) {
  if (options.rate !== undefined && (!Number.isFinite(options.rate) || options.rate <= 0)) throw new Error('Masscan rate 必须是正数。')
  if (options.wait !== undefined && (!Number.isFinite(options.wait) || options.wait < 0)) throw new Error('Masscan wait 不能为负数。')
  const common = [
    ...(options.rate === undefined ? [] : ['--rate', String(options.rate)]),
    ...(options.wait === undefined ? [] : ['--wait', String(options.wait)]),
  ]
  switch (mode) {
    case 'quick': return ['-p', quickPorts, ...common, target]
    case 'full': return ['-p', '1-65535', ...common, target]
    case 'banner': return ['-p', '1-1024', '--banners', ...common, target]
    case 'discover': return ['--ping', ...common, target]
    default: return ['-p', '1-1024', ...common, target]
  }
}

export function truncateMasscanOutput(output: string, maxChars: number) {
  if (output.length <= maxChars) return output
  const suffix = `\n[!] 输出已截断，完整结果已作为附件发送（原始输出共 ${output.length} 个字符）。`
  if (suffix.length >= maxChars) return output.slice(0, maxChars)
  return `${output.slice(0, Math.max(0, maxChars - suffix.length))}${suffix}`
}

export class MasscanRunner {
  private resolvedPath?: string

  constructor(private readonly config: Config) {}

  async run(mode: MasscanMode, input: string, options: MasscanRunOptions = {}, onStart?: (target: string) => Promise<void> | void): Promise<MasscanResult> {
    if (!this.config.acceptMasscanRisk) throw new Error('Masscan 功能尚未确认风险责任。请由部署者在插件配置中勾选风险确认后再使用。')
    const target = await resolveMasscanTarget(input)
    const executable = await this.resolveExecutable()
    try {
      await onStart?.(target.display)
      const commands: string[] = []
      const outputs: string[] = []
      for (const address of target.addresses) {
        const args = buildMasscanArgs(mode, address, options)
        commands.push([executable, ...args].map((item) => JSON.stringify(item)).join(' '))
        const result = await execFileAsync(executable, args, {
          timeout: this.config.masscanTimeout,
          maxBuffer: 4 * 1024 * 1024,
          windowsHide: true,
        })
        const output = (result.stdout || result.stderr || '').trim()
        if (target.addresses.length > 1) outputs.push(`[*] IPv4：${address}\n${output || '[!] Masscan 未返回可显示的输出。'}`)
        else outputs.push(output)
      }
      return { mode, target: target.display, command: commands.join('\n'), output: outputs.join('\n\n').trim() }
    } catch (error: any) {
      const detail = [error.stdout, error.stderr, error.message].filter(Boolean).join('\n').trim()
      if (error.code === 'ENOENT') throw new Error(`找不到 Masscan 可执行文件：${executable}`)
      if (error.killed || error.signal === 'SIGTERM') throw new Error(`Masscan 扫描超时（>${this.config.masscanTimeout}ms）。`)
      throw new Error(`Masscan 执行失败：${detail.slice(-1800)}`)
    }
  }

  private async resolveExecutable() {
    if (this.resolvedPath) return this.resolvedPath
    const tried: string[] = []
    for (const candidate of getMasscanCandidates(this.config)) {
      const executable = await this.normalizeCandidate(candidate)
      tried.push(executable)
      try {
        await execFileAsync(executable, ['--version'], { timeout: 5000, maxBuffer: 64 * 1024, windowsHide: true })
        this.resolvedPath = executable
        return executable
      } catch {
        // Try the next configured candidate.
      }
    }
    const source = this.config.masscanPath.trim()
      ? `自定义路径及默认路径列表：${tried.join('、') || '为空'}`
      : `默认路径列表：${tried.join('、') || '为空'}`
    throw new Error(`未找到可用的 Masscan（${source}）。请安装 Masscan 或修改 masscanPath/masscanDefaultPaths。`)
  }

  private async normalizeCandidate(candidate: string) {
    const path = process.platform === 'win32' ? win32 : { basename, dirname, isAbsolute, join }
    if (!path.isAbsolute(candidate)) return candidate
    const executableName = process.platform === 'win32' ? 'masscan.exe' : 'masscan'
    try {
      if (!(await stat(candidate)).isDirectory()) return candidate
    } catch {
      // Scoop-built tools may place the executable under current/bin.
      const binExecutable = path.join(path.dirname(candidate), 'bin', path.basename(candidate))
      try {
        if ((await stat(binExecutable)).isFile()) return binExecutable
      } catch {
        // Let the version probe produce the final not-found message.
      }
      return candidate
    }
    const directExecutable = path.join(candidate, executableName)
    try {
      if ((await stat(directExecutable)).isFile()) return directExecutable
    } catch {
      // Try a standard source-build bin subdirectory.
    }
    const binExecutable = path.join(candidate, 'bin', executableName)
    try {
      if ((await stat(binExecutable)).isFile()) return binExecutable
    } catch {
      // Let the version probe produce the final not-found message.
    }
    return directExecutable
  }
}
