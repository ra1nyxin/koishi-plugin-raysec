import { execFile } from 'node:child_process'
import { stat } from 'node:fs/promises'
import { basename, dirname, isAbsolute, join, win32 } from 'node:path'
import { promisify } from 'node:util'
import type { Config } from './config'

const execFileAsync = promisify(execFile)

export type NmapMode =
  | 'basic'
  | 'quick'
  | 'version'
  | 'vuln'
  | 'discover'
  | 'safe'
  | 'intrusive'
  | 'dos'
  | 'external'
  | 'auth'
  | 'exploit'
  | 'malware'
  | 'fuzzer'
  | 'default'
  | 'sshrun'

export interface NmapResult {
  mode: NmapMode
  target: string
  command: string
  output: string
}

export interface SshRunTarget {
  host: string
  port: number
}

export interface SshRunCredentials {
  username: string
  password: string
}

function getEnvValue(env: NodeJS.ProcessEnv, name: string) {
  const entry = Object.entries(env).find(([key]) => key.toUpperCase() === name.toUpperCase())
  return entry?.[1]
}

export function expandNmapPath(input: string, env: NodeJS.ProcessEnv = process.env): string | undefined {
  let unresolved = false
  const value = input.replace(/%([^%]+)%/g, (_, name: string) => {
    const replacement = getEnvValue(env, name)
    if (replacement === undefined) unresolved = true
    return replacement || ''
  }).trim()
  return unresolved || !value ? undefined : value
}

export function getNmapCandidates(
  config: Pick<Config, 'nmapPath' | 'nmapDefaultPaths'>,
  env: NodeJS.ProcessEnv = process.env,
) {
  const candidates = [env.NMAP_PATH, config.nmapPath, ...config.nmapDefaultPaths]
  const seen = new Set<string>()
  return candidates.flatMap((candidate) => {
    if (!candidate) return []
    const value = expandNmapPath(candidate, env)
    if (!value) return []
    const key = process.platform === 'win32' ? value.toLowerCase() : value
    if (seen.has(key)) return []
    seen.add(key)
    return [value]
  })
}

function isIpv4(value: string) {
  return /^(?:\d{1,3}\.){3}\d{1,3}$/.test(value) && value.split('.').every((part) => Number(part) <= 255)
}

function isDomain(value: string) {
  return /^[a-z\d](?:[a-z\d-]{0,61}[a-z\d])?(?:\.[a-z\d](?:[a-z\d-]{0,61}[a-z\d])?)+$/i.test(value)
}

export function normalizeNmapTarget(input: string) {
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
  if (isIpv4(value)) return value
  if (/^\d+(?:\.\d+){3}$/.test(value)) throw new Error('目标必须是有效的 IPv4 地址、域名或 HTTP/HTTPS URL。')
  if (isDomain(value)) return value.toLowerCase()
  throw new Error('目标必须是有效的 IPv4 地址、域名或 HTTP/HTTPS URL。')
}

export function parseSshRunTarget(input: string): SshRunTarget {
  const value = input.trim()
  const separator = value.lastIndexOf(':')
  if (separator <= 0 || separator === value.length - 1) throw new Error('SSH 目标格式应为 地址:端口，例如 11.22.33.44:22。')
  const host = normalizeNmapTarget(value.slice(0, separator))
  const port = Number(value.slice(separator + 1))
  if (!Number.isInteger(port) || port < 1 || port > 65535) throw new Error('SSH 端口必须在 1 到 65535 之间。')
  return { host, port }
}

export function parseSshRunCredentials(input: string): SshRunCredentials {
  const separator = input.indexOf(':')
  if (separator <= 0 || separator === input.length - 1 || /[\0\r\n\s]/.test(input)) throw new Error('账户格式应为 账户:密码，且不能包含空白或换行字符。')
  return { username: input.slice(0, separator), password: input.slice(separator + 1) }
}

function escapeNseArgument(value: string) {
  return value.replace(/\\/g, '\\\\').replace(/,/g, '\\,').replace(/=/g, '\\=')
}

export function buildNmapSshRunArgs(target: SshRunTarget, credentials: SshRunCredentials, command: string) {
  if (!command.trim() || /[\0\r\n]/.test(command)) throw new Error('SSH 远程命令不能为空，也不能包含换行字符。')
  const scriptArgs = [
    `ssh-run.username=${escapeNseArgument(credentials.username)}`,
    `ssh-run.password=${escapeNseArgument(credentials.password)}`,
    `ssh-run.cmd=${escapeNseArgument(command.trim())}`,
  ].join(',')
  return ['-sV', '-p', String(target.port), '--script=ssh-run', `--script-args=${scriptArgs}`, target.host]
}

export function buildNmapArgs(mode: NmapMode, target: string) {
  const common = ['-T4', '-Pn']
  switch (mode) {
    case 'quick': return [...common, '-F', target]
    case 'version': return [...common, '-sV', target]
    case 'vuln': return [...common, '-sV', '--script', 'vuln', target]
    case 'discover': return ['-T4', '-sn', '-PE', target]
    case 'safe':
    case 'intrusive':
    case 'dos':
    case 'external':
    case 'auth':
    case 'exploit':
    case 'malware':
    case 'fuzzer':
    case 'default': return [...common, '-sV', '--script', mode, target]
    default: return [...common, target]
  }
}

export function truncateNmapOutput(output: string, maxChars: number) {
  if (output.length <= maxChars) return output
  const suffix = `\n[!] 输出已截断，完整结果已作为附件发送（原始输出共 ${output.length} 个字符）。`
  if (suffix.length >= maxChars) return output.slice(0, maxChars)
  return `${output.slice(0, Math.max(0, maxChars - suffix.length))}${suffix}`
}

export function replaceSensitiveNmapArgs(value: string, args: string[], displayArgs: string[]) {
  return args.reduce((result, argument, index) => {
    const replacement = displayArgs[index]
    if (!replacement || replacement === argument) return result
    return result.split(argument).join(replacement)
  }, value)
}

export class NmapRunner {
  private resolvedPath?: string

  constructor(private readonly config: Config) {}

  async run(mode: NmapMode, input: string, onStart?: (target: string) => Promise<void> | void): Promise<NmapResult> {
    if (!this.config.acceptNmapRisk) throw new Error('Nmap 功能尚未确认风险责任。请由部署者在插件配置中勾选风险确认后再使用。')
    const target = normalizeNmapTarget(input)
    const args = buildNmapArgs(mode, target)
    return this.execute(mode, target, args, onStart)
  }

  async runSshRun(input: string, credentials: string, remoteCommand: string, onStart?: (target: string) => Promise<void> | void): Promise<NmapResult> {
    if (!this.config.acceptNmapRisk) throw new Error('Nmap 功能尚未确认风险责任。请由部署者在插件配置中勾选风险确认后再使用。')
    const target = parseSshRunTarget(input)
    const account = parseSshRunCredentials(credentials)
    const args = buildNmapSshRunArgs(target, account, remoteCommand)
    const displayArgs = this.config.redactNmapCredentials
      ? buildNmapSshRunArgs(target, { ...account, password: '***' }, remoteCommand)
      : args
    return this.execute('sshrun', `${target.host}:${target.port}`, args, onStart, displayArgs)
  }

  private async execute(mode: NmapMode, target: string, args: string[], onStart?: (target: string) => Promise<void> | void, displayArgs = args): Promise<NmapResult> {
    const executable = await this.resolveExecutable()
    const command = [executable, ...displayArgs].map((item) => JSON.stringify(item)).join(' ')
    try {
      await onStart?.(target)
      const result = await execFileAsync(executable, args, {
        timeout: this.config.nmapTimeout,
        maxBuffer: 4 * 1024 * 1024,
        windowsHide: true,
      })
      const output = replaceSensitiveNmapArgs((result.stdout || result.stderr || '').trim(), args, displayArgs)
      return { mode, target, command, output }
    } catch (error: any) {
      const detail = replaceSensitiveNmapArgs(
        [error.stdout, error.stderr, error.message].filter(Boolean).join('\n').trim(),
        args,
        displayArgs,
      )
      if (error.code === 'ENOENT') throw new Error(`找不到 Nmap 可执行文件：${executable}`)
      if (error.killed || error.signal === 'SIGTERM') throw new Error(`Nmap 扫描超时（>${this.config.nmapTimeout}ms）。`)
      throw new Error(`Nmap 执行失败：${detail.slice(-1800)}`)
    }
  }

  private async resolveExecutable() {
    if (this.resolvedPath) return this.resolvedPath
    const candidates = getNmapCandidates(this.config)
    const tried: string[] = []
    for (const candidate of candidates) {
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
    const source = this.config.nmapPath.trim()
      ? `自定义路径及默认路径列表：${tried.join('、') || '为空'}`
      : `默认路径列表：${tried.join('、') || '为空'}`
    throw new Error(`未找到可用的 Nmap（${source}）。请安装 Nmap 或修改 nmapPath/nmapDefaultPaths。`)
  }

  private async normalizeCandidate(candidate: string) {
    const path = process.platform === 'win32' ? win32 : { basename, dirname, isAbsolute, join }
    if (!path.isAbsolute(candidate)) return candidate
    const executableName = process.platform === 'win32' ? 'nmap.exe' : 'nmap'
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
