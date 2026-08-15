import { execFile } from 'node:child_process'
import { stat } from 'node:fs/promises'
import { isIPv4 } from 'node:net'
import { basename, dirname, isAbsolute, join, win32 } from 'node:path'
import { promisify } from 'node:util'
import type { Config } from '../config'
import { expandExecutablePath } from './path'

const execFileAsync = promisify(execFile)

interface MasscanProbeResult {
  stdout?: string | Buffer
  stderr?: string | Buffer
}

export type MasscanProbeExecutor = (
  executable: string,
  args: string[],
  options: { timeout: number, maxBuffer: number, windowsHide: boolean },
) => Promise<MasscanProbeResult>

export type MasscanMode = 'basic' | 'quick' | 'full' | 'banner' | 'discover'

export interface MasscanResult {
  mode: MasscanMode
  target: string
  command: string
  output: string
}

export interface MasscanRunOptions {
  rate?: number
  wait?: number
}

const quickPorts = '21,22,23,25,53,80,110,135,139,143,443,445,3389,3306,5432,6379,8080,8443'

export function normalizeMasscanTarget(input: string) {
  const value = input.trim()
  if (!value || /^-/.test(value) || /[\0\r\n\s]/.test(value)) throw new Error('目标不能为空、不能以 - 开头，也不能包含空白或换行字符。')
  if (isIPv4(value)) return value
  const cidr = value.match(/^(.+)\/(0|[1-9]\d?)$/)
  if (cidr && isIPv4(cidr[1]) && Number(cidr[2]) <= 32) return value
  throw new Error('目标必须是有效的 IPv4 地址或 IPv4 CIDR。')
}

export function getMasscanCandidates(
  config: Pick<Config, 'masscanPath' | 'masscanDefaultPaths'>,
  env: NodeJS.ProcessEnv = process.env,
) {
  const seen = new Set<string>()
  return [config.masscanPath, ...config.masscanDefaultPaths].flatMap((candidate) => {
    if (!candidate) return []
    const value = expandExecutablePath(candidate, env)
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

function getProbeOutput(value: MasscanProbeResult | Record<string, unknown>) {
  return [value.stdout, value.stderr]
    .filter((item): item is string | Buffer => typeof item === 'string' || Buffer.isBuffer(item))
    .map(String)
    .join('\n')
    .trim()
}

export function isMasscanEchoOutput(output: string) {
  return /^\s*rate\s*=\s*\S+/im.test(output) && /^\s*(?:shard|ports)\s*=/im.test(output)
}

export function isMasscanVersionOutput(output: string) {
  return /^\s*Masscan version\s+\S+/im.test(output)
}

function isFatalProbeError(error: Record<string, unknown>) {
  return error.killed === true
    || Boolean(error.signal)
    || ['ENOENT', 'EACCES', 'EPERM', 'ETIMEDOUT'].includes(String(error.code))
}

export async function probeMasscanExecutable(
  executable: string,
  execute: MasscanProbeExecutor = execFileAsync as MasscanProbeExecutor,
) {
  const options = { timeout: 5000, maxBuffer: 64 * 1024, windowsHide: true }
  try {
    const result = await execute(executable, ['--echo'], options)
    if (isMasscanEchoOutput(getProbeOutput(result))) return true
  } catch (error) {
    if (isFatalProbeError(error as Record<string, unknown>)) return false
  }

  try {
    const result = await execute(executable, ['--version'], options)
    return isMasscanVersionOutput(getProbeOutput(result))
  } catch (error) {
    const value = error as Record<string, unknown>
    if (isFatalProbeError(value)) return false
    return isMasscanVersionOutput(getProbeOutput(value))
  }
}

export class MasscanRunner {
  private resolvedPath?: string

  constructor(private readonly config: Config) {}

  async run(mode: MasscanMode, input: string, options: MasscanRunOptions = {}, onStart?: (target: string) => Promise<void> | void): Promise<MasscanResult> {
    if (!this.config.acceptMasscanRisk) throw new Error('Masscan 功能尚未确认风险责任。请由部署者在插件配置中勾选风险确认后再使用。')
    const target = normalizeMasscanTarget(input)
    const args = buildMasscanArgs(mode, target, options)
    const executable = await this.resolveExecutable()
    const command = [executable, ...args].map((item) => JSON.stringify(item)).join(' ')
    try {
      await onStart?.(target)
      const result = await execFileAsync(executable, args, {
        timeout: this.config.masscanTimeout,
        maxBuffer: 4 * 1024 * 1024,
        windowsHide: true,
      })
      return { mode, target, command, output: (result.stdout || result.stderr || '').trim() }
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
      if (await probeMasscanExecutable(executable)) {
        this.resolvedPath = executable
        return executable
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
