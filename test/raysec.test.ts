import assert from 'node:assert/strict'
import test from 'node:test'
import type { AxiosAdapter } from 'axios'
import type { Config } from '../src/config'
import { formatText } from '../src/formatter'
import { buildNmapArgs, buildNmapSshRunArgs, expandNmapPath, getNmapCandidates, getPlatformNmapPaths, normalizeNmapTarget, NmapRunner, parseSshRunCredentials, parseSshRunTarget, truncateNmapOutput } from '../src/nmap'
import { isRetryable, Providers, RaysecHttpClient } from '../src/providers'
import { classify } from '../src/services'

const config: Config = {
  virustotalKey: undefined,
  nvdKey: undefined,
  enableOsv: true,
  enableCisaKev: false,
  enableUrlAnalyze: false,
  cisaKevUrl: 'https://example.invalid/kev.json',
  requestTimeout: 1000,
  requestRetries: 0,
  proxy: undefined,
  cacheTtlMinutes: 0,
  logLevel: 'off',
  acceptNmapRisk: false,
  enableNmap: true,
  nmapPath: '',
  nmapDefaultPaths: ['nmap'],
  nmapTimeout: 5000,
  nmapReplyMaxChars: 12000,
}

function response(request: any, data: unknown) {
  return { config: request, data, headers: {}, status: 200, statusText: 'OK' }
}

test('classify validates IPv4 and HTTP URLs', () => {
  assert.deepEqual(classify('8.8.8.8'), { type: 'ip', value: '8.8.8.8' })
  assert.throws(() => classify('999.8.8.8'), /0 到 255/)
  assert.deepEqual(classify('https://example.com/a'), { type: 'url', value: 'https://example.com/a' })
  assert.throws(() => classify('https://'), /有效主机名/)
  assert.throws(() => classify('CNNVD-202303-617'), /无法识别目标/)
})

test('OSV CVE query uses the vulnerability detail endpoint', async () => {
  const urls: string[] = []
  const adapter: AxiosAdapter = async (request) => {
    urls.push(request.url || '')
    return response(request, { id: 'CVE-2024-3094', affected: [{ package: { name: 'xz' } }] }) as any
  }
  const providers = new Providers(config, new RaysecHttpClient(config, adapter))
  const results = await providers.query({ type: 'cve', value: 'CVE-2024-3094' })
  assert.ok(urls.includes('https://api.osv.dev/v1/vulns/CVE-2024-3094'))
  assert.equal(results.find((item) => item.source === 'OSV')?.summary[0], '受影响软件包：1 个')
})

test('retryable statuses include rate limits and server errors', () => {
  assert.equal(isRetryable({ response: { status: 429 } }), true)
  assert.equal(isRetryable({ response: { status: 503 } }), true)
  assert.equal(isRetryable({ response: { status: 401 } }), false)
})

test('HTTP client retries a rate-limited request', async () => {
  let calls = 0
  const adapter: AxiosAdapter = async (request) => {
    calls++
    if (calls === 1) return Promise.reject({ config: request, response: { status: 429, headers: {} } })
    return response(request, { ok: true }) as any
  }
  const client = new RaysecHttpClient({ ...config, requestRetries: 1 }, adapter)
  assert.deepEqual(await client.request({ url: 'https://example.invalid/test' }), { ok: true })
  assert.equal(calls, 2)
})

test('Nmap normalizes targets and preserves mode arguments', () => {
  assert.equal(normalizeNmapTarget('https://Example.com/path'), 'example.com')
  assert.throws(() => normalizeNmapTarget('-sS example.com'), /不能以 - 开头/)
  assert.throws(() => normalizeNmapTarget('999.1.1.1'), /有效的 IPv4/)
  assert.deepEqual(buildNmapArgs('vuln', 'example.com'), ['-T4', '-Pn', '-sV', '--script', 'vuln', 'example.com'])
  assert.deepEqual(buildNmapArgs('safe', 'example.com'), ['-T4', '-Pn', '-sV', '--script', 'safe', 'example.com'])
})

test('Nmap ssh-run parses credentials and builds script arguments', () => {
  assert.deepEqual(parseSshRunTarget('11.22.33.44:1234'), { host: '11.22.33.44', port: 1234 })
  assert.deepEqual(parseSshRunCredentials('user:password'), { username: 'user', password: 'password' })
  assert.deepEqual(buildNmapSshRunArgs(
    { host: '11.22.33.44', port: 1234 },
    { username: 'user', password: 'password' },
    'ls -lah',
  ), [
    '-sV', '-p', '1234', '--script=ssh-run',
    '--script-args=ssh-run.username=user,ssh-run.password=password,ssh-run.cmd=ls -lah',
    '11.22.33.44',
  ])
  assert.throws(() => parseSshRunTarget('11.22.33.44:0'), /1 到 65535/)
  assert.throws(() => parseSshRunCredentials('user password'), /账户:密码/)
})

test('Windows Nmap candidates include Scoop and common installer paths', () => {
  const env = {
    USERPROFILE: 'C:\\Users\\ray',
    ProgramFiles: 'C:\\Program Files',
    'ProgramFiles(x86)': 'C:\\Program Files (x86)',
    ProgramW6432: 'C:\\Program Files',
    ProgramData: 'C:\\ProgramData',
  }
  const defaults = getPlatformNmapPaths('win32', env)
  assert.ok(defaults.includes('C:\\Users\\ray\\scoop\\shims\\nmap.exe'))
  assert.ok(defaults.includes('C:\\Program Files\\Nmap\\nmap.exe'))
  assert.ok(defaults.includes('C:\\Program Files (x86)\\Nmap\\nmap.exe'))
  assert.equal(expandNmapPath('%ProgramFiles%\\Nmap\\nmap.exe', env), 'C:\\Program Files\\Nmap\\nmap.exe')
  assert.equal(expandNmapPath('%UNKNOWN%\\nmap.exe', env), undefined)
  const candidates = getNmapCandidates('D:\\Tools\\nmap.exe', ['nmap', '%ProgramFiles%\\Nmap\\nmap.exe'], 'win32', env)
  assert.deepEqual(candidates.slice(0, 3), ['D:\\Tools\\nmap.exe', 'nmap', 'C:\\Program Files\\Nmap\\nmap.exe'])
})

test('Nmap requires explicit risk acceptance before path lookup', async () => {
  await assert.rejects(new NmapRunner(config).run('basic', 'example.com'), /尚未确认风险责任/)
})

test('Nmap output truncation retains a clear marker', () => {
  const output = truncateNmapOutput('abcdefghij', 5)
  assert.ok(output.length <= 5)
  assert.equal(output, 'abcde')

  const longOutput = truncateNmapOutput('a'.repeat(200), 100)
  assert.ok(longOutput.length <= 100)
  assert.match(longOutput, /输出已截断/)
})

test('text results do not contain decorative blank lines', () => {
  const output = formatText({ type: 'cve', value: 'CVE-2026-46333' }, [
    { source: 'NVD', summary: ['示例漏洞描述'] },
    { source: 'OSV', summary: ['受影响软件包：2 个'] },
  ])
  assert.doesNotMatch(output, /\n\n/)
})
