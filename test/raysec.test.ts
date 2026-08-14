import assert from 'node:assert/strict'
import test from 'node:test'
import type { AxiosAdapter } from 'axios'
import { Context, h } from 'koishi'
import { apply } from '../src'
import { renderHelp } from '../src/commands/help'
import { renderNmapOverview, renderNmapResult } from '../src/commands/nmap'
import type { Config } from '../src/config'
import { codeBlock, formatJson, formatText, withQuote } from '../src/message'
import { buildNmapArgs, buildNmapSshRunArgs, expandNmapPath, getNmapCandidates, getPlatformNmapPaths, normalizeNmapTarget, NmapRunner, parseSshRunCredentials, parseSshRunTarget, replaceSensitiveNmapArgs, truncateNmapOutput } from '../src/nmap'
import { isRetryable, Providers, RaysecHttpClient } from '../src/providers'
import { classify } from '../src/services'

const config: Config = {
  enableQuote: true,
  enableMarkdown: true,
  virustotalKey: undefined,
  nvdKey: undefined,
  enableOsv: true,
  enableCisaKev: false,
  enableUrlAnalyze: false,
  cisaKevUrl: 'https://example.invalid/kev.json',
  requestTimeout: 1000,
  requestRetries: 0,
  proxyMode: 'none',
  proxyUrl: undefined,
  cacheTtlMinutes: 0,
  logLevel: 'off',
  acceptNmapRisk: false,
  redactNmapCredentials: true,
  nmapPath: '',
  nmapDefaultPaths: ['nmap'],
  nmapTimeout: 5000,
  nmapReplyMaxChars: 12000,
}

const nmapCommandNames = [
  'raysec.nmap.basic',
  'raysec.nmap.quick',
  'raysec.nmap.version',
  'raysec.nmap.vuln',
  'raysec.nmap.discover',
  'raysec.nmap.safe',
  'raysec.nmap.intrusive',
  'raysec.nmap.dos',
  'raysec.nmap.external',
  'raysec.nmap.auth',
  'raysec.nmap.exploit',
  'raysec.nmap.malware',
  'raysec.nmap.fuzzer',
  'raysec.nmap.default',
  'raysec.nmap.sshrun',
] as const

function response(request: any, data: unknown) {
  return { config: request, data, headers: {}, status: 200, statusText: 'OK' }
}

function fragmentText(fragment: h.Fragment) {
  const visit = (element: h): string => {
    if (element.type === 'text') return element.attrs.content
    if (element.type === 'br') return '\n'
    return element.children.map(visit).join('')
  }
  return h.normalize(fragment).map(visit).join('')
}

function findElements(fragment: h.Fragment, type: string) {
  const result: h[] = []
  const visit = (element: h) => {
    if (element.type === type) result.push(element)
    element.children.forEach(visit)
  }
  h.normalize(fragment).forEach(visit)
  return result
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

test('HTTP client validates configured proxy mode', () => {
  assert.throws(
    () => new RaysecHttpClient({ ...config, proxyMode: 'config', proxyUrl: '' }),
    /proxyMode 为 config 时必须填写 proxyUrl/,
  )
  assert.doesNotThrow(() => new RaysecHttpClient({ ...config, proxyMode: 'environment' }))
  assert.doesNotThrow(() => new RaysecHttpClient({ ...config, proxyMode: 'none' }))
})

test('Nmap normalizes targets and preserves mode arguments', () => {
  assert.equal(normalizeNmapTarget('https://Example.com/path'), 'example.com')
  assert.throws(() => normalizeNmapTarget('-sS example.com'), /不能以 - 开头/)
  assert.throws(() => normalizeNmapTarget('999.1.1.1'), /有效的 IPv4/)
  assert.deepEqual(buildNmapArgs('vuln', 'example.com'), ['-T4', '-Pn', '-sV', '--script', 'vuln', 'example.com'])
  assert.deepEqual(buildNmapArgs('safe', 'example.com'), ['-T4', '-Pn', '-sV', '--script', 'safe', 'example.com'])
})

test('Nmap expands Windows environment variables in executable paths', () => {
  assert.equal(
    expandNmapPath('%USERPROFILE%\\scoop\\shims\\nmap.exe', { USERPROFILE: 'C:\\Users\\raysec' }),
    'C:\\Users\\raysec\\scoop\\shims\\nmap.exe',
  )
})

test('Nmap tries the custom path before default candidates', () => {
  assert.deepEqual(getNmapCandidates({
    nmapPath: 'C:\\custom\\nmap.exe',
    nmapDefaultPaths: ['nmap', 'C:\\fallback\\nmap.exe'],
  }, 'win32', {}).slice(0, 3), ['C:\\custom\\nmap.exe', 'nmap', 'C:\\fallback\\nmap.exe'])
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
  const candidates = getNmapCandidates({
    nmapPath: 'D:\\Tools\\nmap.exe',
    nmapDefaultPaths: ['nmap', '%ProgramFiles%\\Nmap\\nmap.exe'],
  }, 'win32', env)
  assert.deepEqual(candidates.slice(0, 3), ['D:\\Tools\\nmap.exe', 'nmap', 'C:\\Program Files\\Nmap\\nmap.exe'])
})

test('macOS Nmap candidates include Homebrew paths', () => {
  const candidates = getNmapCandidates({ nmapPath: '', nmapDefaultPaths: [] }, 'darwin', {})
  assert.deepEqual(candidates.slice(0, 3), ['nmap', '/opt/homebrew/bin/nmap', '/usr/local/bin/nmap'])
})

test('Nmap requires explicit risk acceptance before path lookup', async () => {
  await assert.rejects(new NmapRunner(config).run('basic', 'example.com'), /尚未确认风险责任/)
})

test('Nmap candidates remain available without a host platform restriction', () => {
  assert.deepEqual(
    getNmapCandidates({ nmapPath: '', nmapDefaultPaths: [] }, 'freebsd', {}),
    ['nmap', '/usr/bin/nmap', '/usr/local/bin/nmap'],
  )
})

test('Nmap credential redaction replaces only the sensitive script argument', () => {
  const args = ['nmap', '--script-args=ssh-run.username=tmp,ssh-run.password=secret,ssh-run.cmd=w']
  const displayArgs = ['nmap', '--script-args=ssh-run.username=tmp,ssh-run.password=***,ssh-run.cmd=w']
  const output = replaceSensitiveNmapArgs(`Command failed: ${args.join(' ')}`, args, displayArgs)
  assert.doesNotMatch(output, /password=secret/)
  assert.match(output, /password=\*\*\*/)
  assert.match(output, /username=tmp/)
})

test('Nmap root remains registered while scan commands follow risk acceptance', () => {
  const disabled = new Context()
  apply(disabled, config)
  assert.ok(disabled.$commander.get('raysec.nmap'))
  for (const name of nmapCommandNames) assert.equal(disabled.$commander.get(name), undefined)

  const enabled = new Context()
  apply(enabled, { ...config, acceptNmapRisk: true })
  assert.ok(enabled.$commander.get('raysec.nmap'))
  for (const name of nmapCommandNames) assert.ok(enabled.$commander.get(name), `${name} should be registered`)
})

test('query commands parse trailing JSON options separately from their arguments', () => {
  const ctx = new Context()
  apply(ctx, config)
  const cases = [
    ['raysec.ip', '8.8.8.8 -j', ['8.8.8.8']],
    ['raysec.domain', 'example.com --json', ['example.com']],
    ['raysec.hash', 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855 -j', ['e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855']],
    ['raysec.url', 'https://example.com/path --json', ['https://example.com/path']],
    ['raysec.cve', 'CVE-2024-3094 -j', ['CVE-2024-3094']],
    ['raysec.osv', 'npm axios 1.10.0 --json', ['npm', 'axios', '1.10.0']],
  ] as const

  for (const [name, source, expectedArgs] of cases) {
    const parsed = ctx.$commander.get(name)!.parse(source)
    assert.deepEqual(parsed.args, expectedArgs, name)
    assert.equal(parsed.options.json, true, name)
  }
})

test('Nmap root output reflects risk acceptance and root help stays concise', () => {
  const disabled = fragmentText(renderNmapOverview(false))
  assert.match(disabled, /Nmap 指令已禁用/)
  assert.match(disabled, /acceptNmapRisk/)
  assert.doesNotMatch(disabled, /raysec\.nmap\.basic/)

  const enabled = fragmentText(renderNmapOverview(true))
  assert.match(enabled, /raysec\.nmap\.basic/)
  assert.match(enabled, /raysec\.nmap\.sshrun/)
  assert.match(enabled, /> nmap -T4 -Pn/)
  assert.match(enabled, /raysec\.nmap\.basic <目标>/)

  const root = fragmentText(renderHelp())
  assert.match(root, /raysec\.nmap /)
  assert.match(root, /raysec\.ip <IP 地址>/)
  assert.match(root, /> raysec\.ip 8\.8\.8\.8/)
  assert.match(root, /> raysec\.osv npm axios 1\.10\.0/)
  assert.match(root, /> raysec\.nmap/)
  assert.doesNotMatch(root, /raysec\.nmap\.basic/)

  const markdown = renderNmapOverview(true, true)
  const nmapBlocks = findElements(markdown, 'code-block')
  assert.equal(nmapBlocks[0].attrs.language, 'bash')
  assert.equal(nmapBlocks[0].attrs.lang, 'bash')
  assert.equal(fragmentText(nmapBlocks[0]), 'nmap -T4 -Pn 目标')

  const markdownRoot = renderHelp(true)
  const rootBlocks = findElements(markdownRoot, 'code-block')
  assert.equal(fragmentText(rootBlocks[0]), 'raysec.ip 8.8.8.8')
  assert.equal(fragmentText(findElements(markdownRoot, 'code')[0]), 'raysec.ip')
  assert.match(fragmentText(markdownRoot), /raysec\.ip <IP 地址>/)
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
  const output = fragmentText(formatText({ type: 'cve', value: 'CVE-2026-46333' }, [
    { source: 'NVD', summary: ['示例漏洞描述'] },
    { source: 'OSV', summary: ['受影响软件包：2 个'] },
  ]))
  assert.doesNotMatch(output, /\n\n/)
})

test('Markdown formats human-readable and JSON query results', () => {
  const target = { type: 'cve' as const, value: 'CVE-2026-46333' }
  const results = [{ source: 'NVD', summary: ['示例漏洞描述'] }]
  const text = formatText(target, results, true)
  const strong = findElements(text, 'strong').map(fragmentText)
  assert.equal(strong[0], '[*] Raysec 安全情报查询结果')
  assert.ok(strong.includes('[+] NVD'))

  const plainJson = fragmentText(formatJson(target, results))
  assert.deepEqual(JSON.parse(plainJson), { target, results })
  const markdownJson = formatJson(target, results, true)
  const jsonBlock = findElements(markdownJson, 'code-block')[0]
  assert.equal(jsonBlock.attrs.language, 'json')
  assert.deepEqual(JSON.parse(fragmentText(jsonBlock)), { target, results })
})

test('code blocks preserve content and declare adapter-compatible languages', () => {
  const output = codeBlock('log', 'before\n```\nafter')
  assert.equal(output.type, 'code-block')
  assert.equal(output.attrs.language, 'log')
  assert.equal(output.attrs.lang, 'log')
  assert.equal(fragmentText(output), 'before\n```\nafter')
})

test('Nmap Markdown results use log fences and retain the reply limit', () => {
  const result = {
    mode: 'sshrun' as const,
    target: '127.0.0.1:22',
    command: '"nmap" "--script-args=ssh-run.password=***"',
    output: 'Starting Nmap\n```\n' + 'a'.repeat(2000),
  }
  const rendered = renderNmapResult(result, 1000, true)
  assert.equal(rendered.truncated, true)
  assert.ok(rendered.encodedLength <= 1000)
  assert.match(fragmentText(rendered.reply), /Nmap ssh-run 扫描结果/)
  const outputBlock = findElements(rendered.reply, 'code-block').find((element) => element.attrs.language === 'log')
  assert.ok(outputBlock)
  assert.match(fragmentText(outputBlock!), /输出已截断/)
  assert.match(fragmentText(outputBlock!), /```/)
})

test('Nmap result limits oversized command displays', () => {
  const result = {
    mode: 'sshrun' as const,
    target: '127.0.0.1:22',
    command: 'nmap ' + 'x'.repeat(2000),
    output: 'done',
  }
  const rendered = renderNmapResult(result, 1000, true)
  assert.ok(rendered.encodedLength <= 1000)
  const commandBlock = findElements(rendered.reply, 'code-block').find((element) => element.attrs.language === 'bash')
  assert.ok(commandBlock)
  assert.match(fragmentText(commandBlock!), /命令显示已截断/)
})

test('reply quoting follows the config and requires a message id', () => {
  const session = { messageId: 'message-1' }
  const quoted = withQuote(session, { enableQuote: true }, 'result')
  assert.deepEqual(quoted.map((element) => element.type), ['quote', 'text'])
  assert.equal(quoted[0].attrs.id, 'message-1')
  assert.equal(fragmentText(quoted), 'result')

  const unquoted = withQuote(session, { enableQuote: false }, 'result')
  assert.deepEqual(unquoted.map((element) => element.type), ['text'])
  assert.equal(fragmentText(unquoted), 'result')
  assert.deepEqual(withQuote({ messageId: undefined }, { enableQuote: true }, 'result').map((element) => element.type), ['text'])
})
