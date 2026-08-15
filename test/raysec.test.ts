import assert from 'node:assert/strict'
import test from 'node:test'
import type { AxiosAdapter } from 'axios'
import { Context, h } from 'koishi'
import { apply } from '../src'
import { renderHelp } from '../src/commands/help'
import { renderMasscanOverview, renderMasscanResult } from '../src/commands/masscan'
import { renderNmapOverview, renderNmapResult } from '../src/commands/nmap'
import type { Config } from '../src/config'
import { buildMasscanArgs, getMasscanCandidates, isMasscanEchoOutput, isMasscanVersionOutput, MasscanRunner, normalizeMasscanTarget, probeMasscanExecutable, truncateMasscanOutput, type MasscanProbeExecutor } from '../src/cli/masscan'
import { codeBlock, formatJson, formatText, withQuote } from '../src/message'
import { buildNmapArgs, buildNmapSshRunArgs, getNmapCandidates, normalizeNmapTarget, NmapRunner, parseSshRunCredentials, parseSshRunTarget, replaceSensitiveNmapArgs, truncateNmapOutput } from '../src/cli/nmap'
import { expandExecutablePath } from '../src/cli/path'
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
  acceptMasscanRisk: false,
  masscanPath: '',
  masscanDefaultPaths: ['masscan'],
  masscanTimeout: 5000,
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

const masscanCommandNames = [
  'raysec.masscan.basic',
  'raysec.masscan.quick',
  'raysec.masscan.full',
  'raysec.masscan.banner',
  'raysec.masscan.discover',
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
    expandExecutablePath('%USERPROFILE%\\scoop\\shims\\nmap.exe', { USERPROFILE: 'C:\\Users\\raysec' }),
    'C:\\Users\\raysec\\scoop\\shims\\nmap.exe',
  )
})

test('Nmap tries the custom path before default candidates', () => {
  assert.deepEqual(getNmapCandidates({
    nmapPath: 'C:\\custom\\nmap.exe',
    nmapDefaultPaths: ['nmap', 'C:\\fallback\\nmap.exe'],
  }, { NMAP_PATH: 'D:\\ignored\\nmap.exe' }), ['C:\\custom\\nmap.exe', 'nmap', 'C:\\fallback\\nmap.exe'])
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

test('Nmap candidates expand configured paths and skip unresolved variables', () => {
  const env = {
    USERPROFILE: 'C:\\Users\\ray',
    ProgramFiles: 'C:\\Program Files',
  }
  assert.equal(expandExecutablePath('%ProgramFiles%\\Nmap\\nmap.exe', env), 'C:\\Program Files\\Nmap\\nmap.exe')
  assert.equal(expandExecutablePath('%UNKNOWN%\\nmap.exe', env), undefined)
  const candidates = getNmapCandidates({
    nmapPath: 'D:\\Tools\\nmap.exe',
    nmapDefaultPaths: ['nmap', '%ProgramFiles%\\Nmap\\nmap.exe', '%UNKNOWN%\\nmap.exe', 'nmap'],
  }, env)
  assert.deepEqual(candidates, ['D:\\Tools\\nmap.exe', 'nmap', 'C:\\Program Files\\Nmap\\nmap.exe'])
})

test('Nmap requires explicit risk acceptance before path lookup', async () => {
  await assert.rejects(new NmapRunner(config).run('basic', 'example.com'), /尚未确认风险责任/)
})

test('Nmap does not add implicit candidates when default paths are empty', () => {
  assert.deepEqual(getNmapCandidates({ nmapPath: '', nmapDefaultPaths: [] }, {}), [])
  assert.deepEqual(getNmapCandidates({ nmapPath: '/custom/nmap', nmapDefaultPaths: [] }, {}), ['/custom/nmap'])
})

test('Masscan normalizes targets and builds mode arguments', () => {
  assert.equal(normalizeMasscanTarget('192.168.1.1'), '192.168.1.1')
  assert.equal(normalizeMasscanTarget('0.0.0.0'), '0.0.0.0')
  assert.equal(normalizeMasscanTarget('255.255.255.255'), '255.255.255.255')
  assert.equal(normalizeMasscanTarget('10.0.0.0/0'), '10.0.0.0/0')
  assert.equal(normalizeMasscanTarget('192.168.1.0/24'), '192.168.1.0/24')
  assert.equal(normalizeMasscanTarget('192.168.1.1/32'), '192.168.1.1/32')
  assert.throws(() => normalizeMasscanTarget('-p80 192.168.1.1'), /不能以 - 开头/)
  for (const target of [
    '999.1.1.1',
    '192.168.1.01',
    '192.168.1.1/01',
    '192.168.1.1/33',
    '192.168.1.1/24.5',
    '2001:db8::1',
    'example.com',
    'https://example.com/path',
  ]) assert.throws(() => normalizeMasscanTarget(target), /有效的 IPv4 地址或 IPv4 CIDR/, target)
  assert.deepEqual(buildMasscanArgs('basic', '192.168.1.1', { rate: 1000, wait: 10 }), [
    '-p', '1-1024', '--rate', '1000', '--wait', '10', '192.168.1.1',
  ])
  assert.deepEqual(buildMasscanArgs('banner', '192.168.1.1', { rate: 500, wait: 5 }), [
    '-p', '1-1024', '--banners', '--rate', '500', '--wait', '5', '192.168.1.1',
  ])
  assert.deepEqual(buildMasscanArgs('discover', '192.168.1.0/24', { rate: 2000, wait: 0 }), [
    '--ping', '--rate', '2000', '--wait', '0', '192.168.1.0/24',
  ])
  assert.deepEqual(buildMasscanArgs('basic', '192.168.1.1'), ['-p', '1-1024', '192.168.1.1'])
  assert.deepEqual(buildMasscanArgs('basic', '192.168.1.1', { rate: 500000, wait: 3600 }), [
    '-p', '1-1024', '--rate', '500000', '--wait', '3600', '192.168.1.1',
  ])
})

test('Masscan candidates honor configured path priority', () => {
  const candidates = getMasscanCandidates({
    masscanPath: 'D:\\Tools\\masscan.exe',
    masscanDefaultPaths: ['masscan', '%ProgramFiles%\\Masscan\\masscan.exe', 'masscan'],
  }, {
    MASSCAN_PATH: 'C:\\Environment\\masscan.exe',
    ProgramFiles: 'C:\\Program Files',
  })
  assert.deepEqual(candidates, [
    'D:\\Tools\\masscan.exe',
    'masscan',
    'C:\\Program Files\\Masscan\\masscan.exe',
  ])
  assert.deepEqual(getMasscanCandidates({ masscanPath: '', masscanDefaultPaths: [] }, {}), [])
})

test('Masscan recognizes echo and version probe output', () => {
  assert.equal(isMasscanEchoOutput('seed = 1\nrate = 100\nshard = 1/1\nports ='), true)
  assert.equal(isMasscanEchoOutput('usage: unrelated tool'), false)
  assert.equal(isMasscanVersionOutput('Masscan version 1.3.2'), true)
  assert.equal(isMasscanVersionOutput('not masscan version 1.3.2'), false)
})

test('Masscan probe accepts echo output without running the fallback', async () => {
  const calls: string[][] = []
  const execute: MasscanProbeExecutor = async (_executable, args) => {
    calls.push(args)
    return { stdout: 'rate = 100\nshard = 1/1\nports = 80', stderr: '' }
  }
  assert.equal(await probeMasscanExecutable('masscan', execute), true)
  assert.deepEqual(calls, [['--echo']])
})

test('Masscan probe accepts version output from a non-zero exit', async () => {
  const calls: string[][] = []
  const execute: MasscanProbeExecutor = async (_executable, args) => {
    calls.push(args)
    if (args[0] === '--echo') return { stdout: 'unexpected output', stderr: '' }
    throw Object.assign(new Error('exit code 1'), { code: 1, stdout: 'Masscan version 1.3.9-integration', stderr: '' })
  }
  assert.equal(await probeMasscanExecutable('masscan', execute), true)
  assert.deepEqual(calls, [['--echo'], ['--version']])
})

test('Masscan probe rejects unrelated output and fatal launch errors', async () => {
  const unrelated: MasscanProbeExecutor = async () => ({ stdout: 'unrelated tool', stderr: '' })
  assert.equal(await probeMasscanExecutable('masscan', unrelated), false)

  for (const error of [
    { code: 'ENOENT' },
    { code: 'EACCES' },
    { killed: true, signal: 'SIGTERM' },
  ]) {
    let calls = 0
    const failed: MasscanProbeExecutor = async () => {
      calls++
      throw Object.assign(new Error('probe failed'), error)
    }
    assert.equal(await probeMasscanExecutable('masscan', failed), false)
    assert.equal(calls, 1)
  }
})

test('Masscan requires explicit risk acceptance before path lookup', async () => {
  await assert.rejects(new MasscanRunner(config).run('basic', '192.168.1.1'), /尚未确认风险责任/)
  await assert.rejects(
    new MasscanRunner({ ...config, acceptMasscanRisk: true, masscanDefaultPaths: [] }).run('basic', 'example.com'),
    /有效的 IPv4 地址或 IPv4 CIDR/,
  )
})

test('Masscan root remains registered while scan commands follow risk acceptance', () => {
  const disabled = new Context()
  apply(disabled, config)
  assert.ok(disabled.$commander.get('raysec.masscan'))
  for (const name of masscanCommandNames) assert.equal(disabled.$commander.get(name), undefined)

  const enabled = new Context()
  apply(enabled, { ...config, acceptMasscanRisk: true })
  assert.ok(enabled.$commander.get('raysec.masscan'))
  for (const name of masscanCommandNames) assert.ok(enabled.$commander.get(name), `${name} should be registered`)
})

test('Masscan commands parse per-run rate, wait, and reply limits without schema caps', () => {
  const ctx = new Context()
  apply(ctx, { ...config, acceptMasscanRisk: true })
  const parsed = ctx.$commander.get('raysec.masscan.basic')!.parse(
    '192.168.1.1 --rate 500000 --wait 3600 --reply-max-chars 1000000',
  )
  assert.deepEqual(parsed.args, ['192.168.1.1'])
  assert.deepEqual(parsed.options, { rate: 500000, wait: 3600, replyMaxChars: 1000000 })

  const cidr = ctx.$commander.get('raysec.masscan.full')!.parse(
    '192.168.1.0/24 --rate 100 --wait 1',
  )
  assert.deepEqual(cidr.args, ['192.168.1.0/24'])
  assert.deepEqual(cidr.options, { rate: 100, wait: 1 })
})

test('Masscan root output and Markdown results follow display settings', () => {
  const disabled = fragmentText(renderMasscanOverview(false))
  assert.match(disabled, /Masscan 指令已禁用/)
  assert.match(disabled, /acceptMasscanRisk/)
  assert.doesNotMatch(disabled, /raysec\.masscan\.basic/)

  const enabled = fragmentText(renderMasscanOverview(true))
  assert.match(enabled, /raysec\.masscan\.basic/)
  assert.match(enabled, /> masscan -p 1-1024/)

  const rendered = renderMasscanResult({
    mode: 'full',
    target: '192.168.1.0/24',
    command: '"masscan" "-p" "1-65535" "192.168.1.0/24"',
    output: 'Discovered open port 80/tcp\n' + 'a'.repeat(2000),
  }, 1000, true)
  assert.equal(rendered.truncated, true)
  assert.match(fragmentText(rendered.reply), /输出已截断/)
  assert.equal(findElements(rendered.reply, 'code-block').some((element) => element.attrs.language === 'log'), true)
})

test('Masscan output truncation retains a clear marker', () => {
  assert.equal(truncateMasscanOutput('abcdefghij', 5), 'abcde')
  const output = truncateMasscanOutput('a'.repeat(200), 100)
  assert.ok(output.length <= 100)
  assert.match(output, /输出已截断/)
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
