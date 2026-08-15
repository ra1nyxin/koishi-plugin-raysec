import { h, type Context } from 'koishi'
import type { Config } from '../config'
import { withQuote, type ReplyConfig } from '../message'
import { NmapRunner, truncateNmapOutput, type NmapMode, type NmapResult } from '../cli/nmap'

type NmapCommandConfig = ReplyConfig & Pick<Config, 'nmapReplyMaxChars'>
type NmapRootConfig = ReplyConfig & Pick<Config, 'acceptNmapRisk'>

const nmapHelpItems = [
  ['raysec.nmap.basic <目标>', '扫描常用 TCP 端口并初步识别目标网络暴露面', 'nmap -T4 -Pn 目标'],
  ['raysec.nmap.quick <目标>', '使用快速端口列表初步确认目标开放服务情况', 'nmap -T4 -Pn -F 目标'],
  ['raysec.nmap.version <目标>', '探测开放服务版本并辅助研判已知安全风险', 'nmap -T4 -Pn -sV 目标'],
  ['raysec.nmap.vuln <目标>', '运行漏洞检测脚本核查服务已知安全问题', 'nmap -T4 -Pn -sV --script vuln 目标'],
  ['raysec.nmap.discover <目标>', '通过主机发现探测确认目标网络设备存活状态', 'nmap -T4 -sn -PE 目标'],
  ['raysec.nmap.safe <目标>', '执行低风险信息收集与服务配置安全检查', 'nmap -T4 -Pn -sV --script safe 目标'],
  ['raysec.nmap.intrusive <目标>', '执行可能改变目标状态的深入探测检查任务', 'nmap -T4 -Pn -sV --script intrusive 目标'],
  ['raysec.nmap.dos <目标>', '执行可能消耗资源或造成服务中断的测试', 'nmap -T4 -Pn -sV --script dos 目标'],
  ['raysec.nmap.external <目标>', '借助第三方公开服务补充目标外部情报', 'nmap -T4 -Pn -sV --script external 目标'],
  ['raysec.nmap.auth <目标>', '检查认证机制匿名访问与凭据相关配置问题', 'nmap -T4 -Pn -sV --script auth 目标'],
  ['raysec.nmap.exploit <目标>', '针对已知漏洞执行可能利用验证的检测脚本', 'nmap -T4 -Pn -sV --script exploit 目标'],
  ['raysec.nmap.malware <目标>', '检测已知后门恶意软件与主机失陷迹象特征', 'nmap -T4 -Pn -sV --script malware 目标'],
  ['raysec.nmap.fuzzer <目标>', '向服务发送模糊测试数据发现异常崩溃', 'nmap -T4 -Pn -sV --script fuzzer 目标'],
  ['raysec.nmap.default <目标>', '运行默认推荐脚本完成常用服务安全检查', 'nmap -T4 -Pn -sV --script default 目标'],
  ['raysec.nmap.sshrun <地址:端口> <账户:密码> <命令>', '通过 SSH 凭据执行远程命令', 'nmap -sV -p 端口 --script=ssh-run --script-args="ssh-run.username=账户,ssh-run.password=密码,ssh-run.cmd=命令" 地址'],
] as const

function codeBlock(language: string, content: string) {
  return h('code-block', { language, lang: language }, h.text(content.replace(/\r\n?/g, '\n')))
}

function strong(content: string) {
  return h('strong', {}, h.text(content))
}

export function renderNmapHelp(enableMarkdown = false): h.Fragment {
  if (!enableMarkdown) {
    const text = nmapHelpItems
      .map(([syntax, description, example]) => `${syntax} ${description}\n> ${example}`)
      .join('\n')
    return h.text(text)
  }

  const elements: h[] = []
  nmapHelpItems.forEach(([syntax, description, example], index) => {
    const separator = syntax.indexOf(' ')
    const command = separator < 0 ? syntax : syntax.slice(0, separator)
    const argumentsText = separator < 0 ? '' : syntax.slice(separator)
    elements.push(
      h('code', {}, h.text(command)),
      h.text(`${argumentsText} ${description}`),
      h('br'),
      codeBlock('bash', example),
    )
    if (index < nmapHelpItems.length - 1) elements.push(h('br'), h('br'))
  })
  return elements
}

export function renderNmapOverview(acceptNmapRisk: boolean, enableMarkdown = false): h.Fragment {
  if (acceptNmapRisk) return renderNmapHelp(enableMarkdown)
  if (!enableMarkdown) {
    return h.text([
      '[!] Nmap 指令已禁用。',
      '[*] 请由部署者在插件配置中开启 acceptNmapRisk，并确认扫描风险与责任后重试。',
    ].join('\n'))
  }
  return [
    strong('[!] Nmap 指令已禁用'),
    h('br'),
    h.text('[*] 请由部署者在插件配置中开启 '),
    h('code', {}, h.text('acceptNmapRisk')),
    h.text('，并确认扫描风险与责任后重试。'),
  ]
}

export function registerNmapRoot(ctx: Context, config: NmapRootConfig) {
  ctx.command('raysec.nmap', '显示 Nmap 指令总览或禁用状态')
    .action(({ session }) => withQuote(session, config, renderNmapOverview(config.acceptNmapRisk, config.enableMarkdown)))
}

function estimateDuration(mode: NmapMode) {
  switch (mode) {
    case 'quick': return '约 1 至 5 分钟'
    case 'basic':
    case 'discover': return '约 2 至 10 分钟'
    case 'version':
    case 'default':
    case 'safe':
    case 'auth': return '约 5 至 20 分钟'
    default: return '约 10 至 30 分钟'
  }
}

function displayMode(mode: NmapMode) {
  return mode === 'sshrun' ? 'ssh-run' : mode
}

function renderNmapStart(mode: NmapMode, target: string, duration: string, enableMarkdown: boolean): h.Fragment {
  const label = displayMode(mode)
  if (!enableMarkdown) {
    return h.text(`[*] Nmap ${label} 扫描已开始\n[*] 目标：${target}\n[*] 预计耗时：${duration}，最长 60 分钟。`)
  }
  return [
    strong(`[*] Nmap ${label} 扫描已开始`),
    h('br'),
    strong('目标：'),
    h.text(' '),
    h('code', {}, h.text(target)),
    h('br'),
    strong('预计耗时：'),
    h.text(` ${duration}，最长 60 分钟。`),
  ]
}

function truncateCommand(command: string, maxChars: number) {
  const suffix = ' ... [!] 命令显示已截断。'
  if (command.length <= maxChars) return command
  return `${command.slice(0, Math.max(0, maxChars - suffix.length))}${suffix}`
}

function discordTextLength(content: string) {
  const escaped = content.match(/[\\*_`~|()\[\]]/g)?.length || 0
  const mentions = content.match(/@everyone|@here/g)?.length || 0
  return content.length + escaped + mentions
}

function discordCodeLength(content: string) {
  const adjacentBackticks = content.match(/(?<=`)(?=`)/g)?.length || 0
  return content.length + adjacentBackticks
}

function discordInlineCodeLength(content: string) {
  return 4 + discordCodeLength(content)
}

function discordCodeBlockLength(language: string, content: string) {
  return 8 + language.length + discordCodeLength(content)
}

function discordStrongLength(content: string) {
  return 4 + discordTextLength(content)
}

function renderNmapHeader(result: NmapResult, enableMarkdown: boolean, commandMaxChars: number) {
  const mode = displayMode(result.mode)
  const command = truncateCommand(result.command, commandMaxChars)
  if (!enableMarkdown) {
    const text = [
      `[*] Nmap ${mode} 扫描结果`,
      `[*] 目标：${result.target}`,
      `[*] 命令：${command}`,
      '[+] 扫描完成',
    ].join('\n')
    return { fragment: h.text(text) as h.Fragment, encodedLength: discordTextLength(text) }
  }

  const title = `[*] Nmap ${mode} 扫描结果`
  const elements: h[] = [
    strong(title),
    h('br'),
    strong('目标：'),
    h.text(' '),
    h('code', {}, h.text(result.target)),
    h('br'),
    strong('命令：'),
    h('br'),
    codeBlock('bash', command),
    h('br'),
    h.text('[+] 扫描完成'),
  ]
  const encodedLength = discordStrongLength(title) + 1
    + discordStrongLength('目标：') + 1 + discordInlineCodeLength(result.target) + 1
    + discordStrongLength('命令：') + 1
    + discordCodeBlockLength('bash', command) + 1
    + discordTextLength('[+] 扫描完成')
  return { fragment: elements as h.Fragment, encodedLength }
}

export function renderNmapResult(result: NmapResult, maxReplyChars: number, enableMarkdown: boolean) {
  const maxChars = Math.min(maxReplyChars, 3700)
  const header = renderNmapHeader(result, enableMarkdown, Math.max(200, Math.floor(maxChars * 0.4)))
  const originalOutput = result.output || '[!] Nmap 未返回可显示的输出。'
  const outputLength = (output: string) => enableMarkdown
    ? discordCodeBlockLength('log', output)
    : discordTextLength(output)
  const renderReply = (output: string): h.Fragment => [
    ...h.normalize(header.fragment),
    h('br'),
    enableMarkdown ? codeBlock('log', output) : h.text(output),
  ]
  const fullLength = header.encodedLength + 1 + outputLength(originalOutput)
  if (fullLength <= maxChars) {
    return { reply: renderReply(originalOutput), truncated: false, encodedLength: fullLength }
  }

  let outputLimit = Math.max(0, maxChars - header.encodedLength - 1)
  let output = originalOutput
  let encodedLength = fullLength
  for (let attempt = 0; attempt < 10; attempt++) {
    output = truncateNmapOutput(originalOutput, outputLimit)
    encodedLength = header.encodedLength + 1 + outputLength(output)
    const overflow = encodedLength - maxChars
    if (overflow <= 0) break
    outputLimit = Math.max(0, outputLimit - overflow)
  }
  return {
    reply: renderReply(output),
    truncated: Boolean(result.output),
    encodedLength,
  }
}

function register(ctx: Context, runner: NmapRunner, name: string, mode: NmapMode, description: string, config: NmapCommandConfig) {
  ctx.command(`raysec.nmap.${name} <target:text>`, description)
    .action(async ({ session }, target) => {
      try {
        const result = await runner.run(mode, target, async (normalizedTarget) => {
          const start = renderNmapStart(mode, normalizedTarget, estimateDuration(mode), config.enableMarkdown)
          await session.send(withQuote(session, config, start))
        })
        const rendered = renderNmapResult(result, config.nmapReplyMaxChars, config.enableMarkdown)
        if (!rendered.truncated) return withQuote(session, config, rendered.reply)

        const filename = `raysec-nmap-${mode}-${result.target.replace(/[^a-z\d.-]/gi, '_')}.txt`
        await session.send([
          ...withQuote(session, config, rendered.reply),
          h.file(Buffer.from(result.output, 'utf8'), 'text/plain', { file: filename }),
        ])
        return
      } catch (error) {
        return withQuote(session, config, `[-] Nmap 扫描失败：${(error as Error).message}`)
      }
    })
}

function registerSshRun(ctx: Context, runner: NmapRunner, config: NmapCommandConfig) {
  ctx.command('raysec.nmap.sshrun <target> <credentials> <command:text>', '通过 SSH 凭据执行指定远程命令并返回脚本输出')
    .action(async ({ session }, target, credentials, command) => {
      try {
        const result = await runner.runSshRun(target, credentials, command, async (normalizedTarget) => {
          const start = renderNmapStart('sshrun', normalizedTarget, '约 1 至 5 分钟', config.enableMarkdown)
          await session.send(withQuote(session, config, start))
        })
        const rendered = renderNmapResult(result, config.nmapReplyMaxChars, config.enableMarkdown)
        if (!rendered.truncated) return withQuote(session, config, rendered.reply)
        await session.send([
          ...withQuote(session, config, rendered.reply),
          h.file(Buffer.from(result.output, 'utf8'), 'text/plain', { file: `raysec-nmap-sshrun-${result.target.replace(/[^a-z\d.-]/gi, '_')}.txt` }),
        ])
      } catch (error) {
        return withQuote(session, config, `[-] Nmap ssh-run 执行失败：${(error as Error).message}`)
      }
    })
}

export function registerNmap(ctx: Context, runner: NmapRunner, config: NmapCommandConfig) {
  register(ctx, runner, 'basic', 'basic', '扫描常用 TCP 端口并初步识别目标网络暴露面', config)
  register(ctx, runner, 'quick', 'quick', '使用快速端口列表初步确认目标开放服务情况', config)
  register(ctx, runner, 'version', 'version', '探测开放服务版本并辅助研判已知安全风险', config)
  register(ctx, runner, 'vuln', 'vuln', '运行漏洞检测脚本核查服务已知安全问题', config)
  register(ctx, runner, 'discover', 'discover', '通过主机发现探测确认目标网络设备存活状态', config)
  register(ctx, runner, 'safe', 'safe', '执行低风险信息收集与服务配置安全检查', config)
  register(ctx, runner, 'intrusive', 'intrusive', '执行可能改变目标状态的深入探测检查任务', config)
  register(ctx, runner, 'dos', 'dos', '执行可能消耗资源或造成服务中断的测试', config)
  register(ctx, runner, 'external', 'external', '借助第三方公开服务补充目标外部情报', config)
  register(ctx, runner, 'auth', 'auth', '检查认证机制匿名访问与凭据相关配置问题', config)
  register(ctx, runner, 'exploit', 'exploit', '针对已知漏洞执行可能利用验证的检测脚本', config)
  register(ctx, runner, 'malware', 'malware', '检测已知后门恶意软件与主机失陷迹象特征', config)
  register(ctx, runner, 'fuzzer', 'fuzzer', '向服务发送模糊测试数据发现异常崩溃', config)
  register(ctx, runner, 'default', 'default', '运行默认推荐脚本完成常用服务安全检查', config)
  registerSshRun(ctx, runner, config)
}
