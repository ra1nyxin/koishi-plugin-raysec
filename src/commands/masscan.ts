import { h, type Context } from 'koishi'
import type { Config } from '../config'
import { withQuote, type ReplyConfig } from '../message'
import { MasscanRunner, truncateMasscanOutput, type MasscanMode, type MasscanResult } from '../cli/masscan'

type MasscanCommandConfig = ReplyConfig
type MasscanRootConfig = ReplyConfig & Pick<Config, 'acceptMasscanRisk'>

const masscanHelpItems = [
  ['raysec.masscan.basic <目标> [--rate <每秒包数>] [--wait <秒>] [--reply-max-chars <字符数>]', '扫描 1-1024 TCP 端口', 'masscan -p 1-1024 目标'],
  ['raysec.masscan.quick <目标> [--rate <每秒包数>] [--wait <秒>] [--reply-max-chars <字符数>]', '扫描常见管理、Web、数据库和远程服务端口', 'masscan -p 常见端口 目标'],
  ['raysec.masscan.full <目标> [--rate <每秒包数>] [--wait <秒>] [--reply-max-chars <字符数>]', '扫描全部 1-65535 TCP 端口', 'masscan -p 1-65535 目标'],
  ['raysec.masscan.banner <目标> [--rate <每秒包数>] [--wait <秒>] [--reply-max-chars <字符数>]', '扫描 1-1024 TCP 端口并收集服务横幅', 'masscan -p 1-1024 --banners 目标'],
  ['raysec.masscan.discover <目标> [--rate <每秒包数>] [--wait <秒>] [--reply-max-chars <字符数>]', '执行 Masscan 主机发现', 'masscan --ping 目标'],
] as const

function codeBlock(language: string, content: string) {
  return h('code-block', { language, lang: language }, h.text(content.replace(/\r\n?/g, '\n')))
}

function strong(content: string) {
  return h('strong', {}, h.text(content))
}

function estimateDuration(mode: MasscanMode) {
  switch (mode) {
    case 'full': return '取决于目标范围、速率和网络条件'
    case 'banner': return '约 1 至 10 分钟'
    default: return '约数秒至数分钟'
  }
}

function textLength(content: string) {
  const escaped = content.match(/[\\*_`~|()\[\]]/g)?.length || 0
  const mentions = content.match(/@everyone|@here/g)?.length || 0
  return content.length + escaped + mentions
}

function codeLength(content: string) {
  return content.length + (content.match(/(?<=`)(?=`)/g)?.length || 0)
}

function replyLength(result: MasscanResult, output: string, enableMarkdown: boolean) {
  const title = `[*] Masscan ${result.mode} 扫描结果`
  if (!enableMarkdown) return textLength([
    title,
    `[*] 目标：${result.target}`,
    `[*] 命令：${result.command}`,
    '[+] 扫描完成',
    output,
  ].join('\n'))
  return 4 + textLength(title) + 1
    + 4 + textLength('目标：') + 1 + textLength(result.target) + 1
    + 4 + textLength('命令：') + 1
    + 12 + codeLength(result.command) + 1
    + textLength('[+] 扫描完成') + 1
    + 11 + codeLength(output)
}

export function renderMasscanHelp(enableMarkdown = false): h.Fragment {
  if (!enableMarkdown) return h.text(masscanHelpItems.map(([syntax, description, example]) => `${syntax} ${description}\n> ${example}`).join('\n'))
  const elements: h[] = []
  masscanHelpItems.forEach(([syntax, description, example], index) => {
    const separator = syntax.indexOf(' ')
    elements.push(h('code', {}, h.text(syntax.slice(0, separator))), h.text(`${syntax.slice(separator)} ${description}`), h('br'), codeBlock('bash', example))
    if (index < masscanHelpItems.length - 1) elements.push(h('br'), h('br'))
  })
  return elements
}

export function renderMasscanOverview(acceptMasscanRisk: boolean, enableMarkdown = false): h.Fragment {
  if (acceptMasscanRisk) return renderMasscanHelp(enableMarkdown)
  if (!enableMarkdown) return h.text('[!] Masscan 指令已禁用。\n[*] 请由部署者在插件配置中开启 acceptMasscanRisk，并确认高速扫描风险与责任后重试。')
  return [strong('[!] Masscan 指令已禁用'), h('br'), h.text('[*] 请由部署者在插件配置中开启 '), h('code', {}, h.text('acceptMasscanRisk')), h.text('，并确认高速扫描风险与责任后重试。')]
}

export function registerMasscanRoot(ctx: Context, config: MasscanRootConfig) {
  ctx.command('raysec.masscan', '显示 Masscan 指令总览或禁用状态')
    .action(({ session }) => withQuote(session, config, renderMasscanOverview(config.acceptMasscanRisk, config.enableMarkdown)))
}

export function renderMasscanResult(result: MasscanResult, maxReplyChars: number | undefined, enableMarkdown: boolean) {
  const originalOutput = result.output || '[!] Masscan 未返回可显示的输出。'
  if (maxReplyChars === undefined) {
    const reply = enableMarkdown
      ? [strong(`[*] Masscan ${result.mode} 扫描结果`), h('br'), strong('目标：'), h.text(` ${result.target}`), h('br'), strong('命令：'), h('br'), codeBlock('bash', result.command), h('br'), h.text('[+] 扫描完成'), h('br'), codeBlock('log', originalOutput)]
      : h.text([`[*] Masscan ${result.mode} 扫描结果`, `[*] 目标：${result.target}`, `[*] 命令：${result.command}`, '[+] 扫描完成', originalOutput].join('\n'))
    return { reply: reply as h.Fragment, truncated: false }
  }
  if (!Number.isFinite(maxReplyChars) || maxReplyChars <= 0) throw new Error('reply-max-chars 必须是正数。')
  const maxChars = maxReplyChars
  let output = originalOutput
  let outputLimit = Math.max(0, maxChars - replyLength(result, '', enableMarkdown))
  for (let attempt = 0; attempt < 10 && replyLength(result, output, enableMarkdown) > maxChars; attempt++) {
    output = truncateMasscanOutput(originalOutput, outputLimit)
    outputLimit = Math.max(0, outputLimit - (replyLength(result, output, enableMarkdown) - maxChars))
  }
  const truncated = output !== originalOutput
  const reply = enableMarkdown
    ? [strong(`[*] Masscan ${result.mode} 扫描结果`), h('br'), strong('目标：'), h.text(` ${result.target}`), h('br'), strong('命令：'), h('br'), codeBlock('bash', result.command), h('br'), h.text('[+] 扫描完成'), h('br'), codeBlock('log', output)]
    : h.text([
      `[*] Masscan ${result.mode} 扫描结果`,
      `[*] 目标：${result.target}`,
      `[*] 命令：${result.command}`,
      '[+] 扫描完成',
      output,
    ].join('\n'))
  return { reply: reply as h.Fragment, truncated }
}

function register(ctx: Context, runner: MasscanRunner, mode: MasscanMode, description: string, config: MasscanCommandConfig) {
  ctx.command(`raysec.masscan.${mode} <target>`, description)
    .option('rate', '--rate <rate:number> 设置每秒发送包数')
    .option('wait', '--wait <seconds:number> 设置发包后等待响应的秒数')
    .option('replyMaxChars', '--reply-max-chars <chars:number> 设置回复正文最大字符数')
    .action(async ({ options, session }, target) => {
      try {
        const result = await runner.run(mode, target, { rate: options.rate, wait: options.wait }, async (normalizedTarget) => {
          await session.send(withQuote(session, config, `[*] Masscan ${mode} 扫描已开始\n[*] 目标：${normalizedTarget}\n[*] 预计耗时：${estimateDuration(mode)}，最长 60 分钟。`))
        })
        const rendered = renderMasscanResult(result, options.replyMaxChars, config.enableMarkdown)
        if (!rendered.truncated) return withQuote(session, config, rendered.reply)
        await session.send([
          ...withQuote(session, config, rendered.reply),
          h.file(Buffer.from(result.output, 'utf8'), 'text/plain', { file: `raysec-masscan-${mode}-${result.target.replace(/[^a-z\d.-]/gi, '_')}.txt` }),
        ])
      } catch (error) {
        return withQuote(session, config, `[-] Masscan 扫描失败：${(error as Error).message}`)
      }
    })
}

export function registerMasscan(ctx: Context, runner: MasscanRunner, config: MasscanCommandConfig) {
  register(ctx, runner, 'basic', '扫描 1-1024 TCP 端口', config)
  register(ctx, runner, 'quick', '扫描常见管理、Web、数据库和远程服务端口', config)
  register(ctx, runner, 'full', '扫描全部 1-65535 TCP 端口', config)
  register(ctx, runner, 'banner', '扫描 1-1024 TCP 端口并收集服务横幅', config)
  register(ctx, runner, 'discover', '执行 Masscan 主机发现', config)
}
