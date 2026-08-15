import { h, type Context } from 'koishi'
import { withQuote, type ReplyConfig } from '../message'

const helpItems = [
  ['raysec.ip <IP 地址>', '聚合多源情报查询 IP 信誉与威胁检测记录', 'raysec.ip 8.8.8.8'],
  ['raysec.domain <域名>', '查询域名信誉解析关联检测与安全风险记录', 'raysec.domain example.com'],
  ['raysec.hash <哈希>', '查询文件哈希检测统计与已知恶意样本信息', 'raysec.hash e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'],
  ['raysec.url <URL>', '查询 URL 信誉检测并可提交上游分析任务', 'raysec.url https://example.com'],
  ['raysec.cve <CVE 编号>', '汇总 CVE 评分影响范围及已利用漏洞标记', 'raysec.cve CVE-2024-3094'],
  ['raysec.osv <生态> <软件包> [版本]', '按生态与版本查询软件包已公开安全漏洞', 'raysec.osv npm axios 1.10.0'],
  ['raysec.nmap', '显示 Nmap 指令总览或禁用状态', 'raysec.nmap'],
  ['raysec.masscan', '显示 Masscan 指令总览或禁用状态', 'raysec.masscan'],
  ['raysec.help', '显示本指令总览', 'raysec.help'],
] as const

function codeBlock(language: string, content: string) {
  return h('code-block', { language, lang: language }, h.text(content.replace(/\r\n?/g, '\n')))
}

export function renderHelp(enableMarkdown = false): h.Fragment {
  if (!enableMarkdown) {
    const text = helpItems
      .map(([syntax, description, example]) => `${syntax} ${description}\n> ${example}`)
      .join('\n')
    return h.text(text)
  }

  const elements: h[] = []
  helpItems.forEach(([syntax, description, example], index) => {
    const separator = syntax.indexOf(' ')
    const command = separator < 0 ? syntax : syntax.slice(0, separator)
    const argumentsText = separator < 0 ? '' : syntax.slice(separator)
    elements.push(
      h('code', {}, h.text(command)),
      h.text(`${argumentsText} ${description}`),
      h('br'),
      codeBlock('bash', example),
    )
    if (index < helpItems.length - 1) elements.push(h('br'), h('br'))
  })
  return elements
}

export function registerHelp(ctx: Context, config: ReplyConfig) {
  const root = ctx.command('raysec', '显示 raysec 指令总览')
  // The help plugin adds -h synchronously during command registration.
  root.removeOption('help')
  root.action(({ session }) => withQuote(session, config, renderHelp(config.enableMarkdown)))
  ctx.command('raysec.help', '显示 raysec 指令总览')
    .action(({ session }) => withQuote(session, config, renderHelp(config.enableMarkdown)))
}
