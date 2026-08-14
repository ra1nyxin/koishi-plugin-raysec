import { h, type Session } from 'koishi'
import type { Config } from './config'
import type { ProviderResult, Target } from './types'

export type ReplyConfig = Pick<Config, 'enableQuote' | 'enableMarkdown'>

export function codeBlock(language: string, content: string) {
  return h('code-block', { language, lang: language }, h.text(content.replace(/\r\n?/g, '\n')))
}

function strong(content: string) {
  return h('strong', {}, h.text(content))
}

function pushLine(elements: h[], ...line: h[]) {
  elements.push(...line, h('br'))
}

function finishLines(elements: h[]) {
  if (elements[elements.length - 1]?.type === 'br') elements.pop()
  return elements
}

export function formatText(target: Target, results: ProviderResult[], enableMarkdown = false): h.Fragment {
  if (!results.length) return h.text('[-] 查询失败：没有可用的数据源。')
  if (enableMarkdown) {
    const elements: h[] = []
    pushLine(elements, strong('[*] Raysec 安全情报查询结果'))
    pushLine(elements, strong('目标：'), h.text(` ${target.value}`))
    pushLine(elements, strong('类型：'), h.text(` ${target.type}`))
    for (const item of results) {
      const uncertain = item.failed || item.summary.some((line) => /未配置|未找到|未发现|不可用|失败/.test(line))
      const title = item.title ? `：${item.title}` : ''
      pushLine(elements, strong(`${uncertain ? '[!]' : '[+]'} ${item.source}${title}`))
      for (const line of item.summary) pushLine(elements, h.text(`- ${line}`))
      if (item.url) {
        pushLine(
          elements,
          h.text('- '),
          strong('参考：'),
          h.text(' '),
          h('a', { href: item.url }, h.text(item.url)),
        )
      }
    }
    return finishLines(elements)
  }

  const lines = [
    '[*] Raysec 安全情报查询结果',
    `[*] 目标：${target.value}`,
    `[*] 类型：${target.type}`,
  ]
  for (const item of results) {
    const uncertain = item.failed || item.summary.some((line) => /未配置|未找到|未发现|不可用|失败/.test(line))
    lines.push(`${uncertain ? '[!]' : '[+]'} ${item.source}${item.title ? `: ${item.title}` : ''}`)
    lines.push(...item.summary.map((line) => `    ${line}`))
    if (item.url) lines.push(`    参考：${item.url}`)
  }
  return h.text(lines.join('\n').trimEnd())
}

export function formatJson(target: Target, results: ProviderResult[], enableMarkdown = false): h.Fragment {
  const json = JSON.stringify({ target, results }, null, 2)
  return enableMarkdown ? codeBlock('json', json) : h.text(json)
}

export function withQuote(
  session: Pick<Session, 'messageId'>,
  config: Pick<Config, 'enableQuote'>,
  content: h.Fragment,
) {
  const elements = typeof content === 'string' ? [h.text(content)] : h.normalize(content)
  return config.enableQuote && session.messageId
    ? [h.quote(session.messageId), ...elements]
    : elements
}
