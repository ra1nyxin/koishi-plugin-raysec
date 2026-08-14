import type { ProviderResult, Target } from './types'

export function formatText(target: Target, results: ProviderResult[]) {
  if (!results.length) return '[-] 查询失败：没有可用的数据源。'
  const lines = [
    '[*] Raysec 安全情报查询结果',
    `[*] 目标：${target.value}`,
    `[*] 类型：${target.type}`,
    '',
  ]
  for (const item of results) {
    const uncertain = item.failed || item.summary.some((line) => /未配置|未找到|未发现|不可用|失败/.test(line))
    lines.push(`${uncertain ? '[!]' : '[+]'} ${item.source}${item.title ? `: ${item.title}` : ''}`)
    lines.push(...item.summary.map((line) => `    ${line}`))
    if (item.url) lines.push(`    参考：${item.url}`)
    lines.push('')
  }
  return lines.join('\n').trimEnd()
}

export function formatJson(target: Target, results: ProviderResult[]) {
  return JSON.stringify({ target, results }, null, 2)
}
