import type { Context } from 'koishi'
import { classify, RaysecService } from '../services'
import { formatJson, formatText, withQuote, type ReplyConfig } from '../message'
export function registerIp(ctx: Context, service: RaysecService, config: ReplyConfig) {
  ctx.command('raysec.ip <address>', '查询 IP 情报').option('json', '-j, --json 输出 JSON').action(async ({ options, session }, input) => {
    const target = classify(input)
    if (target.type !== 'ip') return withQuote(session, config, '[!] 请输入有效的 IPv4 地址。')
    const results = await service.query(target, options)
    return withQuote(session, config, options.json ? formatJson(target, results, config.enableMarkdown) : formatText(target, results, config.enableMarkdown))
  })
}
