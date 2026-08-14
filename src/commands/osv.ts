import type { Context } from 'koishi'
import { RaysecService } from '../services'
import { formatJson, formatText, withQuote, type ReplyConfig } from '../message'
export function registerOsv(ctx: Context, service: RaysecService, config: ReplyConfig) {
  ctx.command('raysec.osv <ecosystem> <package> [version]', '查询 OSV 软件包漏洞').option('json', '-j, --json 输出 JSON').action(async ({ options, session }, ecosystem, name, version) => {
    const target = { type: 'package' as const, ecosystem, value: name, version }
    const results = await service.query(target, options)
    return withQuote(session, config, options.json ? formatJson(target, results, config.enableMarkdown) : formatText(target, results, config.enableMarkdown))
  })
}
