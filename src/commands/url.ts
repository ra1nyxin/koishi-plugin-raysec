import type { Context } from 'koishi'
import type { Config } from '../config'
import { classify, RaysecService } from '../services'
import { formatJson, formatText, withQuote } from '../message'
export function registerUrl(ctx: Context, service: RaysecService, config: Pick<Config, 'enableUrlAnalyze' | 'enableQuote' | 'enableMarkdown'>) {
  ctx.command('raysec.url <url>', '查询 URL 情报').option('json', '-j, --json 输出 JSON').option('analyze', '--analyze 提交分析').action(async ({ options, session }, input) => {
    const target = classify(input)
    if (target.type !== 'url') return withQuote(session, config, '[!] 请输入有效的 HTTP 或 HTTPS URL。')
    if (options.analyze && !config.enableUrlAnalyze) return withQuote(session, config, '[!] URL 主动分析未启用，请由部署者在插件配置中开启后再使用。')
    const results = await service.query(target, options)
    return withQuote(session, config, options.json ? formatJson(target, results, config.enableMarkdown) : formatText(target, results, config.enableMarkdown))
  })
}
