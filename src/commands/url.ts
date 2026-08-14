import type { Context } from 'koishi'
import type { Config } from '../config'
import { classify, RaysecService } from '../services'
import { formatJson, formatText } from '../formatter'
export function registerUrl(ctx: Context, service: RaysecService, config: Pick<Config, 'enableUrlAnalyze'>) {
  ctx.command('raysec.url <url:text>', '查询 URL 情报').option('json', '-j, --json 输出 JSON').option('analyze', '--analyze 提交分析').action(async ({ options }, input) => {
    const target = classify(input)
    if (target.type !== 'url') return '[!] 请输入有效的 HTTP 或 HTTPS URL。'
    if (options.analyze && !config.enableUrlAnalyze) return '[!] URL 主动分析未启用，请由部署者在插件配置中开启后再使用。'
    const results = await service.query(target, options)
    return options.json ? formatJson(target, results) : formatText(target, results)
  })
}
