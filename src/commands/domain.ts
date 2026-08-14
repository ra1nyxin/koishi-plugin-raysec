import type { Context } from 'koishi'
import { classify, RaysecService } from '../services'
import { formatJson, formatText } from '../formatter'
export function registerDomain(ctx: Context, service: RaysecService) {
  ctx.command('raysec.domain <domain:text>', '查询域名情报').option('json', '-j, --json 输出 JSON').action(async ({ options }, input) => {
    const target = classify(input)
    if (target.type !== 'domain') return '[!] 请输入有效的域名。'
    const results = await service.query(target, options)
    return options.json ? formatJson(target, results) : formatText(target, results)
  })
}
