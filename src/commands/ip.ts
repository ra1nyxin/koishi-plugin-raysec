import type { Context } from 'koishi'
import { classify, RaysecService } from '../services'
import { formatJson, formatText } from '../formatter'
export function registerIp(ctx: Context, service: RaysecService) {
  ctx.command('raysec.ip <address:text>', '查询 IP 情报').option('json', '-j, --json 输出 JSON').action(async ({ options }, input) => {
    const target = classify(input)
    if (target.type !== 'ip') return '[!] 请输入有效的 IPv4 地址。'
    const results = await service.query(target, options)
    return options.json ? formatJson(target, results) : formatText(target, results)
  })
}
