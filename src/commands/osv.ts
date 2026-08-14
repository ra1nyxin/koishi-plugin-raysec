import type { Context } from 'koishi'
import { RaysecService } from '../services'
import { formatJson, formatText } from '../formatter'
export function registerOsv(ctx: Context, service: RaysecService) {
  ctx.command('raysec.osv <ecosystem:text> <package:text> [version:text]', '查询 OSV 软件包漏洞').option('json', '-j, --json 输出 JSON').action(async ({ options }, ecosystem, name, version) => {
    const target = { type: 'package' as const, ecosystem, value: name, version }
    const results = await service.query(target, options)
    return options.json ? formatJson(target, results) : formatText(target, results)
  })
}
