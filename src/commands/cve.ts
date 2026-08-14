import type { Context } from 'koishi'
import { classify, RaysecService } from '../services'
import { formatJson, formatText } from '../formatter'
export function registerCve(ctx: Context, service: RaysecService) {
  ctx.command('raysec.cve <id:text>', '查询 CVE').option('json', '-j, --json 输出 JSON').action(async ({ options }, input) => {
    let target: ReturnType<typeof classify>
    try {
      target = classify(input)
    } catch {
      return '[!] 当前仅支持 CVE 编号，例如 CVE-2024-3094。CNNVD、CNVD 等编号暂不支持查询。'
    }
    if (target.type !== 'cve') return '[!] 请输入有效的 CVE 编号，例如 CVE-2024-3094。'
    const results = await service.query(target, options)
    return options.json ? formatJson(target, results) : formatText(target, results)
  })
}
