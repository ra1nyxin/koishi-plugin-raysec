import type { Context } from 'koishi'
import { classify, RaysecService } from '../services'
import { formatJson, formatText, withQuote, type ReplyConfig } from '../message'
export function registerCve(ctx: Context, service: RaysecService, config: ReplyConfig) {
  ctx.command('raysec.cve <id>', '查询 CVE').option('json', '-j, --json 输出 JSON').action(async ({ options, session }, input) => {
    let target: ReturnType<typeof classify>
    try {
      target = classify(input)
    } catch {
      return withQuote(session, config, '[!] 当前仅支持 CVE 编号，例如 CVE-2024-3094。CNNVD、CNVD 等编号暂不支持查询。')
    }
    if (target.type !== 'cve') return withQuote(session, config, '[!] 请输入有效的 CVE 编号，例如 CVE-2024-3094。')
    const results = await service.query(target, options)
    return withQuote(session, config, options.json ? formatJson(target, results, config.enableMarkdown) : formatText(target, results, config.enableMarkdown))
  })
}
