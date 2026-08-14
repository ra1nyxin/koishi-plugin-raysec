import type { Context } from 'koishi'
import { classify, RaysecService } from '../services'
import { formatJson, formatText, withQuote, type ReplyConfig } from '../message'
export function registerHash(ctx: Context, service: RaysecService, config: ReplyConfig) {
  ctx.command('raysec.hash <hash>', '查询文件哈希').option('json', '-j, --json 输出 JSON').action(async ({ options, session }, input) => {
    const target = classify(input)
    if (target.type !== 'hash') return withQuote(session, config, '[!] 请输入有效的 MD5、SHA1 或 SHA256 哈希。')
    const results = await service.query(target, options)
    return withQuote(session, config, options.json ? formatJson(target, results, config.enableMarkdown) : formatText(target, results, config.enableMarkdown))
  })
}
