import type { Context } from 'koishi'
import { classify, RaysecService } from '../services'
import { formatJson, formatText } from '../formatter'
export function registerHash(ctx: Context, service: RaysecService) {
  ctx.command('raysec.hash <hash:text>', '查询文件哈希').option('json', '-j, --json 输出 JSON').action(async ({ options }, input) => {
    const target = classify(input)
    if (target.type !== 'hash') return '[!] 请输入有效的 MD5、SHA1 或 SHA256 哈希。'
    const results = await service.query(target, options)
    return options.json ? formatJson(target, results) : formatText(target, results)
  })
}
