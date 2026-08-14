import { Context } from 'koishi'
import { Config as ConfigSchema, type Config as ConfigType } from './config'
import { RaysecService } from './services'
import { registerIp } from './commands/ip'
import { registerDomain } from './commands/domain'
import { registerUrl } from './commands/url'
import { registerHash } from './commands/hash'
import { registerCve } from './commands/cve'
import { registerOsv } from './commands/osv'
import { registerHelp } from './commands/help'
import { NmapRunner } from './nmap'
import { registerNmap } from './commands/nmap'

export const name = 'raysec'
export const Config = ConfigSchema

export function apply(ctx: Context, config: ConfigType) {
  const service = new RaysecService(config)
  const nmap = new NmapRunner(config)
  registerIp(ctx, service)
  registerDomain(ctx, service)
  registerUrl(ctx, service, config)
  registerHash(ctx, service)
  registerCve(ctx, service)
  registerOsv(ctx, service)
  registerHelp(ctx)
  registerNmap(ctx, nmap, config.nmapReplyMaxChars)
}
