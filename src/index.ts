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
import { NmapRunner } from './cli/nmap'
import { registerNmap, registerNmapRoot } from './commands/nmap'
import { MasscanRunner } from './cli/masscan'
import { registerMasscan, registerMasscanRoot } from './commands/masscan'

export const name = 'raysec'
export const Config = ConfigSchema

export function apply(ctx: Context, config: ConfigType) {
  const service = new RaysecService(config)
  registerIp(ctx, service, config)
  registerDomain(ctx, service, config)
  registerUrl(ctx, service, config)
  registerHash(ctx, service, config)
  registerCve(ctx, service, config)
  registerOsv(ctx, service, config)
  registerHelp(ctx, config)
  registerNmapRoot(ctx, config)
  if (config.acceptNmapRisk) registerNmap(ctx, new NmapRunner(config), config)
  registerMasscanRoot(ctx, config)
  if (config.acceptMasscanRisk) registerMasscan(ctx, new MasscanRunner(config), config)
}
