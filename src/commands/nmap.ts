import { h, type Context } from 'koishi'
import { NmapRunner, truncateNmapOutput, type NmapMode } from '../nmap'

function estimateDuration(mode: NmapMode) {
  switch (mode) {
    case 'quick': return '约 1 至 5 分钟'
    case 'basic':
    case 'discover': return '约 2 至 10 分钟'
    case 'version':
    case 'default':
    case 'safe':
    case 'auth': return '约 5 至 20 分钟'
    default: return '约 10 至 30 分钟'
  }
}

function register(ctx: Context, runner: NmapRunner, name: string, mode: NmapMode, description: string, replyMaxChars: number) {
  ctx.command(`raysec.nmap.${name} <target:text>`, description)
    .action(async ({ session }, target) => {
      try {
        const result = await runner.run(mode, target, async (normalizedTarget) => {
          await session.send(`[*] Nmap ${mode} 扫描已开始\n[*] 目标：${normalizedTarget}\n[*] 预计耗时：${estimateDuration(mode)}，最长 30 分钟。`)
        })
        const header = [
          `[*] Nmap ${mode} 扫描结果`,
          `[*] 目标：${result.target}`,
          `[*] 命令：${result.command}`,
          '[+] 扫描完成',
        ].join('\n')
        const maxReplyChars = Math.min(replyMaxChars, 3700)
        const outputLimit = Math.max(0, maxReplyChars - header.length - 1)
        const truncated = result.output.length > outputLimit
        const output = result.output ? truncateNmapOutput(result.output, outputLimit) : '[!] Nmap 未返回可显示的输出。'
        const reply = `${header}\n${output}`
        if (!truncated) return reply

        const filename = `raysec-nmap-${mode}-${result.target.replace(/[^a-z\d.-]/gi, '_')}.txt`
        await session.send([
          reply,
          h.file(Buffer.from(result.output, 'utf8'), 'text/plain', { file: filename }),
        ])
        return
      } catch (error) {
        return `[-] Nmap 扫描失败：${(error as Error).message}`
      }
    })
}

function registerSshRun(ctx: Context, runner: NmapRunner, replyMaxChars: number) {
  ctx.command('raysec.nmap.sshrun <target> <credentials> <command:text>', '通过 SSH 凭据执行指定远程命令并返回脚本输出')
    .action(async ({ session }, target, credentials, command) => {
      try {
        const result = await runner.runSshRun(target, credentials, command, async (normalizedTarget) => {
          await session.send(`[*] Nmap ssh-run 已开始\n[*] 目标：${normalizedTarget}\n[*] 预计耗时：约 1 至 5 分钟，最长 30 分钟。`)
        })
        const header = [
          '[*] Nmap ssh-run 扫描结果',
          `[*] 目标：${result.target}`,
          `[*] 命令：${result.command}`,
          '[+] 扫描完成',
        ].join('\n')
        const maxReplyChars = Math.min(replyMaxChars, 3700)
        const outputLimit = Math.max(0, maxReplyChars - header.length - 1)
        const truncated = result.output.length > outputLimit
        const output = result.output ? truncateNmapOutput(result.output, outputLimit) : '[!] Nmap 未返回可显示的输出。'
        const reply = `${header}\n${output}`
        if (!truncated) return reply
        await session.send([
          reply,
          h.file(Buffer.from(result.output, 'utf8'), 'text/plain', { file: `raysec-nmap-sshrun-${result.target.replace(/[^a-z\d.-]/gi, '_')}.txt` }),
        ])
      } catch (error) {
        return `[-] Nmap ssh-run 执行失败：${(error as Error).message}`
      }
    })
}

export function registerNmap(ctx: Context, runner: NmapRunner, replyMaxChars: number) {
  register(ctx, runner, 'basic', 'basic', '扫描常用 TCP 端口并初步识别目标网络暴露面', replyMaxChars)
  register(ctx, runner, 'quick', 'quick', '使用快速端口列表初步确认目标开放服务情况', replyMaxChars)
  register(ctx, runner, 'version', 'version', '探测开放服务版本并辅助研判已知安全风险', replyMaxChars)
  register(ctx, runner, 'vuln', 'vuln', '运行漏洞检测脚本核查服务已知安全问题', replyMaxChars)
  register(ctx, runner, 'discover', 'discover', '通过主机发现探测确认目标网络设备存活状态', replyMaxChars)
  register(ctx, runner, 'safe', 'safe', '执行低风险信息收集与服务配置安全检查', replyMaxChars)
  register(ctx, runner, 'intrusive', 'intrusive', '执行可能改变目标状态的深入探测检查任务', replyMaxChars)
  register(ctx, runner, 'dos', 'dos', '执行可能消耗资源或造成服务中断的测试', replyMaxChars)
  register(ctx, runner, 'external', 'external', '借助第三方公开服务补充目标外部情报', replyMaxChars)
  register(ctx, runner, 'auth', 'auth', '检查认证机制匿名访问与凭据相关配置问题', replyMaxChars)
  register(ctx, runner, 'exploit', 'exploit', '针对已知漏洞执行可能利用验证的检测脚本', replyMaxChars)
  register(ctx, runner, 'malware', 'malware', '检测已知后门恶意软件与主机失陷迹象特征', replyMaxChars)
  register(ctx, runner, 'fuzzer', 'fuzzer', '向服务发送模糊测试数据发现异常崩溃', replyMaxChars)
  register(ctx, runner, 'default', 'default', '运行默认推荐脚本完成常用服务安全检查', replyMaxChars)
  registerSshRun(ctx, runner, replyMaxChars)
}
