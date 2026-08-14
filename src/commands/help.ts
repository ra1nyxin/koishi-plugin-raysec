import type { Context } from 'koishi'

function renderHelp() {
  return [
    'raysec.ip [IP 地址] 聚合多源情报查询 IP 信誉与威胁检测记录',
    'raysec.domain [域名] 查询域名信誉解析关联检测与安全风险记录',
    'raysec.hash [哈希] 查询文件哈希检测统计与已知恶意样本信息',
    'raysec.url [URL] 查询 URL 信誉检测并可提交上游分析任务',
    'raysec.cve [CVE 编号] 汇总 CVE 评分影响范围及已利用漏洞标记',
    'raysec.osv [生态] [软件包] [版本] 按生态与版本查询软件包已公开安全漏洞',
    'raysec.nmap.basic [目标] 扫描常用 TCP 端口并初步识别目标网络暴露面',
    '> nmap -T4 -Pn 目标',
    'raysec.nmap.quick [目标] 使用快速端口列表初步确认目标开放服务情况',
    '> nmap -T4 -Pn -F 目标',
    'raysec.nmap.version [目标] 探测开放服务版本并辅助研判已知安全风险',
    '> nmap -T4 -Pn -sV 目标',
    'raysec.nmap.vuln [目标] 运行漏洞检测脚本核查服务已知安全问题',
    '> nmap -T4 -Pn -sV --script vuln 目标',
    'raysec.nmap.discover [目标] 通过主机发现探测确认目标网络设备存活状态',
    '> nmap -T4 -sn -PE 目标',
    'raysec.nmap.safe [目标] 执行低风险信息收集与服务配置安全检查',
    '> nmap -T4 -Pn -sV --script safe 目标',
    'raysec.nmap.intrusive [目标] 执行可能改变目标状态的深入探测检查任务',
    '> nmap -T4 -Pn -sV --script intrusive 目标',
    'raysec.nmap.dos [目标] 执行可能消耗资源或造成服务中断的测试',
    '> nmap -T4 -Pn -sV --script dos 目标',
    'raysec.nmap.external [目标] 借助第三方公开服务补充目标外部情报',
    '> nmap -T4 -Pn -sV --script external 目标',
    'raysec.nmap.auth [目标] 检查认证机制匿名访问与凭据相关配置问题',
    '> nmap -T4 -Pn -sV --script auth 目标',
    'raysec.nmap.exploit [目标] 针对已知漏洞执行可能利用验证的检测脚本',
    '> nmap -T4 -Pn -sV --script exploit 目标',
    'raysec.nmap.malware [目标] 检测已知后门恶意软件与主机失陷迹象特征',
    '> nmap -T4 -Pn -sV --script malware 目标',
    'raysec.nmap.fuzzer [目标] 向服务发送模糊测试数据发现异常崩溃',
    '> nmap -T4 -Pn -sV --script fuzzer 目标',
    'raysec.nmap.default [目标] 运行默认推荐脚本完成常用服务安全检查',
    '> nmap -T4 -Pn -sV --script default 目标',
    'raysec.nmap.sshrun [地址:端口] [账户:密码] [命令] 通过 SSH 凭据执行远程命令',
    '> nmap -sV -p 端口 --script=ssh-run --script-args="ssh-run.username=账户,ssh-run.password=密码,ssh-run.cmd=命令" 地址',
    'raysec.help 显示本指令总览',
  ].join('\n')
}

export function registerHelp(ctx: Context) {
  const root = ctx.command('raysec', '显示 raysec 指令总览')
  // The help plugin adds -h synchronously during command registration.
  root.removeOption('help')
  root.action(renderHelp)
  ctx.command('raysec.help', '显示 raysec 指令总览').action(renderHelp)
}
