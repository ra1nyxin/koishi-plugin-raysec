import { Schema } from 'koishi'

export interface Config {
  // ===== 🔐 情报数据源 =====
  virustotalKey?: string
  nvdKey?: string
  enableOsv: boolean
  enableCisaKev: boolean
  enableUrlAnalyze: boolean
  cisaKevUrl: string

  // ===== 🌐 网络请求 =====
  requestTimeout: number
  requestRetries: number
  proxy?: string

  // ===== 💾 缓存与日志 =====
  cacheTtlMinutes: number
  logLevel: 'off' | 'error' | 'debug'

  // ===== 🛰️ Nmap 扫描 =====
  acceptNmapRisk: boolean
  enableNmap: boolean
  nmapPath: string
  nmapDefaultPaths: string[]
  nmapTimeout: number
  nmapReplyMaxChars: number
}

export const Config: Schema<Config> = Schema.intersect([
  // ===== 🔐 情报数据源 =====
  Schema.object({
    virustotalKey: Schema.string()
      .role('secret')
      .description('🔑 VirusTotal API Key（可选；用于 IP、域名、URL 和文件哈希情报）'),
    nvdKey: Schema.string()
      .role('secret')
      .description('🧾 NVD API Key（可选；填写后可获得更高请求配额）'),
    enableOsv: Schema.boolean()
      .default(true)
      .description('📦 是否启用 OSV 漏洞查询（无需 API Key）'),
    enableCisaKev: Schema.boolean()
      .default(true)
      .description('🚨 是否启用 CISA KEV 已知利用漏洞目录查询'),
    enableUrlAnalyze: Schema.boolean()
      .default(false)
      .description('🧪 是否允许提交 VirusTotal URL 分析任务（会产生上游 API 请求）'),
    cisaKevUrl: Schema.string()
      .default('https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json')
      .description('📚 CISA KEV JSON 数据地址（可替换为镜像）'),
  }).description('🔐 情报数据源配置 ⚙️'),

  // ===== 🌐 网络请求 =====
  Schema.object({
    requestTimeout: Schema.number()
      .default(15000)
      .min(1000)
      .max(60000)
      .step(1000)
      .description('⏱️ 外部情报 API 请求超时时间（毫秒）'),
    requestRetries: Schema.number()
      .default(2)
      .min(0)
      .max(5)
      .step(1)
      .description('🔁 外部情报 API 遇到限流、超时或服务错误后的重试次数'),
    proxy: Schema.string()
      .description('🌐 可选 HTTP/SOCKS 代理地址（留空则使用系统网络环境）'),
  }).description('🌐 网络请求配置 ⚙️'),

  // ===== 💾 缓存与日志 =====
  Schema.object({
    cacheTtlMinutes: Schema.number()
      .default(10)
      .min(0)
      .max(1440)
      .step(1)
      .description('💾 情报结果内存缓存时间（分钟；0 表示关闭缓存）'),
    logLevel: Schema.union([
      Schema.const('off').description('🚫 关闭插件详细日志'),
      Schema.const('error').description('⚠️ 仅记录错误（默认）'),
      Schema.const('debug').description('🔍 输出调试信息'),
    ])
      .role('radio')
      .default('error')
      .description('📝 插件日志级别'),
  }).description('💾 缓存与日志配置 ⚙️'),

  // ===== 🛰️ Nmap 扫描 =====
  Schema.object({
    acceptNmapRisk: Schema.boolean()
      .default(false)
      .description('⚠️ 我已确认：启用后可执行全部 Nmap 扫描与 NSE 脚本分类；机器人不会进行目标授权校验、安全提醒或二次确认，所有操作风险、责任和后果由部署者及操作者自行承担'),
    enableNmap: Schema.boolean()
      .default(true)
      .description('🛰️ 是否启用当前部署 Linux 或 Windows 机器上的 Nmap 指令'),
    nmapPath: Schema.string()
      .default('')
      .description('🧭 自定义 Nmap 命令、可执行文件或目录（留空则按默认候选路径查找）'),
    nmapDefaultPaths: Schema.array(String)
      .role('table')
      .default([
        'nmap',
        '%USERPROFILE%\\scoop\\shims\\nmap.exe',
        '%USERPROFILE%\\scoop\\apps\\nmap\\current\\nmap.exe',
        '%SCOOP%\\shims\\nmap.exe',
        '%SCOOP%\\apps\\nmap\\current\\nmap.exe',
        '%ProgramFiles%\\Nmap\\nmap.exe',
        '%ProgramFiles(x86)%\\Nmap\\nmap.exe',
        '%ProgramW6432%\\Nmap\\nmap.exe',
        '%ProgramData%\\chocolatey\\bin\\nmap.exe',
        '/usr/bin/nmap',
        '/usr/local/bin/nmap',
      ])
      .description('📂 Nmap 候选路径；支持 Linux、Scoop、MSI 安装目录、Chocolatey 和自定义路径'),
    nmapTimeout: Schema.number()
      .default(1800000)
      .min(5000)
      .max(1800000)
      .step(5000)
      .description('⏳ Nmap 单次扫描超时时间（毫秒，默认及最大为 30 分钟）'),
    nmapReplyMaxChars: Schema.number()
      .default(3700)
      .min(1000)
      .max(3700)
      .step(100)
      .description('📏 Discord Nmap 结果正文最大字符数（最大 3700；超出时附带完整结果文件）'),
  }).description('🛰️ Nmap 扫描配置 ⚙️'),
])
