import { Schema } from 'koishi'

export interface Config {
  // ===== 💬 消息回复 =====
  enableQuote: boolean
  enableMarkdown: boolean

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
  proxyMode: 'config' | 'environment' | 'none'
  proxyUrl?: string

  // ===== 💾 缓存与日志 =====
  cacheTtlMinutes: number
  logLevel: 'off' | 'error' | 'debug'

  // ===== 🛰️ Nmap 扫描 =====
  acceptNmapRisk: boolean
  redactNmapCredentials: boolean
  nmapPath: string
  nmapDefaultPaths: string[]
  nmapTimeout: number
  nmapReplyMaxChars: number

  // ===== 📡 Masscan 扫描 =====
  acceptMasscanRisk: boolean
  masscanPath: string
  masscanDefaultPaths: string[]
  masscanTimeout: number
}

export const Config: Schema<Config> = Schema.intersect([
  // ===== 💬 消息回复 =====
  Schema.object({
    enableQuote: Schema.boolean()
      .default(true)
      .description('💬 Bot 发送指令回复时，是否引用触发指令的消息'),
    enableMarkdown: Schema.boolean()
      .default(true)
      .description('📝 是否使用 Markdown 优化全部回复（开启时 JSON 使用代码块，关闭时输出裸 JSON）'),
  }).description('💬 消息回复配置 ⚙️'),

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
    proxyMode: Schema.union([
      Schema.const('config').description('🔧 [config] 使用插件 proxyUrl 配置的代理'),
      Schema.const('environment').description('🌐 [environment] 使用 HTTP_PROXY、HTTPS_PROXY 和 NO_PROXY 等环境变量'),
      Schema.const('none').description('🚫 [none] 不使用任何代理'),
    ])
      .role('radio')
      .default('none')
      .description('🧭 外部情报 API 的代理使用方式'),
    proxyUrl: Schema.string()
      .description('🌐 插件代理地址（仅在 proxyMode 选择 config 时使用，支持 HTTP、HTTPS 和 SOCKS 代理）'),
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
      Schema.const('off').description('🚫 [off] 关闭插件详细日志'),
      Schema.const('error').description('⚠️ [error] 仅记录错误（默认）'),
      Schema.const('debug').description('🔍 [debug] 输出调试信息'),
    ])
      .role('radio')
      .default('error')
      .description('📝 插件日志级别'),
  }).description('💾 缓存与日志配置 ⚙️'),

  // ===== 🛰️ Nmap 扫描 =====
  Schema.object({
    acceptNmapRisk: Schema.boolean()
      .default(false)
      .description('⚠️ 默认关闭；关闭时仅注册无扫描能力的 raysec.nmap 状态入口，不注册任何 Nmap 扫描子指令。开启代表部署者已确认并接受：机器人不进行目标授权校验、安全提醒或二次确认，并将注册全部 Nmap 扫描与 NSE 脚本分类指令；所有操作风险、责任和后果由部署者及操作者自行承担'),
    redactNmapCredentials: Schema.boolean()
      .default(true)
      .description('🔒 是否在 Nmap ssh-run 回复和错误中隐藏 SSH 密码（强烈建议保持开启；关闭可能导致密码泄露到群聊或私聊）'),
    nmapPath: Schema.string()
      .default('')
      .description('🧭 自定义 Nmap 命令、可执行文件或目录（留空则按默认候选路径查找）'),
    nmapDefaultPaths: Schema.array(String)
      .role('table')
      .default([
        // 🐧 Linux、BSD、Android Termux 与通用 PATH
        'nmap',
        'nmap.exe',
        '/bin/nmap',
        '/usr/bin/nmap',
        '/usr/sbin/nmap',
        '/usr/local/bin/nmap',
        '/usr/local/sbin/nmap',
        '/home/linuxbrew/.linuxbrew/bin/nmap',
        '/data/data/com.termux/files/usr/bin/nmap',
        '/snap/bin/nmap',
        '/run/current-system/sw/bin/nmap',
        '/nix/var/nix/profiles/default/bin/nmap',
        '%HOME%/.nix-profile/bin/nmap',
        // 🍎 macOS
        '/opt/homebrew/bin/nmap',
        '/opt/homebrew/opt/nmap/bin/nmap',
        '/opt/local/bin/nmap',
        '/usr/local/opt/nmap/bin/nmap',
        '/Applications/Nmap.app/Contents/Resources/nmap',
        // 🪟 Windows
        '%USERPROFILE%\\scoop\\shims\\nmap.exe',
        '%USERPROFILE%\\scoop\\apps\\nmap\\current\\nmap.exe',
        '%USERPROFILE%\\.nix-profile\\bin\\nmap.exe',
        '%USERPROFILE%\\bin\\nmap.exe',
        '%SCOOP%\\shims\\nmap.exe',
        '%SCOOP%\\apps\\nmap\\current\\nmap.exe',
        'D:\\scoop\\shims\\nmap.exe',
        'D:\\scoop\\apps\\nmap\\current\\nmap.exe',
        'D:\\SSoftwareFiles\\scoop\\shims\\nmap.exe',
        'D:\\SSoftwareFiles\\scoop\\apps\\nmap\\current\\nmap.exe',
        '%ProgramFiles%\\Nmap\\nmap.exe',
        '%ProgramFiles(x86)%\\Nmap\\nmap.exe',
        '%ProgramW6432%\\Nmap\\nmap.exe',
        'D:\\Program Files\\Nmap\\nmap.exe',
        'D:\\Program Files (x86)\\Nmap\\nmap.exe',
        '%LOCALAPPDATA%\\Programs\\Nmap\\nmap.exe',
        '%LOCALAPPDATA%\\Nmap\\nmap.exe',
        '%ChocolateyInstall%\\bin\\nmap.exe',
        '%ProgramData%\\chocolatey\\bin\\nmap.exe',
      ])
      .description('📂 按顺序尝试的 Nmap 候选路径；支持 Linux、macOS、Windows 和自定义路径，清空后不再自动补充'),
    nmapTimeout: Schema.number()
      .default(3600000)
      .min(5000)
      .max(3600000)
      .step(5000)
      .description('⏳ Nmap 单次扫描超时时间（毫秒，默认及最大为 60 分钟）'),
    nmapReplyMaxChars: Schema.number()
      .default(3700)
      .min(1000)
      .max(3700)
      .step(100)
      .description('📏 Discord Nmap 结果正文最大字符数（最大 3700；超出时附带完整结果文件）'),
  }).description('🛰️ Nmap 扫描配置 ⚙️'),
  // ===== 📡 Masscan 扫描 =====
  Schema.object({
    acceptMasscanRisk: Schema.boolean()
      .default(false)
      .description('⚠️ 默认关闭；关闭时仅注册无扫描能力的 raysec.masscan 状态入口，不注册任何 Masscan 扫描子指令。开启代表部署者已确认并接受：高速端口扫描可能对目标网络造成明显负载，机器人不进行目标授权校验、安全提醒或二次确认；所有操作风险、责任和后果由部署者及操作者自行承担'),
    masscanPath: Schema.string()
      .default('')
      .description('🧭 自定义 Masscan 命令、可执行文件或目录（留空则按默认候选路径查找）'),
    masscanDefaultPaths: Schema.array(String)
      .role('table')
      .default([
        'masscan',
        'masscan.exe',
        '/bin/masscan',
        '/usr/bin/masscan',
        '/usr/sbin/masscan',
        '/usr/local/bin/masscan',
        '/usr/local/sbin/masscan',
        '/home/linuxbrew/.linuxbrew/bin/masscan',
        '/data/data/com.termux/files/usr/bin/masscan',
        '/snap/bin/masscan',
        '/run/current-system/sw/bin/masscan',
        '/nix/var/nix/profiles/default/bin/masscan',
        '%HOME%/.nix-profile/bin/masscan',
        '/opt/homebrew/bin/masscan',
        '/opt/homebrew/opt/masscan/bin/masscan',
        '/opt/local/bin/masscan',
        '/usr/local/opt/masscan/bin/masscan',
        '%USERPROFILE%\\scoop\\shims\\masscan.exe',
        '%USERPROFILE%\\scoop\\apps\\masscan\\current\\masscan.exe',
        '%USERPROFILE%\\.nix-profile\\bin\\masscan.exe',
        '%USERPROFILE%\\bin\\masscan.exe',
        '%USERPROFILE%\\masscan\\masscan.exe',
        '%SCOOP%\\shims\\masscan.exe',
        '%SCOOP%\\apps\\masscan\\current\\masscan.exe',
        'D:\\scoop\\shims\\masscan.exe',
        'D:\\scoop\\apps\\masscan\\current\\masscan.exe',
        'D:\\SSoftwareFiles\\scoop\\shims\\masscan.exe',
        'D:\\SSoftwareFiles\\scoop\\apps\\masscan\\current\\masscan.exe',
        '%ProgramFiles%\\Masscan\\masscan.exe',
        '%ProgramFiles(x86)%\\Masscan\\masscan.exe',
        '%ProgramW6432%\\Masscan\\masscan.exe',
        'D:\\Program Files\\Masscan\\masscan.exe',
        'D:\\Program Files (x86)\\Masscan\\masscan.exe',
        '%LOCALAPPDATA%\\Programs\\Masscan\\masscan.exe',
        '%LOCALAPPDATA%\\Masscan\\masscan.exe',
        '%ChocolateyInstall%\\bin\\masscan.exe',
        '%ProgramData%\\chocolatey\\bin\\masscan.exe',
      ])
      .description('📂 按顺序尝试的 Masscan 候选路径；支持 Linux、Termux、Snap、Nix、macOS、Homebrew、MacPorts、Scoop、Chocolatey 和自定义路径，清空后不再自动补充'),
    masscanTimeout: Schema.number()
      .default(3600000)
      .min(5000)
      .max(3600000)
      .step(5000)
      .description('⏳ Masscan 单次扫描超时时间（毫秒，默认及最大为 60 分钟）'),
  }).description('📡 Masscan 扫描配置 ⚙️'),
])
