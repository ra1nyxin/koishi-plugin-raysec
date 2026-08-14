# koishi-plugin-raysec

[![npm](https://img.shields.io/npm/v/koishi-plugin-raysec?style=flat-square)](https://www.npmjs.com/package/koishi-plugin-raysec)

raysec 是一个支持 Linux 和 Windows 的 Koishi 安全情报和 Nmap 扫描插件。Nmap 指令由当前部署机器上的可配置执行器运行，后续可替换为远程扫描执行器。

## 当前指令

```text
raysec
raysec.ip <address>
raysec.domain <domain>
raysec.url <url> [--analyze]
raysec.hash <hash>
raysec.cve <CVE-ID>
raysec.osv <ecosystem> <package> [version]
raysec.help
```

插件通过子指令请求对应数据源，单个数据源失败不会影响其它结果，并会明确显示失败来源。外部 API 支持超时、429/5xx 退避重试，以及 HTTP、HTTPS、SOCKS 代理。

## 配置

在 Koishi 配置中填写 `virustotalKey`（可选）和 `nvdKey`（可选），API 密钥不会从聊天消息读取。OSV 默认启用，不需要密钥。

## Nmap 指令（Linux / Windows）

```text
raysec.nmap.basic <target>
raysec.nmap.quick <target>
raysec.nmap.version <target>
raysec.nmap.vuln <target>
raysec.nmap.discover <target>
raysec.nmap.safe <target>
raysec.nmap.intrusive <target>
raysec.nmap.dos <target>
raysec.nmap.external <target>
raysec.nmap.auth <target>
raysec.nmap.exploit <target>
raysec.nmap.malware <target>
raysec.nmap.fuzzer <target>
raysec.nmap.default <target>
raysec.nmap.sshrun <address:port> <username:password> <command>
```

所有 Nmap 指令都必须先在插件配置勾选 `acceptNmapRisk` 才能执行。勾选代表部署者确认：机器人不进行目标授权校验、安全提醒或二次确认，扫描风险、责任和后果由部署者及操作者自行承担。

默认端口扫描使用 `-T4 -Pn`；`vuln` 使用 `-sV --script vuln`，`discover` 使用 `-T4 -sn -PE`。`safe`、`intrusive`、`dos`、`external`、`auth`、`exploit`、`malware`、`fuzzer`、`default` 分类统一使用 `-T4 -Pn -sV --script <category>`。目标 URL 会自动提取 hostname。插件通过参数数组调用 Nmap，不经过 shell。

`raysec.nmap.sshrun 11.22.33.44:1234 user:password ls -lah` 使用 `-sV -p 1234 --script=ssh-run` 调用 Nmap NSE，通过 SSH 在目标服务上执行指定命令。账户、密码和命令会作为脚本参数传递，不经过本机 shell。

Nmap 路径配置：`nmapPath` 填写自定义命令、可执行文件或目录；即使自定义路径无效，插件也会继续查找其它候选路径。默认会检查 `nmap`、Linux 的 `/usr/bin/nmap` 与 `/usr/local/bin/nmap`，以及 Windows 的 Scoop shims / current、标准 MSI 安装目录（Program Files、Program Files (x86)、ProgramW6432）和 Chocolatey 路径。Windows 路径中的 `%USERPROFILE%`、`%SCOOP%`、`%ProgramFiles%` 等环境变量会在运行时展开。

`nmapTimeout` 默认和最大均为 30 分钟。命令启动时会先发送预计耗时提示；`nmapReplyMaxChars` 最大为 3700，以适配 Discord 的单条消息限制。结果超出此上限时，正文会截断并同时附带完整的 `.txt` 扫描结果文件。

安装依赖并构建：

```bash
cd ~/koishi/koishi-app
npm install
npm run build
```
