# raysec 开发规范

## 输出规范

- 发送到 Koishi `session`、群聊、私聊或其它聊天适配器的实际回复禁止使用 Emoji。
- 项目产物、代码字符串、配置描述、README、开发文档和规范文件不得使用角色化语言或“喵”等句尾语气词。
- 聊天输出采用简洁的终端风格，可使用 `[+]`、`[*]`、`[!]`、`[-]` 等 ASCII 状态标记。
- Nmap 原始输出可以原样转发，但外层提示、错误信息和帮助文本必须保持无 Emoji。
- JSON 输出必须保持机器可解析，不添加装饰性 Emoji 字段。

## 允许使用 Emoji 的位置

- `src/config.ts` 中面向 Koishi WebUI 的配置分组、字段 `description` 和枚举说明可以使用 Emoji。
- TypeScript 代码注释、开发文档和 README 可以使用 Emoji，但不要把这些 Emoji 复制到聊天回复字符串中。

## 配置维护

- `Config` 接口与 `Schema.intersect` 中的分组和字段顺序必须保持一致。
- 配置分组使用 `// ===== emoji 文本 =====` 注释，并在 Schema 分组上使用对应的 `.description()`。
- API Key 等敏感配置使用 `role('secret')`，不得从聊天参数接收或写入日志。

## 构建与测试

- 本地构建优先使用 Koishi 根目录现有的 Yakumo 构建脚本，不在插件 `package.json` 中重复添加 `build` 或 `prepack` 脚本。
- 使用 npm 时在 Koishi 根目录执行 `npm run build raysec`。
- 使用 Yarn 时在 Koishi 根目录执行 `yarn build raysec`。
- GitHub Actions 独立检出插件仓库时没有外层 Koishi 工作区，可以在发布工作流中通过项目开发依赖直接运行 TypeScript 和 esbuild。
- 修改源码、构建配置或发布流程后，应运行测试、构建和 `npm pack --dry-run` 检查。

## 命令维护

- 根命令 `raysec` 只显示子指令总览，不接受查询目标或执行网络请求。
- 子命令使用点号命名，例如 `raysec.ip`、`raysec.cve`、`raysec.nmap.vuln`。
- 新增命令时必须检查命令名和 option 短别名，避免重复注册。
- 所有 `raysec.nmap.*` 指令必须经由 `NmapRunner` 的 `acceptNmapRisk` 检查；未确认时不得探测路径或启动 Nmap 进程。
