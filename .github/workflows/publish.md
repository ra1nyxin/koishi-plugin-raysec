# 📦 Raysec npm 自动发布说明

本项目通过 GitHub Actions 发布非 scoped 包 `koishi-plugin-raysec`，默认推荐使用 npm Trusted Publishing。工作流也支持存储在 GitHub Actions Secret 中的 `NPM_TOKEN` 作为兼容方案，但不发布到 GitHub Packages。

## 🔐 配置 npm Trusted Publisher

`koishi-plugin-raysec` 当前的 npm 维护者需要登录 npm 网站，进入该包的 Trusted Publisher 设置并添加 GitHub Actions 发布者。

![npm Trusted Publisher 与 Publishing access 设置页面](../../docs/images/ci/npm里面的githubci设置捏.png)

### 🧩 Trusted Publisher 字段

| 配置项 | 填写内容 |
|---|---|
| Provider | GitHub Actions |
| Organization or user | `ra1nyxin` |
| Repository | `koishi-plugin-raysec` |
| Workflow filename | `publish.yml` |
| Environment | 留空 |
| Allowed actions | 只勾选 `Allow npm publish` |

按截图从上到下完成以下设置：

1. `Publisher` 选择 `GitHub Actions`。
2. `Organization or user` 只填写 GitHub 用户名 `ra1nyxin`，不要填写仓库 URL。
3. `Repository` 只填写仓库名 `koishi-plugin-raysec`，不要填写 `ra1nyxin/` 前缀或 `.git` 后缀。
4. `Workflow filename` 填写 `publish.yml`。这里只接受文件名，不要填写 `.github/workflows/publish.yml` 完整路径。
5. `Environment name` 留空，因为当前工作流没有声明 GitHub Environment。如果以后给 `publish` job 增加 `environment`，这里必须同步填写完全相同的环境名。
6. `Allowed actions` 勾选 `Allow npm publish`，不要勾选 `Allow npm stage publish`；当前工作流执行的是正式 `npm publish`，没有使用 staged publishing。
7. 点击 `Set up connection` 保存 Trusted Publisher。保存后应返回包设置页，并能看到刚创建的 GitHub Actions 发布者。

### 🛡️ Publishing access 选项

截图下方的 `Publishing access` 控制 token 发布所需的额外认证，不会阻止已经正确配置的 OIDC Trusted Publisher：

- 只使用 Trusted Publishing，并确定不保留 `NPM_TOKEN` 备用方案时，选择 `Require two-factor authentication and disallow bypass 2fa tokens (recommended)`，安全性最高。
- 需要保留本文档下方的 `NPM_TOKEN` 备用方案时，选择 `Require two-factor authentication or a granular access token with bypass 2fa enabled`。对应的 granular token 必须启用 bypass 2FA，否则 CI 无法完成无人值守发布。

修改 `Publishing access` 后还要点击页面下方的 `Update Package Settings`。它与上方的 `Set up connection` 是两个独立按钮，必须分别保存。

配置完成后，GitHub Actions 将通过 OIDC 获取一次性发布凭据。仓库不需要创建 `NPM_TOKEN` Secret，也不要把 npm Token 写入代码、日志或工作流。

## 🔑 备选：使用 npm Token 发布

如果 npm Trusted Publishing 暂时不可用，也可以由 `ra1nyxin` 创建仅用于 CI 发布的 npm Granular Access Token，并将其保存为上游仓库的 GitHub Actions Secret `NPM_TOKEN`。长期 token 存在泄露、过期和轮换成本，因此此方案只作为备选，条件允许时仍应优先使用 Trusted Publishing。

### 👤 由 ra1nyxin 创建 token

1. `ra1nyxin` 登录 npm 网站，在 Access Tokens 页面创建 Granular Access Token。
2. token 只授予 `koishi-plugin-raysec` 所需的读取和发布权限，不授予其他包或组织权限。
3. 有效期选择满足维护需求的最短期限；如果 npm 要求 CI 发布绕过交互式 2FA，应只为这个最小权限 token 启用对应选项。
4. token 只会在创建时完整显示一次，不要写入 Issue、PR、提交、普通聊天消息或本文档。

最安全的方式是由 `ra1nyxin` 自己在已登录 GitHub CLI 的可信设备上执行：

```bash
gh secret set NPM_TOKEN --repo ra1nyxin/koishi-plugin-raysec
```

命令提示输入 secret 时再粘贴 token，输入内容不会回显。不要使用 `--body "实际 token"`，否则 token 可能进入终端历史。

如果必须由协作者代为设置，应通过双方认可的端到端加密一次性渠道交接 token。协作者随后执行同一条 `gh secret set` 命令，并在设置完成后立即删除临时副本和聊天记录；不要要求 `ra1nyxin` 提供 npm 密码或 2FA 验证码。

使用以下命令只能确认 Secret 名称已经存在，GitHub 不会返回 secret 的值：

```bash
gh secret list --repo ra1nyxin/koishi-plugin-raysec
```

工作流检测到 `NPM_TOKEN` 后会使用 token 发布；未检测到时会继续使用 Trusted Publishing。token 到期、撤销或疑似泄露时，应由 `ra1nyxin` 在 npm 立即撤销旧 token，创建新 token 后重新运行 `gh secret set` 完成轮换。

## 🤝 与 ra1nyxin 的协作流程

`ra1nyxin` 同时是上游 GitHub 仓库创建者和 npm 包当前唯一维护者。GitHub 仓库协作者可以维护代码与工作流，但只有 npm 包维护者能够完成首次 Trusted Publisher 绑定以及处理 npm 侧的权限问题。

### 1️⃣ 首次接入工作流

1. 协作者通过 PR 将 `publish.yml`、独立构建配置和本文档合并到上游 `master`。
2. 首次合并不要在 HEAD 提交消息中加入发布关键词，避免 Trusted Publisher 尚未配置时误触发失败的发布。
3. 合并完成后，协作者把上游仓库地址、工作流文件名和本文档链接发送给 `ra1nyxin`。
4. `ra1nyxin` 优先按上一节表格在 npm 网站为 `koishi-plugin-raysec` 添加 Trusted Publisher；暂时无法使用时，可按备选章节配置 `NPM_TOKEN`。
5. 使用 Trusted Publishing 时，`ra1nyxin` 只需回复配置已经完成，不需要发送 npm 密码、2FA 验证码或任何 Token。

可以直接向 `ra1nyxin` 发送以下确认信息：

```text
Raysec 的 publish.yml 已合并到上游 master。
请在 npm 的 koishi-plugin-raysec 包设置中添加 GitHub Actions Trusted Publisher：
Owner: ra1nyxin
Repository: koishi-plugin-raysec
Workflow filename: publish.yml
Environment: 留空
Allowed actions: 只勾选 Allow npm publish
完成后请回复确认，不需要提供 npm Token、密码或 2FA 验证码。
```

### 2️⃣ 每次发布前确认

1. 协作者与 `ra1nyxin` 确认准备发布的版本号、变更范围和是否允许当前版本更新 npm 的 `latest` 标签。
2. 协作者确认目标版本尚未出现在 npm，并完成本地测试、构建和打包检查。
3. 版本变更通过 PR 合并时，必须确保最终进入 `master` 的 HEAD 提交消息包含 `[publish-npm]` 或 `[publishnpm]`。
4. 如果采用 squash merge，可把关键词放在 PR 标题或最终 squash 提交消息中；如果采用 rebase merge，应把关键词放在最后一个提交中。
5. 不确定最终提交消息时，先正常合并，再由有上游写权限的维护者创建一个只用于触发发布的关键词提交。

### 3️⃣ 发布后的交接

1. 触发者把 GitHub Actions 运行链接和 npm 新版本链接发送给 `ra1nyxin`。
2. 双方共同确认版本号、`latest` 标签、README、包文件和 provenance 信息正确。
3. GitHub Actions 测试或构建失败由代码协作者修复；Trusted Publisher、npm 包权限或标签异常由 `ra1nyxin` 登录 npm 处理。
4. 发布部分完成后不要复用相同版本号，应修复问题并发布新的补丁版本或预发布版本。

### 👥 可选：添加 npm 共同维护者

如果需要让协作者 `vincentzyu` 出现在 npm 包页面的 Maintainers/Collaborators 区域，并共同维护和发布该包，可以由 `ra1nyxin` 在自己的已登录环境执行：

```bash
npm owner add vincentzyu koishi-plugin-raysec
```

添加后使用以下命令确认维护者列表：

```bash
npm owner ls koishi-plugin-raysec
```

这项操作会授予 `vincentzyu` 实际的 npm 包发布和管理权限，不是单纯的头像展示设置。只有双方确认需要共同维护时才应执行，不需要为 Trusted Publishing 专门添加共同维护者。

如果后续需要撤销权限，由现有包维护者执行：

```bash
npm owner rm vincentzyu koishi-plugin-raysec
```

npm 页面显示的头像来自对应 npm 账号资料；如果出现默认头像，应检查 `vincentzyu` 的 npm Profile 以及关联邮箱的 Gravatar 设置。

## 🚀 发布新版本

发布前先更新 `package.json` 中的版本号。CI 不会自动修改版本，npm 也不允许覆盖已经发布的相同版本。

```bash
# 🧪 在 Koishi 根目录完成本地检查
npm install
npm test --workspace koishi-plugin-raysec
npm run build raysec

# 📦 进入插件目录检查发布包内容
cd external/raysec
npm pack --dry-run --workspaces=false

# 🚀 提交版本变更，关键词可以位于提交消息任意位置
git add -A
git commit -m "release: 发布新版本 [publish-npm]"
git push origin master
```

带关键词的提交进入上游 `master` 后，工作流会再次安装依赖、运行测试、构建并检查包内容，全部成功后发布到 npmjs.org。

## 🏷️ 发布关键词

以下关键词均可触发发布，匹配不区分大小写：

```text
[publish-npm]
[publishnpm]
[PUBLISH-NPM]
```

工作流只检查本次 push 的 HEAD 提交消息。普通提交、其他分支以及 fork 仓库的推送不会发布。

## 🧪 发布前检查

发布包必须至少包含以下文件：

```text
lib/index.js
lib/index.d.ts
package.json
readme.md
```

本地开发使用 Koishi 根目录的 `npm run build raysec` 构建插件。GitHub Actions 没有外层 Koishi 工作区，因此发布工作流会使用项目开发依赖直接运行 TypeScript 和 esbuild，生成 `lib` 后再检查和发布。测试或构建失败时，发布会立即停止。

## 🔍 查看发布结果

1. 在 GitHub 仓库的 Actions 页面打开 `Publish npm package` 工作流。
2. 确认测试、包内容检查和发布步骤全部成功。
3. 打开 npm 上的 `koishi-plugin-raysec` 页面确认版本号和 `latest` 标签。
4. 检查 npm 版本页面是否显示 GitHub Actions provenance 信息。

## ⚠️ 安全与注意事项

- 所有版本，包括 `alpha`、`beta` 和 `rc`，都会使用 `latest` 标签发布。
- 任何能够让提交进入上游 `master` 的协作者都能通过关键词触发发布，应启用分支保护和 PR 审核。
- 不要在 GitHub Secrets 中添加无必要的长期 npm Token；使用 token 方案时必须限制包权限、设置有效期并安排轮换。
- 不要尝试重复发布已有版本，也不要在发布后重写同一版本的源码。
- Trusted Publisher 会校验仓库、工作流文件和 GitHub 身份，修改工作流文件名后必须同步更新 npm 设置。

## 🛠️ 常见问题

### 🚫 工作流没有触发

确认提交已进入上游 `master`，并检查 HEAD 提交消息是否包含完整的方括号关键词。

### 🔑 npm 拒绝 OIDC 发布

确认 npm Trusted Publisher 中的 Owner、Repository 和 Workflow filename 与上表完全一致，并确认发布任务拥有 `id-token: write` 权限。

### 🔒 npm Token 发布失败

确认上游仓库存在名为 `NPM_TOKEN` 的 Actions Secret，并检查 token 是否过期、是否已被撤销，以及是否具有 `koishi-plugin-raysec` 的发布权限。不要在日志中打印 token；需要更换时直接使用 `gh secret set NPM_TOKEN --repo ra1nyxin/koishi-plugin-raysec` 覆盖旧值。

### ♻️ npm 提示版本已存在

修改 `package.json` 为一个尚未发布的新版本，重新提交后再使用发布关键词。

### 🧱 测试或构建失败

先在 Koishi 根目录执行 `npm install`、`npm test --workspace koishi-plugin-raysec` 和 `npm run build raysec`，修复错误后再触发发布。
