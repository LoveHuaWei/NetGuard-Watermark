# 可视化安装器共享路径校验设计补充

- 日期：2026-11-20
- 原因：批处理参数与路径校验连续三轮修复后仍发现 8.3 别名、reparse 名称比较和工具失败边界。停止继续叠加 cmd 文本规则，改为 GUI 与 install.cmd 共用的 C# 安全核心。

## 1. 架构调整

`NetGuardSetup.exe` 同时提供 GUI 和 `--validate-dest` 无界面校验入口。install.cmd 只负责收集目的地并调用该校验入口，不再自行实现 Vault/Staging 文本别名、reparse 或 SUBST 检测。

校验输入通过 `NG_INSTALL_DEST`、`NG_VAULT`、`NG_STAG` 环境变量传入，避免把路径重新拼进 shell 命令。显式 `/dest` 优先；空 `/dest` 拒绝。无目的地时保留现有默认目录流程。提升后的 GUI 实例继续负责注入目的地，管理员只提权一次。

## 2. 统一校验规则

共享 C# 核心同时用于 GUI 预检、install.cmd 和测试：

- 仅本地盘符绝对目录；拒绝相对、UNC、根目录、设备路径、空值和换行。
- 保留空格、括号和中英文；按既有文档拒绝 `" ' ` & < > | % ! ^` 等 shell/PowerShell 元字符。
- 显式拒绝 `..` 遍历、组件末尾点/空格、重复分隔符及 8.3 风格别名输入，防止仅靠文本不同绕过。
- 使用 `Path.GetFullPath` 与 `GetLongPathName` 规范化可解析的现存前缀，比较目的地与 Vault/Staging 的相等、包含和祖先关系。短名只用于规范化，不作为安装目录。
- 对每个现存路径组件检查 `FileAttributes.ReparsePoint`，覆盖 junction、symlink 和云占位重解析点；不存在尾部回退最近现存祖先。检查目的地与两个证据根。
- 使用 `QueryDosDevice` 识别 SUBST 盘符，分别检查目的地、Vault 和 Staging 的盘符，不依赖 subst/findstr 可执行文件或 PATH。
- 任一校验工具/规范化/读取异常均失败关闭，不能变成“检测不到就接受”。

## 3. 兼容与安全边界

- 证据目录不变：管理员 `%ALLUSERSPROFILE%\NetGuard\Vault`，用户 `%LOCALAPPDATA%\NetGuard\Evidence\Staging`。不得因新入口改变 ACL 或迁移顺序。
- install.cmd 保持 ANSI/GBK，新增内容仅 ASCII；不把复杂校验逻辑继续放在批处理中。
- 直接 `/dest` 中的 `^` 仍可能在到达脚本前被外层 cmd 删除，不能声称可检测；GUI/env 通道拒绝该字符。
- 已存在的早期 `echo %*` 调用者上下文限制单独记录，不借本次核心声称修复。
- 真实 XP/Win7、UAC、完整安装/迁移均为 `not_run`，不把辅助入口测试冒充完整安装验收。

## 4. 验证

- 独立 .NET 3.5 测试覆盖普通目录、空格/括号/中文、相对/UNC/根/设备/空值、全部元字符、`..`、末尾点/空格、8.3、junction、SUBST、证据根别名和工具异常。
- 测试只创建独立临时目录、链接和映射并清理，不访问真实 Vault、日志、服务或注册表。
- install.cmd 静态契约确认校验在日志/管理员检测前调用，随后才运行隔离接收端测试。
- GUI 与批处理必须调用同一核心，禁止再维护第二套字符串比较实现。
