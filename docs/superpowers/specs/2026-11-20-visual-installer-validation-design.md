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

## 5. 第一轮修复补充（2026-11-20）

评审发现同卷第二盘符绕过、合法用户名被拒、保留 DOS 设备名缺失与 Task 2 出处不明四项问题，本轮在共享核心内修复：

- 卷身份比较：`CheckDrive` 为三个路径各保留 QueryDosDevice 解析出的 `\Device\HarddiskVolumeN` 目标集合；`CheckOverlap` 先判集合是否相交，相交时按盘符之后的路径（大小写不敏感）比较相等/包含/祖先。第二个盘符经 `DefineDosDevice`（`DDD_RAW_TARGET_PATH`）直接映射到同一卷时不再因盘符文本不同而放过真实 Vault/Staging 位置。`\??\` SUBST 拒绝保持在前；设备目标后缀必须全为数字（子目录设备目标仍拒绝）；不同卷不可能互相包含。测试用 `DefineDosDeviceW` 把空闲盘符映射到 `%TEMP%` 卷的裸设备目标实测同卷别名等值/内含/祖先与不重叠接受共 5 例，finally 中移除定义。
- 证据根元字符：shell/PowerShell 元字符扫描仅用于用户选择的目的地；NG_VAULT/NG_STAG 为系统派生值、经环境变量传入且从不拼入命令行，只保留控制字符、路径形状、reparse、SUBST、盘符与重叠检查，撇号/反引号等正常用户名字符被接受。目的地通道的元字符拒绝不变。
- 保留 DOS 设备名：组件基名（首个点之前，忽略大小写，含扩展名形式与基名尾部点/空格）为 NUL/CON/PRN/AUX/COM1-9/LPT1-9 时文本拒绝，适用于三个输入，且发生在任何文件系统访问之前；不依赖 `GetFileAttributesW` 或 `GetFullPath` 对设备路径的任何行为（`Path.GetFullPath("C:\Dest\NUL")` 在 .NET 3.5 会归一化为 `\\.\NUL`，该行为不可作为拒绝依据）。
- 明确不支持：网络映射证据根与非硬盘卷目的地在本交付刻意不支持，直接拒绝（11），不静默接受；`COM10`、`console` 等前缀相似名不受影响。
- Task 2 契约（出处必须显式）：install.cmd 必须在调用 `--validate-dest` 之前立即用 `%ALLUSERSPROFILE%\NetGuard\Vault`、`%LOCALAPPDATA%\NetGuard\Evidence\Staging` 无条件覆盖设置 `NG_VAULT`/`NG_STAG`（禁止 `if not defined` 缓存早前运行的旧值）；退出码 12 必须中止安装，不得回退默认目录流程。该批处理改动本轮不实现，仅锁定契约。
- 终审修复（2026-11-21，最终评审 Important）：已有管理员安装机器上，未提权命令行/`/dest` 因加固 Vault 拒读而 12 在自提权前静默中止，合法管理员升级被挡。本轮把 12 的处置按上下文分流——这是失败关闭补洞，不是跳过校验；任何上下文都不因 12 回退默认目录。批处理以 `NGD_PENDING12` 延后：共享校验 rc 12 不再无条件立即 exit，改设 `NGD_PENDING12=1` 继续到管理员判定（rc 0 继续、rc 11 仍立即拒绝 11）。未提权交互管理员模式正常自提权（显式 `/dest` 在 `%*`，env-only 目的地整参引号追加），提升实例重新校验；提升后 rc 12 仍失败则中止 12。已提权/SYSTEM 上下文 rc 12 在 ADMIN_OK 立即中止 12。未提权/silent 非用户模式保持既有退出码 10（需要管理员），不被 12 掩盖。用户模式先做 HKLM InstallMode/Installed 阻断：已有管理员安装返回既有 ALREADY_ADMIN 退出码 0；无管理员安装且 rc 12 在进入安装主体前中止 12。
- 终审修复 GUI 同步：InstallOrchestrator 用户模式先查 FakeAdminStore 阻断再做目的地预检，阻断时零进程并显示既有阻止消息；未提权 admin 预检 12 走一次 runas restart 并携带目的地；提升续接仍要求已提权并重新预检，12 时零进程。`QueryDosDevice` 返回值超过缓冲区不再截断（截断可能丢失卷身份让同卷别名漏过重叠比较），改为 Unsafe(12) 失败关闭。日志：rc 12 未提权时在 `phase=pre` 后记录非秘密 `phase=dest-deferred value=... reason=12`；验证成功仍记录 `phase=dest`；禁止日志环境转储/secret。交付边界不变：真实 UAC/install 仍 not_run，仅静态契约与注入式序列测试覆盖。
