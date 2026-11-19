# NetGuard 可视化安装器设计

- 日期：2026-11-19
- 目标：双击即可获得可视化安装体验，并可选择安装目录，同时保持现有证据安全边界。
- 技术约束：Windows 7 / XP、.NET Framework 3.5、C# 3，无第三方依赖、无 async/await、Task、LINQ 或高版本 API。

## 1. 用户目标与现状

当前 `templates/install.cmd` 已支持 `/dest:盘符:\目录`，但双击没有目录选择界面，且该参数解析不能可靠处理带空格的目录。管理员模式的机器证据库固定在 `%ALLUSERSPROFILE%\NetGuard\Vault`，用户模式的新证据暂存固定在 `%LOCALAPPDATA%\NetGuard\Evidence\Staging`，均不随 `/dest` 改变。

用户需要的是安装过程直观、安装位置可控，不是把机器证据库降级到普通用户可写目录。可视化方案可行，因此不采用“把管理员证据默认放到 install.cmd 同级目录”的降级方案。

## 2. 方案选择

新增轻量 `NetGuardSetup.exe`，复用现有 `install.cmd` 的安装、升级、迁移、回滚和权限逻辑。安装器只负责选择模式与目录、启动安装、展示进度和结果，不复制第二套安装算法。

备选方案是双击批处理后输入目录，开发量更小但不符合本次已选择的可视化体验。便携用户模式可以作为后续独立需求讨论；本任务不改变证据目录，不引入管理员证据同目录存储。

## 3. 界面与交互

单页 WinForms 界面，保持原生系统控件和高 DPI 下可用性：

- 安装模式：默认“管理员安装（推荐）”，可选“仅当前用户”。
- 安装目录：只读路径框、浏览按钮、恢复默认按钮。默认管理员 `%ALLUSERSPROFILE%\NetGuardWatermark`，用户模式 `%LOCALAPPDATA%\NetGuardWatermark`。
- 证据位置说明：随模式切换显示真实路径。管理员明确“机器保管库，SYSTEM+Administrators”；用户模式明确“当前用户暂存，加密但用户可删除”。
- 安装/取消按钮、只读进度日志、完成后的打开目录按钮。安装进行中禁止重复启动；取消只关闭安装器，不强杀已启动的系统服务或留下半套回滚状态。
- 保留右键“以其他用户身份运行”的使用方式。安装器自身不强制 manifest 提权。需要管理员安装且当前未提权时，GUI 通过 `runas` 重启自身一次，由提升后的实例启动 `install.cmd /silent /elevated`；不再依赖 install.cmd 的交互提权循环，避免多次 UAC。UAC 取消只显示取消，不自动改报用户模式成功。

## 4. 目录传递与校验

新增 `NG_INSTALL_DEST` 环境变量作为 GUI 到 install.cmd 的目录通道。未提权的 GUI 不直接把该变量交给 UAC 后的进程，因为环境不会跨提升继承：管理员模式下，GUI 重启自身时仅把安装目录作为带引号的自身参数传递，提升后的实例再通过 `ProcessStartInfo.EnvironmentVariables` 注入 `NG_INSTALL_DEST`。用户模式则直接注入。目录不进入设备凭据、日志环境转储或公共配置。

install.cmd 在 `/dest` 未提供时读取 `NG_INSTALL_DEST`；显式 `/dest` 优先。现有 `/dest` 行为保持兼容。批处理对两种来源使用同一校验：

- 仅接受本地盘符绝对目录，拒绝相对路径、UNC、根目录、空值、换行及设备路径。
- 目录允许空格、括号和中英文，不能使用短路径替代；因 install.cmd 使用延迟展开，`!` 与 `^` 在 GUI 和批处理双侧显式拒绝并在文档说明。
- 安装目录与现有证据目录继续分离，不能通过环境变量间接指定 Vault/Staging。

安装器在启动前做相同预检，但最终权限、写测试、ACL、迁移和回滚仍以 install.cmd 为准。

## 5. 进程、日志与错误处理

- GUI 启动 `cmd.exe` 执行现有批处理，管理员/用户模式参数与当前脚本一致；使用静默退出语义避免后台等待输入，并设置 `NG_INSTALL_UI=1` 保持当前安装后启动行为。
- 用户模式先检查 HKLM InstallMode/Installed；已存在管理员安装时明确阻止并提示改用管理员模式。安装成功必须同时满足退出码 0 和日志 `[RESULT] SUCCESS rc=0`，不得把 ALREADY_ADMIN 的退出码 0 误报为成功。
- 安装器读取既有 `%TEMP%\NetGuard_install.log` 和退出码，展示阶段与失败原因。不得记录或展示 `NG_WATCH_DEVICE_SECRET`、设备凭据、注册表 secret 或完整环境变量。
- 安装器不把设备 secret 写入自身配置、日志、命令行或公共包。
- 批处理失败时保留其现有回滚结果，GUI 只呈现失败，不擅自二次回滚或删除目录。
- 关闭 GUI 不等于卸载；安装器退出不停止已经安装成功的水印组件。

## 6. 构建与交付

- 新增 `SetupWizard.cs`，由现有 .NET 3.5 csc 编译为 `NetGuardSetup.exe`，纳入 `build_all.bat` 和客户端交付目录。
- 新增独立测试入口，覆盖目录校验、环境变量传递、模式映射、日志脱敏和批处理静态契约。
- install.cmd 的测试必须覆盖带空格、括号、中文的路径，以及 `/dest` 与 `NG_INSTALL_DEST` 的优先级。
- 不修改现有证据路径、Vault ACL、WDA、Watch 协议、安装后实际用户语义或 Kylin 包。
- 可视化界面的真实双击、UAC、runas、XP/Win7、125%/150% DPI 和迁移验收均标为 `not_run`，直到现场执行。

## 7. 验收标准

- 双击安装器可以选目录、选模式并看到真实证据路径；不会发生重复安装或多次 UAC。
- 带空格/括号/中文目录安装成功，旧目录迁移与冲突双留保持。
- 管理员机器 Vault 仍 owner=SYSTEM、仅 SYSTEM+Administrators FullControl；用户模式仍写入实际用户暂存，不写 systemprofile。
- 安装器不包含默认凭据、不增加测试 backdoor，不削弱现有脚本和证据权限。
- 全部现有 Guard/Rendering/安装脚本回归通过，独立 spec/quality 复审后再更新交付包。
