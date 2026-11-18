# 默认用户目录截图存储改造设计

- 日期：2026-11-18
- 类型：存储与安全边界调整
- 执行方式：用户授权自主规划与实施，不逐次询问；TDD + 子代理实施 + 独立复审

## 1. 目标

取消截图采集目录默认落在 D 盘，改为实际登录用户目录中的**加密暂存**，同时保留 SYSTEM 长期防删除保管库和现有取回/解密协议。

默认路径：

- 暂存：`%LOCALAPPDATA%\NetGuard\Evidence\Staging\yyyy\MM\dd\NG_*.ngs`
- 长期保管库：`%ALLUSERSPROFILE%\NetGuard\Vault\yyyy\MM\dd\NG_*.ngs`
- 用户模式程序安装目录：`%LOCALAPPDATA%\NetGuardWatermark`
- 本机显式明文导出：仍默认操作员桌面 `NetGuard取证_yyyyMMdd` 或显式目录
- 服务端预览/下载：仍使用 `NG_DATA_ROOT\evidence` 和管理员浏览器下载目录

路径按 Windows SpecialFolder/SHGetFolderPath 解析，禁止硬编码 `C:\Users`。

## 2. 安全边界

- 暂存文件始终为加密 `.ngs`，不默认生成明文 PNG。
- 暂存目录由实际桌面用户写入，不承诺防删除；用户可在 SYSTEM 收集前删除文件。
- 长期保管库必须 owner=SYSTEM、仅 SYSTEM+Administrators FullControl，不得放入普通用户 home 或授予 Builtin Users=Modify。
- SYSTEM 不得通过 `Environment.GetFolderPath(LocalApplicationData)` 选择暂存目录，否则会写 systemprofile。
- 管理员 runas 安装时不得预写安装管理员 profile；实际用户登录后由 Guard/服务按会话令牌解析。
- 安装模式以 HKLM 管理员安装标记优先，陈旧 HKCU=user 标记不得把管理员安装降级为普通用户可写保管库。
- `shotPath=Vault\yyyy\MM\dd\...`、HMAC、取回、自动同步、复制命令和 AES-GZip 格式全部不变。

## 3. 身份与路径解析

`NgStorage.StagingDir()` 在 Guard 用户进程中返回上述 LocalApplicationData 暂存路径。`NgStorage.VaultDir()` 返回 CommonApplicationData 的机器保管库。

服务通过现有 WTS 会话枚举及 `WTSQueryUserToken` 获取真实用户令牌，使用 XP 兼容的 `SHGetFolderPath(CSIDL_LOCAL_APPDATA, hToken)` 解析每用户暂存路径，失败则跳过该会话，禁止回退 systemprofile 或按用户名拼路径。

用户模式没有 SYSTEM 服务时，`ScreenVault.VaultPath()` 必须返回该用户暂存路径，保证 `/vaultpath`、`/exportshots`、`/exportshotv` 与 `export_shots.cmd` 仍能导出。管理员模式始终优先机器保管库。

## 4. 收集与迁移

- SYSTEM 每 3 秒按去重后的用户暂存目录收集，目录仅接受规范化的 `yyyy\MM\dd\*.ngs` 相对路径。
- 拒绝绝对路径、`..`、junction/reparse point 和目录外链接，避免 SYSTEM 被引导到目录外。
- 先成功加固机器保管库再搬移；ACL 失败时保留暂存并重试，不宣称受保护。
- 不再给每用户暂存目录添加 Builtin Users=Modify；服务也不得创建 systemprofile 暂存目录。
- 所有搬移改为：目标临时文件复制 → 长度和 SHA-256 校验 → 原子改名 → 删除源文件。跨卷也按此处理，确保新文件继承目标 ACL。
- 目标同名且哈希相同可删除源；内容不同则源和目标均保留并告警，绝不覆盖。
- 未确认目标落盘前绝不删除源，失败可在下一轮重试。
- 安装器在覆盖 InstallPath 前记录不同的 PREV_INSTALL 为 MigrationSourcePath；仅在完整成功后清除。
- 服务迁移当前/旧安装根的 `data\screens`、`data\Vault`、旧 exe\screens 和旧 ProgramData Vault。等于新 Vault 的源跳过自迁移，空目录最后清理，不递归删除旧数据根。
- 用户模式由 Guard 将旧用户安装根的 `data\screens/data\Vault` 合并到新暂存。

## 5. 兼容与文档

更新 `templates/install.cmd`、`export_shots.cmd`、`diagnose.cmd`、`uninstall.cmd`、README 和使用手册，分别报告机器保管库与用户暂存，不再宣称 `<install>\data\screens` 或 D 盘为默认。

`WatermarkServer.cs`、`console/index.html`、Watch 协议和服务端证据目录不变。

## 6. 验证

自动测试使用临时目录和测试缝，不访问真实 HKLM、生产 Vault 或真实截图：

- 默认路径、管理员/用户模式选择、无服务导出。
- 会话令牌路径解析、B/C 用户隔离、无 systemprofile 回退。
- 跨卷复制校验、同名冲突、ACL 失败保留、重试幂等、自迁移跳过、重解析点拒绝。
- 安装脚本默认路径、旧根迁移记录和批处理语法防回归。
- 既有 Guard/Client/Rendering/Console/Server 回归保持通过。

以下必须现场验证且未执行前为 `not_run`：管理员 A 安装后 client B 登录、B/C 快速切换、真实 ACL 拒绝、D→C 跨卷迁移、XP/Win7、真实加密证据取回、卸载后残留说明。
