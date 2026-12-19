# NetGuard 屏幕水印与溯源防泄密系统 - 极简离线绿色套件说明

## 一、套件特点
1. **100% 纯内网脱机**：基于 Windows 原生 C# 与 Win32 API 开发，无需连接互联网。
2. **免装 Visual Studio**：利用 Windows 操作系统自带的 `.NET Framework` 编译器 `csc.exe` 即可一秒完成编译。
3. **零环境依赖**：支持 Windows XP SP3、Windows 7、Windows 10、Windows 11、Windows Server 2003~2025 全系列。
4. **精简架构**：已清理全部冗余代码，单文件自包含编译，方便快速调试与二次开发。
5. **单 exe 双角色**：`WatermarkClient.exe --service` 以 SYSTEM 开机自启，负责策略 Watch、取证上传与会话监督；无参或 `--session` 在登录用户会话中画水印并做剪贴板取证。会话进程被结束后由服务秒级发现并按退避策略重启，服务自身由 SCM 配置 1 秒重启。
6. **截图本地加密存证**：任何截图（含微信/QQ Alt+A 等 IM 内置截图）写入剪贴板时，终端立即将图像内容 AES-256 加密后按"年\月\日"目录留痕，服务端只保留 shotId/路径/哈希元数据，可溯源取证。

---

## 二、三步极速操作流程

### 第一步：一键编译（在你的电脑上）
1. 在源码根目录（`build_all.bat` 所在目录）操作。
2. **双击运行 `build_all.bat`**。
3. 批处理会自动调用系统内置 .NET 3.5 编译器，编译客户端、构建辅助校验器与服务端，并在 `release` 目录下生成：
   - `release/client/NetGuardSetup.exe`（仅构建期保留，供显式 `/dest` 校验；**不再打入标准交付包**）
   - `release/client/bin/WatermarkClient.exe`（唯一客户端 exe，双角色运行）
   - `release/client/bin/WatermarkClient.exe.config`（CLR v2.0 优先、v4.0 回退及未处理异常策略）
   - `release/server/WatermarkServer.exe`（独立内网服务端）
   - `release/client/bin/_version.cmd`（构建期生成的版本号与卸载密码哈希，install/uninstall 脚本读取）
4. 服务器地址与卸载密码在编译时烘焙进 exe；运行时 CLR 声明保留在同名 `.config` 中，客户端整包与 bundle 都必须携带它。

> **可选：服务改名部署**。运行 `build_all.bat` 前可设置 `NG_SVCNAME` 改变 SCM 服务名；客户端文件固定为 `WatermarkClient.exe`，旧 `NG_OVERLAY` / `NG_GUARD` 变量只用于识别和清理旧安装，不再生成独立 Overlay/Guard exe。改名构建会生成 `bin\_names.cmd`，必须使用完整文件夹包，不支持固定文件集的单文件 bundle。

### Linux 服务端（银河麒麟 V10 原生自包含 / Ubuntu Mono，二选一）

Linux 服务端有两条运行路线，**银河麒麟 V10（尤其 ARM64 飞腾/鲲鹏 + 纯离线内网）一律推荐路线 A**：

- **路线 A（v2.29 新增，推荐）：.NET 8 自包含原生程序**。在 Windows 编译机上运行 `build_server_linux.bat` 产出 `release/server/linux-arm64/NetGuardServer`（约 70MB 单文件），拷到麒麟服务器 `chmod +x` 直接运行——**目标机不需要安装任何运行时**（Mono/.NET 都不用），完全满足离线内网"下载好导入"的交付方式。.NET 8 的 JIT/GC 性能也优于 Mono，对 5000 台并发更有余量。
- **路线 B（备选）：Mono 运行 WatermarkServer.exe**。适用于 x86_64 且能离线安装 mono-complete 的环境。注意：Mono 官方不提供 ARM64 Linux 离线包，EPEL 的 aarch64 RPM 要求 glibc ≥ 2.34 而麒麟 V10 是 2.28——**ARM64 麒麟不要走这条路**。

`start_server.sh` 会自动选择：目录里有 `NetGuardServer` 就跑原生程序，否则回退 Mono。systemd unit 两种路线通用。

**v2.29 起，Linux 服务端支持两个环境变量（不设置时与旧版完全一致，数据/日志都在服务目录下）：**

| 环境变量 | 作用 | 默认 |
|---|---|---|
| `NG_LOG_DIR` | 服务端运行日志目录（`server_yyyyMMdd.log`，按天一文件，自动保留 90 天） | `<服务目录>/logs` |
| `NG_DATA_ROOT` | 数据根目录：策略 json、终端表、审计 jsonl、截图证据全部锚定于此（绝对路径，不再依赖进程工作目录） | `<服务目录>` |

在 systemd unit（`netguard-server.service`）中已有注释行，取消注释并改成现场目录即可，例如 `Environment=NG_LOG_DIR=/var/log/netguard`。目标目录必须归 `netguard` 服务账户所有。设置后 `journalctl`、控制台「运行日志」页签与 `GET /api/logs` 读取的仍是同一目录，三处一致。

**路线 A：银河麒麟 V10 首次安装（无需 Mono/任何运行时）：**

```sh
# 1) 建专用账户与目录
sudo useradd --system --user-group --home-dir /opt/netguard/server --shell /usr/sbin/nologin netguard
sudo install -d -o root  -g root      -m 0755 /opt/netguard
sudo install -d -o netguard -g netguard -m 0750 /opt/netguard/server

# 2) 从 Windows 编译机拷入 linux-arm64 目录内容（U盘/内网共享均可）
#    （release\NetGuard-server-linux-arm64-v3.0.zip 解压后共 5 个文件：
#     NetGuardServer + start_server.sh + netguard-server.service + index.html + login.html）
sudo cp NetGuardServer start_server.sh netguard-server.service index.html login.html /opt/netguard/server/
sudo chown -R netguard:netguard /opt/netguard/server
sudo chmod +x /opt/netguard/server/NetGuardServer /opt/netguard/server/start_server.sh

# 3) systemd 开机自启
sudo install -m 0644 /opt/netguard/server/netguard-server.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now netguard-server

# 4) 防火墙（麒麟服务器版默认 firewalld）
sudo firewall-cmd --permanent --add-port=8888/tcp --add-port=8889/tcp && sudo firewall-cmd --reload
```

**路线 B：Ubuntu / x86_64 + Mono 首次安装：**

```sh
sudo useradd --system --user-group --home-dir /opt/netguard/server --shell /usr/sbin/nologin netguard
sudo apt update
sudo apt install -y mono-complete ca-certificates-mono
mono --version
sudo install -d -o root -g root -m 0755 /opt/netguard
sudo install -d -o netguard -g netguard -m 0750 /opt/netguard/server
sudo cp release/server/WatermarkServer.exe release/server/index.html release/server/login.html release/server/start_server.sh /opt/netguard/server/
sudo chown -R netguard:netguard /opt/netguard/server
sudo install -m 0644 release/server/netguard-server.service /etc/systemd/system/netguard-server.service
sudo systemctl daemon-reload
sudo systemctl enable --now netguard-server
```

**现场验收清单（首次部署必做）**：
- `curl -fsS http://127.0.0.1:8888/api/version` 返回 `"build":"v3.0"`；
- 从一台 Windows 终端浏览器打开 `http://服务器IP:8888` 能登录控制台（确认不是 localhost-only 监听）；
- `bash tests/server_smoke.sh http://服务器IP:8888` 四项全 PASS；
- 检查 `NG_LOG_DIR`（或默认 logs/）已生成当天日志文件，`NG_DATA_ROOT`（或服务目录）已生成 watermark_config.json；
- 装一台真实 Win7/XP 客户端，确认水印 6 秒内出现、控制台终端列表可见该机器。

unit 通过 `/bin/sh` 启动脚本，不依赖 Windows 解包工具保留脚本执行位；`UMask=0077` 和启动脚本的 `umask 077` 让新生成的截图、日志和配置默认只允许服务账户读取。服务端还会把原图目录设为 0700、已有文件设为 0600；Windows 服务端则将原图目录 ACL 收紧为 SYSTEM 与 Administrators。权限加固失败时，服务端拒绝存取截图原图。启动后用 `curl -fsS http://127.0.0.1:8888/api/version` 检查服务；再从另一台终端请求服务器 IP，确认监听不是 localhost-only。服务日志用 `journalctl -u netguard-server` 查看。Mono 运行时需由管理员按内网软件源或获批离线包安装。

源码仓库提供只读部署冒烟检查：在仓库根目录运行 `bash tests/server_smoke.sh`，或传入远端控制台地址 `bash tests/server_smoke.sh http://服务器IP:8888`。它检查版本、公开策略、登录页和 TCP 8889，不创建合成终端或更改服务器数据；远端测试时可用 `NETGUARD_TCP_HOST` / `NETGUARD_TCP_PORT` 指定 TCP 地址与端口。

**Ubuntu 22.04 首轮验证记录（2026-10-31）**：Ubuntu 22.04.5 x86_64 / WSL2、Mono 6.8.0.105；以 `netguard` 专用用户通过 systemd unit 启动，验证 enable/start/restart 后服务保持 active，HTTP/TCP 均监听 `0.0.0.0`，从 Windows 主机也能访问 HTTP。5000 个不同终端的心跳在 200 并发下连续 8 轮（共 40,000 次）无失败，单轮约 1,652~1,957 次/秒、P95 约 95~159 ms；5000 条注册表约 2.9 MB，压测期间采样的 Mono 进程 RSS 为约 126~224 MiB，未观察到逐轮递增。加入证据权限加固后，又运行 3 轮 5000 心跳（共 15,000 次），约 2,014~2,081 次/秒、0 错误。有效 `.ngs` 样本通过 Mono 解密并按终端心跳 IP 写入索引；证据目录/PNG/元数据权限实测为 `700/600/600`，`nobody` 账号读取原图被拒绝。最新证据预览接口以 1MB 样本验证了流式返回内容哈希一致，并确认 `no-store` 与 `nosniff` 响应头；截图同步接口用 Windows 反斜杠路径验证了 ID 归一化、原子落盘、重复上传幂等、冲突拒绝和重启遗留临时文件清理。**这些是同一 WSL 主机内的合成回环测试，不是 5000 台真实终端的网络/长时间稳定性验收，也不能替代物理/虚拟 Ubuntu 与麒麟 V10 现场验收。Windows 原图 ACL 代码已通过 .NET 3.5 编译，仍需在提升权限的 Windows 服务端现场验证。**

### 第二步：客户端安装（两种方式）

现行 Windows 客户端只有一个 **`WatermarkClient.exe`**，以两种角色运行：

| 角色 | 启动方式与身份 | 职责 |
|---|---|---|
| 服务模式 | `WatermarkClient.exe --service`，由 SCM 以 **SYSTEM** 开机自启 | 策略 Watch、取证保管库上传、会话监督；为每个登录会话拉起会话客户端，子进程退出后通常约 2 秒发现并按退避策略重启 |
| 会话模式 | 无参或 `WatermarkClient.exe --session`，以当前登录用户运行 | 绘制多屏水印、读取已验签策略缓存、剪贴板取证采集与加密暂存 |

**不做进程隐藏**：进程在任务管理器中可见，这是明确的产品边界，不使用 rootkit 或反任务管理器手段。普通用户可以结束自己会话中的子进程，但服务会监督重启；停止受 DACL 保护的 SYSTEM 服务需要管理员权限。旧 `/user` 安装模式已退役，安装必须提权，不再提供无服务的 HKCU 安装拓扑。

**方式 A：交互安装（单机 / 小批量）**
1. 将 `release/client/` 整个文件夹分发到员工机并解压，保留其中的 `bin\` 子目录（**1 个 exe + 1 个 config** 及运维脚本）。
2. **右键"以管理员身份运行" `install.cmd`**（或直接双击并确认 UAC）→ 就在解压目录**原地安装**，SYSTEM 服务也指向该目录；旧的 D 盘优先/默认目录流程不再使用。**UNC 共享目录不可原地安装**，请先把包拷贝到本地磁盘再运行，避免 SYSTEM 服务在开机或断网时指向不可用的 UNC exe。
3. 标准交付包**不再包含 `NetGuardSetup.exe` 或其 `.config`**。如需改装到别处，仍可用 `install.cmd /dest:<本地目录>`，但仅限需要时把构建出的 `NetGuardSetup.exe` 放到脚本旁用于校验；从 UNC 包执行显式 `/dest` 到本地目录仍受支持。
4. 服务启动后按登录会话拉起水印，不需要 HKLM Run、开机计划任务或常驻托盘程序。

**方式 B：后台静默推送（SCCM / 域启动脚本 / 管理软件，推荐大规模）**

**首选：管理员终端推送 `NetGuardClientSetup.exe`（与整包并存）。** 签名和构建顺序必须是：先运行 `sign_all.cmd` 签好三个原始目标 `NetGuardSetup.exe`、`WatermarkClient.exe`、`WatermarkServer.exe`（此时第四个目标 bundle 尚不存在只 WARN）→ 从这些**最终签名字节**运行 `build_singlefile_installer.cmd` 生成内嵌 **7 文件**与 `payload.sha256` 的 bundle → 运行 `sign_all.cmd /sign-bundle` 只签外层 exe 并验证全部目标。最后组包，把 `NetGuardClientSetup.exe` 和可选 `NetGuardClientSetup.exe.config` 加入根目录 `SHA256SUMS`；改名构建使用整包，不支持此固定 7 文件 bundle。
```
rem 从共享推送时先复制到本地固定磁盘，不能直接从 UNC 运行
copy \\server\share\NetGuardClientSetup.exe C:\ProgramData\NetGuardPush\
C:\ProgramData\NetGuardPush\NetGuardClientSetup.exe /silent
rem 可选本地目录；缺省为 %ProgramFiles%\NetGuardWatermark
NetGuardClientSetup.exe /silent /dest:D:\NetGuardWatermark
```
- 以**管理员或 SYSTEM** 运行；无参数也按 `/silent` 处理，不弹 UAC、不等待输入。`/dest:` 只是外层释放目录，**不会转发给 install.cmd**；该目录是永久安装目录，成功后绝不删除。
- **兼容矩阵与 `.config` 随推规则**：

  | 终端 | 运行时要求与已验证边界 | 单文件推送方式 |
  |---|---|---|
  | Windows XP SP3 | 必须先用获批离线包安装/启用 .NET Framework 3.5；WDA 黑屏不可用，现场兼容性仍需验收 | 3.5 就位后可只推外层 exe；客户端自身 `.config` 已嵌在 bundle 内 |
  | Windows 7 | 启用 .NET 3.5；**Win7 RTM VM 仅安装与水印出现已实测，监督复活与重启自启待用户回传**，其它补丁、驱动与现场组合仍以验收为准 | 3.5 就位后可只推外层 exe |
  | 受管 Windows 10/11 | 推荐从获批离线源启用 .NET 3.5；若仅启用 .NET 4.x，外层需要 CLR 回退声明 | 3.5 就位可只推 exe；未启用 3.5 时把 `NetGuardClientSetup.exe.config` 与 exe **同目录随推** |

  伴随配置由构建脚本按 `[output-exe]` 生成 `<输出名>.exe.config`，声明 CLR `v2.0.50727` 优先、`v4.0` 回退；标准固定名为 `NetGuardClientSetup.exe.config`。它不替代 XP/Win7 的 3.5 安装要求，也不联网下载运行时。正式面向 XP/仅 3.5 的 Win7 分发必须使用 .NET 3.5 编译产物。
- 外层校验精确 **8 个资源**（7 个 payload + 1 个 `payload.sha256`），释放全部 7 文件并逐文件核对 SHA256，再以该目录为工作目录调用 `install.cmd /silent`。它清除子进程继承的 `NG_INSTALL_DEST/NG_INSTALL_UI/NG_INSTALL_ROOT`，避免错误目的地、会话 0 直启和证据根重定向；服务注册、自启动、证据和目录 ACL 仍完全由 `install.cmd` 负责。
- **每机成功判定必须同时看两份日志**：`%TEMP%\NetGuardClientSetup.log` 本次运行尾部为 `phase=exit code=0`，且 `%TEMP%\NetGuard_install.log` 本次新增尾部有 `[RESULT] SUCCESS rc=0`。外层自身还会要求本次新增 `phase=pre`，缺任一新证据就失败关闭；服务器“策略成功”或分发工具“已下发”都不是安装成功回执。
- `/provision-watch` 与 `/downgrade-watch` 互斥；Watch 凭据只经环境变量传递。`/provision-watch` 要求已有管理员安装及单客户端能力标记 `watch_v1_client.cap`，是安装完成后的**第二次**运行操作，不是首次推送步骤。watch 操作只要求新鲜 `phase=pre`，日志明确写 `watch operation, not an install success`，不能套用上述安装成功口径。
- **升级迁移与回滚**：在旧三 exe 管理员安装上运行新 bundle 或新整包即可升级。安装器停止旧服务和旧进程，把旧三 exe/config（以及已存在的新单 exe/config）备份到 `<安装目录>\rollback`，复制并 `fc /b` 校验 `WatermarkClient.exe` 与 `.config`，再删除旧运行时文件，将原服务改为 `"<DEST>\WatermarkClient.exe" --service`，清理旧 HKLM Run 与 `NetGuardWatermarkBoot` 计划任务；证据目录和既有数据保留。复制、校验或注册失败时走既有回滚，恢复备份、旧 `InstallPath` 与旧服务路径并尝试启动旧服务，**回滚路径按调用点返回 `11` 或 `12`**（复制/校验失败为 11，服务创建/配置失败为 12）；40 仅是子例程内部值。升级后仍须逐机核对双日志、服务路径和实际水印，不能把“已执行升级命令”当作迁移完成。
- 退出码：当前安装脚本主流程返回 `0/10/11/12/13`，外层原样透传子进程实际退出码。其中 `11` 可为外层目录拒绝，也可为脚本缺 `bin\WatermarkClient.exe`、部署/Vault ACL/目的地失败，**含复制/校验失败后的回滚路径**；`12` 为服务注册或目的地无法安全校验，**含服务创建/配置失败后的回滚路径**。40 仅是安装脚本子例程内部值，不作为这些回滚路径的最终退出码。外层另有 `2`=参数错误、`20`=资源/清单/哈希失败、`21`=释放或原子替换失败、`22`=无法启动安装脚本、`23`=子进程 0 但无本次新鲜 SUCCESS/`phase=pre`、`24`=`%TEMP%` 缺失或不可用（失败关闭）。任何非零都按失败处理。
- **为什么只推送 install.cmd 会失败**：无 `/dest` 时它在自己的目录原地安装，前置探测只检查同目录 `bin\WatermarkClient.exe`；`.config` 由后续复制与 `fc /b` 校验门检查，并非前置探测项。缺少 `bin\` 或 exe 会在前置门返回 `11`，缺 config 会在复制/校验门失败并回滚后返回 `11`；即使文本显示 invalid setup destination 也可能实际是 exe 前置探测失败，所以策略通道可显示下发成功而水印不触发。
- **验收边界**：Win7 RTM VM 仅安装与水印出现已实测，监督复活与重启自启待用户回传；真实 XP SP3、其它 Win7/Win10/11 现场组合、真实 SCCM/域/SYSTEM 推送及规模、升级故障注入、XP/未装 KB4474419 Win7 的 SHA256 Authenticode、首次签名包 AV/SmartScreen 与手机实拍水印可读性均为 **not_run**，须现场验收。无登录时服务可开机运行，但水印要等用户登录后由服务拉起；安装成功不等于已验证水印可见。

**备选：完整文件夹静默安装**（先复制整个 `release/client/`，保留 `bin\`）：
```
install.cmd /silent
```
- **零提示、零停顿**，全程输出写日志 `%TEMP%\NetGuard_install.log`，本次尾部必须出现 `[RESULT] SUCCESS rc=0`。
- **UNC 共享目录不可原地安装**：请先把包复制到本地磁盘再运行 `install.cmd`；若从 UNC 包运行，必须显式 `/dest` 到本地目录（仍需 NetGuardSetup.exe 校验），不能让 SYSTEM 服务指向 UNC exe。
- 以 **管理员或 SYSTEM** 运行（推送工具通常就是 SYSTEM）；非管理员会直接返回退出码 10，不会弹 UAC。
- 退出码：`0`=成功 `10`=非管理员 `11`=文件部署失败或安装目录被拒（双义见《使用手册》8.1.1） `12`=服务注册失败或目的地无法安全校验（双义见《使用手册》8.1.1）。
- **已有管理员安装机器上的未提权 `/dest`（v3.3.1）**：交互运行会先请求一次 UAC 并在提升后重新校验目的地；提升后仍为 `12` 则中止，绝不回退默认目录；静默未提权仍返回 `10`。`/user` 安装模式已退役，旧用户模式安装会明确失败并提示先卸载，不能借此绕过管理员安装要求。
- **后台检测规则（SCCM 用）**：注册表 `HKLM\SOFTWARE\NetGuard` 下 `Installed=1`、`Version`、`InstallPath`、`ServiceName`、`ClientExe`；再结合上述新鲜日志尾判断，不只看注册表。

**静默卸载**（后台批量移除，需提供卸载密码；`uninstall.cmd` 位于交付包 `bin\` 子目录，从交付文件夹运行）：
```
bin\uninstall.cmd /silent /key:<卸载密码>
```
已安装机器也可执行 `"<DEST>\bin\uninstall.cmd" /silent /key:<卸载密码>`。ARP 历史 `UninstallString` 若指向 `<DEST>\uninstall.cmd` 属于既有不一致；请显式使用上述 `bin\` 路径，不创建新卸载 shim。
**当前仓库默认构建烘焙的卸载密码是 `666888`**；若构建时通过 `NG_UNINSTALL_PWD` 修改，必须使用现场实际密码。卸载会要求密码并清理服务及旧自启残留，但保留证据数据。退出码：`0`=成功 `10`=非管理员 `11`=未找到客户端 `12`=密码错误或未提供。

### 第三步：服务端启动
1. 进入 `release/server` 目录，双击 `start_server.cmd`（黑窗口保持开启即服务在线）。
2. 防火墙放行 `8888`（HTTP 策略/控制台）、`8889`（TCP 广播）入站端口。
3. 浏览器打开 `http://服务器IP:8888`，登录管理控制台。
4. 在策略中心配置水印样式、防截屏模式、截图审计策略，下发给全网或指定终端。

### 服务器 IP 无缝迁移

控制台 → 策略 → **服务器地址** 支持在不重装客户端的情况下迁移服务器：

> **升级前提**：旧版客户端二进制不包含此功能，会忽略 `server_endpoint`，必须先升级到本构建才能参与迁移。

1. 在新机器部署并启动服务器，同时拷贝原服务器数据目录（策略、终端与 Watch 凭据等）。
2. 用浏览器和控制台验证新服务器可登录、接口正常。
3. 管理员在原控制台把「服务器地址」设为新服务器地址：只填 IP/主机名时仅迁移主机，端口沿用各客户端构建时烧录的 `ServerPort`；需要显式指定端口时用 `host:port`。自定义端口 fleet 只需填写 IP。不得填写 URL；空值表示不迁移。
4. 客户端下一轮策略同步自动切换并本地保存地址，零重装、零用户感知；Watch v1 设备也通过其已验签策略通道迁移服务角色的 Watch 与心跳地址。会话模式的策略拉取、错误/离线报告及服务模式的取证取回/同步发送器同样切换到新地址。
5. 确认终端已切换、旧服务器流量静默后再下线旧服务器。

**回滚**：把该值改回旧地址。若新地址心跳/策略传输失败，客户端自动清除迁移覆盖并回退到烘焙的旧地址，立即重试；旧服务器再次下发新地址后会重试迁移，直至新服务器可用。

### Watch v1 开机离线视觉连续性

Watch v1 设备在服务器签名 `200`、策略 hash 校验和本地 ready wire 写入均成功后，会把**最后一次已验证策略中的有限视觉字段**另存为 HKLM `SOFTWARE\NetGuard\PolicyStyle` 签名快照。冷启动尚未联网、身份待验证或会话暂时非活动时，固定 SafeBaseline 之上只叠加这组已验签视觉值，避免首帧突然变大；新 ready wire 到达后始终由真实策略覆盖，旧快照不会抢占更新策略。

- **不改变达标口径**：离线时水印强制开启、截图为 `block`、存证开启，`policy_rev=0` 且 `policy_hash` 为空；心跳不会把视觉快照报成已应用策略。WDA、截图管控、存证 ACL、Watch wire/cacheSeq/身份与防回滚栅栏均不变。
- **用户与服务器双重隔离**：快照绑定规范化用户名、有效 rev/hash/high-water 和当前服务器 `host:port`。同一用户、同一服务器才可读取；另一个用户首次登录、服务器重绑定、快照损坏/缺失或验签失败时，失败关闭到今天的固定 SafeBaseline，绝不继承上一用户的定向样式。
- **只保存有界数值/RGB/布尔视觉键**：透明度下限为 8；不保存模板、部门、工号、标语文字、服务器地址、安全/状态字段，也不保存自适应档位和多数 `badge_*` 字段。因此发布策略若关闭 badge，离线基线仍会先显示固定 badge，待验签后再按真实策略关闭。Legacy 设备不新增此快照，继续沿用现有可信 wire 行为。

---

## 三、Windows XP 兼容说明

### 系统要求
- **Windows XP SP3**：需预先离线安装 [.NET Framework 3.5](https://www.microsoft.com/en-us/download/details.aspx?id=21)（完整包约 230MB，内网分发一次即可）。
- **Windows 7**：需启用 .NET 3.5；Win7 RTM VM 仅安装与水印出现已实测，监督复活与重启自启待用户回传，其它现场组合仍以验收为准。
- **Windows 10/11**：使用 .NET 3.5 编译的正式产物；目标机启用 3.5，或按分发矩阵同时携带 CLR v4 回退 `.config`。

### XP 已知限制
- `SetWindowDisplayAffinity(WDA_MONITOR)` 需要 DWM 1.0+，XP 无此 API，因此 **block 模式（截图显示黑屏）在 XP 下不生效**。audit（截图审计上报）和 watermark（仅水印）模式正常。
- XP 无雅黑字体，会话模式内置字体自动回退链（雅黑 → SimHei → 黑体 → SimSun → 宋体），不影响水印显示。

### XP 脚本兼容
- 安装/卸载/诊断脚本已全部使用 XP 兼容命令：
  - `%ALLUSERSPROFILE%` 替代 `%ProgramData%`
  - `cacls` 替代 `icacls`
  - `ping -n` 延时替代 `timeout /t`

---

## 四、单 exe 双角色与监督架构

```
WatermarkClient.exe
  ├─ --service（SYSTEM，SCM start=auto）
  │    ├─ 策略 Watch / Legacy 拉取与机器级已验签缓存
  │    ├─ 取证保管库迁移、取件与自动同步上传
  │    └─ WTS 会话事件 + 约 2 秒巡检
  │         └─ CreateProcessAsUser 拉起每会话子进程
  │              WatermarkClient.exe --session
  └─ 无参 / --session（登录用户）
       ├─ GDI 多屏水印、策略缓存读取、心跳与审计上传
       └─ 剪贴板取证、PNG 加密与用户暂存
```

- **真实开机自启**：只有 SCM 服务 `start=auto`；不再注册 HKLM Run 或 `NetGuardWatermarkBoot` 开机计划任务。登录后由服务按会话拉起画图进程。
- **每会话一个实例**：服务枚举活动、已连接和已断开的用户会话，以对应用户 token 拉起 `--session`；会话内 mutex 防重复。子进程被杀或崩溃后，服务通常约 2 秒发现，持续失败按有界退避重试并写服务日志。**现场恢复时延不是固定 2 秒**：秒级轮询会叠加失败退避，持续失败时最坏可达 300 秒退避上限，须通过杀进程与重启现场验收测量。
- **角色与路径双重识别**：监督探测排除服务角色自身，并核对进程完整路径，避免同名空壳或 session 0 的服务进程被误当成水印会话。
- **策略缓存单写者**：服务模式是 HKLM `PolicyCache` 的唯一写者；会话模式只读已验签缓存。断网或重启后暂时不可达时沿用最后一次成功保存的可信策略，从未保存过策略才使用内置安全基线。
- **服务恢复与权限边界**：SCM failure 配置服务崩溃后 1 秒重启；服务注册进 SafeBoot，DACL 限 SYSTEM+Administrators，安装目录对普通用户只读。

### 仍然存在的边界（诚实说明）

| 操作 | 结果 | 说明 |
|---------|------|------|
| 普通用户结束会话客户端 | 服务秒级监督重启 | 子进程属主是该用户，不能阻止其结束；持续拉起失败会退避并记录日志 |
| 普通用户停止服务 | 拒绝 | 需要管理员权限，服务 DACL 进一步收紧 |
| 普通用户删除机器保管库证据 | 拒绝 | 保管库 SYSTEM 独占；搬入前约 3 秒的用户暂存窗口仍可能被删 |
| **管理员** `sc stop` / `taskkill` / 改文件 | **可绕过** | 用户态程序无法阻止管理员，这是操作系统边界 |
| 任务管理器查看进程 | **可见** | 不做进程隐藏，不使用 rootkit 或反检测手段 |

> 防护目标是“普通用户看得见、杀掉会话进程也无法永久关闭”，不是防管理员或物理控制机器。需要抵抗管理员必须采用更高成本的系统/内核方案，不属于本产品边界。

---

## 六、截图本地加密存证（v2.19 受保护保管库）

### 工作原理（三级：采集加密 → 用户暂存 → 搬入机器保管库 → 归档）
1. **采集加密**：任何截图（含微信/QQ Alt+A、钉钉等 IM 内置截图，绕过 PrintScreen 键）写入剪贴板时，`WatermarkClient.exe --session` 立即将图像取入内存，**PNG 编码 → GZip 压缩 → AES-256-CBC 加密**，先落到**当前用户暂存目录** `%LOCALAPPDATA%\NetGuard\Evidence\Staging\年\月\日\NG_时间戳_随机.ngs`。磁盘只存密文，明文图像绝不落盘。
2. **搬入机器保管库**：SYSTEM 水印服务每 3 秒把各登录用户暂存目录里的 `.ngs` 经校验复制（复制后 SHA-256 比对一致才删源）搬入**机器保管库** `%ALLUSERSPROFILE%\NetGuard\Vault\年\月\日\`（XP：`C:\Documents and Settings\All Users\Application Data\NetGuard\Vault`）。搬入前服务会逐段检查保管库全路径（从盘符根到叶子）没有联接/重解析点，任何一级是联接都拒绝创建与搬入。搬入后的文件**创建者与属主都是 SYSTEM**。
3. `block`（完全禁止截图）策略下：**先加密留痕，再清空剪贴板**，既阻断泄密又保留证据。

### 为什么用户删不掉
机器保管库目录由 SYSTEM 服务创建并加固（`SYSTEM` 拥有属主，ACL 仅 `SYSTEM` + `Administrators` 完全控制，**不含 Users**），并经实测验证普通用户三项操作全部被拒：

| 操作 | 普通用户 | 管理员 |
|------|---------|--------|
| 读取保管库文件 | 拒绝 | 允许 |
| 写入/新建文件 | 拒绝 | 允许 |
| 删除文件 / 目录 | 拒绝 | 允许 |

关键点：**属主必须是 SYSTEM**。若属主是某个普通用户，他可凭"属主可改 ACL"的规则夺回权限再删除——所以服务会显式 `SetOwner(SYSTEM)`。服务还会在创建/加固前逐段检查保管库全路径（从盘符根到叶子）没有联接（junction）/重解析点：攻击者预埋在 `C:\ProgramData\NetGuard` 的联接会让加固与证据落入其目录，逐段检查把这类路径直接拒之门外。

> 诚实说明：暂存目录在**当前用户可写**的 `%LOCALAPPDATA%\NetGuard\Evidence\Staging`，从截图到被 SYSTEM 服务搬入机器保管库之间**通常约 3 秒**窗口，此期间**用户可删除**暂存密文；**用户注销后**其会话暂存目录不再可解析，该窗口会延长到下次可解析会话（如重新登录）为止。真实防护在机器保管库；且服务端已先收到 `shotId`/`sha256` 元数据，即使文件被抢删也可从审计日志发现这一事实。

### 安装模式边界（诚实说明）
`/user` 安装模式已退役。无管理员权限时安装明确失败，不再退化为无 SYSTEM 服务的 HKCU 安装；发现旧用户模式安装时会提示先卸载。现行管理员安装始终提供服务监督与机器保管库，但截图进入机器保管库之前，用户暂存窗口内仍存在**用户可删除**密文的边界。

### 磁盘配额
- 默认 512MB，超出后由服务按日期从旧到新滚动清理（优先保留近期证据）。
- 策略键：`shot_vault=on|off` 控制开关（默认开）；`shot_vault_max_mb=50~10240` 调配额（服务主动解析并生效）。

### 管理员取证（解密）
解密密钥由编译期固化的卸载密码哈希派生，**同一构建产出的 `WatermarkClient.exe` 即取证工具**，无需额外密钥管理。读取保管库**需要管理员权限**。

**方式一（推荐，双击即用，按需只导一张）**：在终端交付包的 `bin\` 子目录**右键以管理员运行 `export_shots.cmd`**。它自动定位保管库并列出存证总数，然后：

- **只导出其中一张**：按提示输入存证 ID（如 `NG_20261011_180734_705d`，控制台可复制）→ 只解密这一张，秒完成。
- **导出全部**：直接回车。
- 也支持把 ID 或 `.ngs` 文件作为参数传入（拖到脚本上即可）。

导出结果为 **PNG**（保持"年\月\日"结构）并自动打开所在文件夹。

**方式二（命令行，需管理员）**：
```
WatermarkClient.exe /exportshotv "Vault\2026\10\11\NG_xxx.ngs" out.png   解密单个（保管库相对路径）
WatermarkClient.exe /exportshot  <绝对路径.ngs> <输出.png>                解密单个（绝对路径）
WatermarkClient.exe /exportshots                                          整库批量 → 桌面（无参默认）
WatermarkClient.exe /exportshots "<保管库>" "<输出目录>"                    整库批量到指定目录
WatermarkClient.exe /vaultpath                                            打印保管库路径
```

控制台「审计日志」页签中：
- 顶部**存证统计条**显示「存证 N 张 · 合计 X MB · 最新时间」，点「只看存证」一键筛出全部存证事件。
- 审计表每个表头可切换升/降序；表头第二行可分别筛时间、终端、用户、事件、详情和策略。列筛选/排序作用于当前已加载页；查更早历史请用日期/终端查询并翻页。
- 每条 `shot_archived` 事件以专用样式展示 shotId / 大小 / 路径 / sha256 摘要，并有**「复制解密命令」**按钮（生成 `/exportshotv` 命令，粘到管理员命令行执行即可定位那一张）。
- 管理员按需取回完成后，PNG 在控制台点击会以浏览器内联方式预览；浏览器仍可另存图片。自动同步默认关闭，以免默认集中传输屏幕内容并占用全网带宽/服务器空间；需要启用时到「策略中心」→「截图存证与取回策略」，确认 `shot_vault` 开启，将「截图自动同步到服务端」设为开启，再点「保存存证策略并全网下发」。SYSTEM 服务随机错峰 5~60 分钟启动并每轮上传 1 张密文（成功后 15~45 分钟再传，失败后 15~60 分钟重试），服务端最多并行解密 2 张，保存终端/IP/截图来源元数据供检索。
- 搜索框支持按 shotId / 设备 / 用户 / 已同步截图的 IP 和类别检索。

### 会话客户端无响应自恢复

会话模式保留消息泵与 UI 看门狗。若键盘钩子或 Win32 消息处理连续卡住 4.5 秒，会话客户端会以退出码 73 退出；UI 停滞也有独立退出路径。SYSTEM 服务发现会话子进程消失后按监督退避重新拉起。该机制避免卡死进程长期占用键盘钩子，但无法替代 XP/Win7 现场日志和恢复时延验收。

### 溯源建议
- 服务端保留的 shotId 与终端保管库 `Vault\年\月\日\` 一一对应；管理员在任意机器上运行 `WatermarkClient.exe /exportshotv <路径> out.png` 即可解密（密钥内置，与终端无关）。
- 如需服务器集中归档，可启用策略中心的自动同步；传输的是密文，服务端解密后供管理员按需预览。同步按设备错峰，首次可能需要较长时间覆盖全网。

---

## 目录结构说明（每个文件夹是干什么的）

| 路径 | 是什么 | 你需要动它吗 |
|------|--------|-------------|
| `build_all.bat` | **编译脚本**：调系统内置 .NET 3.5 编译器生成单个 `WatermarkClient.exe`、构建辅助校验器与服务端，并把脚本、页面部署进 `release/` | 要改服务器 IP/端口/卸载密码或服务名时，通过构建参数设置 |
| `build_server_linux.bat` | **Linux 服务端编译脚本**：调 .NET 8 SDK 产出 `release/server/linux-arm64/NetGuardServer` 并自动打包 `release/NetGuard-server-linux-arm64-v3.0.zip` | 编译麒麟 V10 服务端时运行 |
| `server-dotnet/` | **.NET 8 服务端工程**（直接链接 `WatermarkServer.cs` + `ConfigBaked.cs`，与 Windows 交付线共用同一份源码） | 不需要 |
| `tests/` | 只读部署冒烟脚本（`server_smoke.sh`，检查版本/策略/登录页/TCP 四项） | 可选 |
| `client/` | **单 exe 客户端源码与专属测试入口**：`WatermarkClient.cs` 负责双模式分派，水印、服务、剪贴板取证源码由构建清单合并编译 | 客户端改造与测试以该目录为单元 |
| 根目录共享 `*.cs` | **客户端/服务端共享源码**：Watch v1 协议与策略缓存、ScreenVault、EvidenceCrypto、StoragePaths 等；服务端入口也保留在根目录 | 不需要 |
| `ConfigBaked.cs` | **构建产物**：由 `build_all.bat` 每次运行自动生成，装着"烘焙进 exe 的参数"（服务器地址、端口、卸载密码哈希、exe 名称） | **不要手改**（下次构建会覆盖） |
| `console/` | **控制台页面源码**（单文件 `index.html`，零外链）。构建时被复制到 `release/server/` | 不需要 |
| `templates/` | **部署脚本模板**（GBK 编码，中文 Windows 的 cmd 才能正确显示中文）。构建时被复制到 `release/client` 与 `release/server` | 不需要改；要改脚本请改这里（改完重新构建） |
| `setup/` / `build_setup.bat` | （已移除）历史上用于生成单文件 Setup.exe；v3.0 起交付方案为直接分发 `release/client/` 文件夹 + 右键管理员运行 `install.cmd` | — |
| `version.txt` | **唯一版本号来源**：`build_all.bat` 读取它并生成 `release/VERSION.txt` | 发版改版本号时只改这里 |
| `release/` | **构建产物，真正要用的东西**：`release/client/` 发给员工，`release/server/` 放服务器 | **是**，部署就用这里 |
| `unblock_files.bat` | 小工具：从网上下载/解压后文件会被 Windows 标记"来自网络"导致 exe 打不开，双击它一键解除标记 | 可选；文件打不开时用 |
| `README.md` / `使用手册.md` / `CHANGELOG-v3.0.md` | 文档：快速上手 / 功能全说明 / 版本变更记录 | 阅读用 |

**一句话理解流水线**：

```
   client/*.cs + 共享 *.cs + ConfigBaked.cs ──build_all.bat ──►  release/client/NetGuardSetup.exe（仅构建辅助）
                                    （编译）  release/client/bin/*.exe（1 个常驻 exe + 1 config）
   templates/install.cmd ─────────────────►  release/client/install.cmd（根目录）
   templates/uninstall/diagnose/export_shots.cmd ──►  release/client/bin/*.cmd
   console/index.html ──────────────────────►  release/server/index.html

   员工只拿 release/client（含 bin\ 子目录，整个文件夹原样分发）；服务器只放 release/server。
   注：NetGuardSetup.exe 仅构建期保留，标准交付包不包含它或其 .config。
```

> `templates/` 与 `release/*.cmd` 内容一致（前者是"源"，后者是"复制品"）。**改脚本请改 `templates/` 再重新构建**，否则下次构建会用模板把你直接改在 `release/` 的修改覆盖掉。

---

## 八、终端分组与规模化管理（v2.21）

5000+ 终端不再"一屏糊在一起"。按 IP 段或计算机名前缀把终端自动归类，然后分类查看、按组统计、按组下发策略。

### 定义分组
控制台「终端管理」页 → **终端分组管理**，每行一个分组，格式：
```
名称|类型|匹配|颜色|备注
信息中心|ip|175.16.|#2456e6|综合部门
保密部门|ip|17.15.|#c0392b|涉密
财务部|host|PC-FIN-|#b9770e|
```
- 类型 `ip`：按客户端 IP **前缀**匹配（`175.16.` = 175.16.* 全部终端）
- 类型 `host`：按**计算机名前缀**匹配（`PC-FIN-` = 所有 PC-FIN- 开头的机器）
- 颜色用于分组标签着色，备注可留空
- 保存后**立即按新规则重新归类**（终端无需重启，下次心跳即生效）

### 用它做什么
| 能力 | 说明 |
|------|------|
| **分组实况条** | 终端管理页顶部一排分组卡片，显示「在线 N/总数 · 滞后 M」，点一下只看该组；有"未分组/全部显示" |
| **分组筛选** | 工具栏"分组"下拉，与搜索/状态/策略筛选叠加使用 |
| **分组列** | 终端列表新增"分组"列（带颜色标签）；搜索框可直接搜分组名 |
| **CSV 导出** | 一键导出当前筛选结果为 CSV（含分组列），便于上报/盘点 |
| **一键按组下发策略** | 分组卡片上点 **一键下发** → 直接在下拉里选一条已保存策略 → 点"立即下发到该组"，**该组终端 6 秒内统一切换**；已下发过的组会显示 `已定向` 徽标。旁边还有 **填入清单**，把匹配式填进定向策略表单由你手工微调 |

### 定向策略支持"整组匹配"（v2.21 新增）
定向策略清单里除了精确的计算机名/用户名/IP，现在还支持：
- `ip:175.16.*` —— 该网段全部终端
- `host:PC-FIN-*` —— 该前缀的全部机器

匹配优先级（由特异到宽泛）：**精确 deviceId / 精确计算机名 &gt; 精确用户名 &gt; 精确 IP &gt; `dept:` 部门标签 &gt; `ip:` 网段 &gt; `host:` 前缀**（同类前缀取最长匹配；`dept:` 以 deviceId 为键，见「终端管理」`+ 部门`）。
因此既可以给整组一个默认策略，又能给组内个别机器单独"开小灶"，互不冲突。

> 分组定义存 `release/server` 运行目录下的 `watermark_groups.json`（行式文本，也可手工编辑后重启服务）。

### 勾选式跨部门下发（精确 deviceId）

想给 50 个部门里「同部门不同人不同策略」，不必新增分组或改解析器：一条**已保存策略 = 一条定向规则**，勾选产生的精确 `deviceId` 令牌累积进该规则 `scope`。`deviceId` 来自「终端管理」终端列表（`GET /api/clients`），**不是**计算机名、用户名或 IP；精确 deviceId 优先于 `dept:` 部门标签与 `ip:`/`host:` 分组前缀，因此同部门的不同人可以用不同策略。

流程（全在「终端管理 / 终端与分组」页，不新增页签或弹窗）：

```
部门下拉 / 搜索 / 分组 / 状态 / 策略筛选（可组合）
  → 勾选终端（或「全选筛选结果」，作用于全部筛选结果，不只是当前 100 行分页）
  → 选择条里选一条已保存策略
  → 【应用到勾选终端】/【取消定向指派】
  → confirm 显示台数、策略名、冲突台数
  → POST /api/targeted/dispatch（管理员 X-Admin-Token）
  → 成功后自动刷新定向策略列表与终端列表
```

- 请求体 `{"policyId":"<已保存策略 id>","deviceIds":["PC-001",...],"mode":"assign"|"unassign","steal":true|false}`；响应 `{"success":true,"policyId":..,"count":N,"scopeCount":M,"rev":R,"stolen":[...]}`。
- `assign`：目标规则（`id==policyId`，不存在则按稀疏差异覆盖新建）`scope = 旧令牌 ∪ 勾选 deviceIds`，保留 `dept:`/`ip:`/`host:` 组级默认令牌。勾选「从其它策略移出」即 `steal=true`，一次事务把冲突终端从其它规则移出；不勾选时同 deviceId 已在别的规则里则返回 **409** `{"success":false,"error":"conflict","conflicts":[...]}`，整批不写状态，控制台显示冲突明细并保留勾选集。
- `unassign`：从所有规则的精确令牌中移除这些 id（不需要 `policyId`），组级默认保留，终端回落到部门/分组默认。
- 上限与净化：单次 ≤1000 ids、每条规则 ≤5000 个精确令牌、≤64 条规则、body ≤256KB；令牌 `Trim().ToLowerInvariant()`，拒绝空串、>128 字符、含 `, ; \n \r |` 或空格、`:` 前缀的 id（`invalid_device_id` / `selection_too_large` / `invalid_json` / `invalid_mode` / `policy_not_found` 均 400）。一个精确 deviceId 最多出现在一条规则的 scope 中。
- 一次批量 = 一次 `_policyRev++` + 一次 `SaveTargetedPolicies()` + 恰好一次 Watch v1 发布 + 一行 `watermark_policy_history.jsonl`；`watermark_policy_ui.json` 不被新端点写入，不改两条解析器与 manifest 校验和，客户端仍为现行单 exe。
- 同 pass 内按定向规则列表顺序「先定义先命中」，列表顺序不被本功能重排。**分组**（IP/主机名前缀）、**部门标签**（`dept:`，以 deviceId 为键）、**精确选人**（deviceId）是三个不同概念。
- **不是推送**：仍靠下一次心跳（4.5-6 秒，控制台文案 ≤6 秒）/ 30 秒 KV 拉取。结果立即持久化在 `watermark_policies.json`，离线、已卸载、从未上线终端只有下次上报才取到；`POST /api/clients/{id}/sync` 只是状态回显。一次批量会 bump 全局 rev，全网默认终端会短暂显示「滞后」，与既有定向下发行为一致。
- **安全边界如实说明**：legacy `/api/clients/heartbeat` 与 `GET /api/policy` 在 `IsPublicEndpoint` 白名单内、身份自报且免认证，精确选人**不能当作「已认证下发」**；可信身份路径是 Watch v1 的 HMAC 通道。新端点位于 `CheckAdminToken` 之后，需要管理员令牌。
- **能力边界**：勾选集只在浏览器会话内（`fleetState.checked`），不是命名/可复用对象；没有「保存选人组」或「整批撤销」。被 `steal` 移出的其它规则范围变化只在 `stolen` 响应与日志可见；回滚沿用既有局限（历史是 full flat，会把稀疏差异覆盖冻成近全量，且只恢复一条规则）。

---

## 九、截图存证保留策略（v2.21）

存证在客户端是 **PNG → GZip 压缩 → AES-256 加密**后落盘，占盘很小；但仍提供**双策略自动清理**（服务端下发，终端执行）：

| 策略键 | 默认 | 含义 |
|--------|------|------|
| `shot_vault_max_mb` | 512 | 容量配额（50~10240 MB），超出从**最旧**开始删 |
| `shot_vault_days` | 90 | **保留天数**（0 = 只按容量清理，不按时间删），超期即删 |
| `shot_vault` | on | 存证总开关 |

例：只留 2 个月 → 在策略里写 `shot_vault_days=60`；想留 3 个月就写 `90`。
清理由 SYSTEM 服务每 5 分钟执行一次（服务有权限，普通用户没有），并在服务日志里记录：
`[Vault] retention 90d: removed N expired screenshot(s).`

---

## 十、文件清单

### 客户端 (release/client/)
客户端交付包含 **1 个 exe + 1 个 config**，以及下表脚本与版本文件；根目录只放 `install.cmd`，常驻 exe、CLR config 与运维脚本都在 `bin\` 子目录（整个文件夹照原样分发，`bin\` 必须随包）：

**根目录（`release/client/`）**——安装入口：

| 文件 | 说明 |
|------|------|
| install.cmd | 一键原地安装（自动提权、校验并部署单 exe/config、注册服务、清理旧三 exe 自启残留、失败回滚）；运行时文件从 `bin\` 子目录取 |

标准交付包不再包含 `NetGuardSetup.exe` / `NetGuardSetup.exe.config`；它们仅在构建目录保留，供确实需要显式 `/dest` 时校验目的地。

**运行时目录（`release/client/bin/`）**——单客户端 exe、config 与运维脚本：

| 文件 | 说明 |
|------|------|
| WatermarkClient.exe | 唯一客户端 exe：`--service` 为 SYSTEM 服务角色；无参/`--session` 为会话水印与剪贴板取证角色；兼作取证导出工具 |
| WatermarkClient.exe.config | 运行时配置（CLR v2.0 优先、v4.0 回退与未处理异常策略） |
| _version.cmd | 构建期生成的版本号（NG_VERSION）与卸载密码哈希（NG_UNINSTALL_HASH），install/uninstall 运行时读取 |
| uninstall.cmd | 管理员卸载（需输入卸载密码，当前默认构建密码见安装节） |
| diagnose.cmd | 一键诊断（服务状态/单客户端进程/策略/日志/存证目录统计） |
| export_shots.cmd | 调用 `WatermarkClient.exe` 导出机器保管库/用户暂存存证为 PNG，仅显式运行时产生明文 |

服务改名部署时 `build_all.bat` 生成的 `_names.cmd` 同样位于 `bin\` 子目录；固定 7 文件 bundle 不接受改名构建。

### 服务端 (release/server/)
随盘分发文件：
| 文件 | 说明 |
|------|------|
| WatermarkServer.exe | 策略管理 + TCP 广播 + Web 控制台 |
| index.html | 管理控制台页面 |
| login.html | 管理员登录页（零外链） |
| start_server.cmd | 启动服务端（自动 UAC 提权） |
| start_server.sh | Linux 启动脚本（原生 NetGuardServer/Mono 自动选择） |
| netguard-server.service | systemd 服务单元（Linux） |
| linux-arm64/ | 麒麟 V10 原生单文件目录：NetGuardServer + 上述 4 个文件（共 5 文件，另打包为 `release/NetGuard-server-linux-arm64-v3.0.zip`） |

服务启动后运行时生成（不入发布包）：`logs\server_yyyyMMdd.log`（运行日志，v2.29 起按天一个文件、保留 90 天，控制台「运行日志」页签可按重点操作筛选）、`admins.json`（管理员账号配置）、`watermark_config.json`（当前全网策略）及各策略/审计/终端数据文件。

## 十一、客户端自检 / 错误上报（v2.26 新增）

- **做什么**：`WatermarkClient.exe --session` 保留自检线程，每 60 秒检查本机 NetGuard 运行状况并增量上报错误日志与健康信息；不新增独立 Guard 进程。
- **上报什么**：
  - 错误：安装目录 `audit` 目录下 guard_error.log / overlay_error.log / client_error.log / overlay_wda.log / service_error.log（存在才读），以及服务日志中含 FAIL / ERROR / Exception / 异常 / 失败 的行；
  - 健康：会话水印进程是否运行、会话客户端内存占用、已运行分钟数、当前截图策略、安装模式、客户端版本。
- **去重与限额**：同来源+级别+消息前 200 字，24 小时内只报一次；本地待发队列上限 200 条 / 256KB，超限丢最旧；单次每文件最多读 64KB、最多取 30 条，消息截断 1000 字。
- **接口**：终端 `POST /api/client/errors`（免登录、只写不读，body ≤256KB / ≤100 条）；控制台 `GET /api/client/errors?limit=200`（需管理员登录）。
- **控制台查看**：
  - 「审计日志」页底部「客户端自检与错误上报」卡片：今日/总数/涉及设备统计 + 最近 200 条明细（时间/设备/用户/来源/级别/消息，可展开/复制），页签激活且页面可见时每 30 秒刷新；「只看客户端错误」按钮可把上方审计事件表切到 `client_error` 过滤；
  - 「终端管理」状态列健康点：绿=正常、黄=24h 内有错误、红=水印进程未运行（鼠标悬停看详情）；服务端未返回健康数据时不显示。
- **保留期**：客户端错误文件随审计按 30 天 / 容量上限清理。排查时优先看控制台卡片，其次看终端 `audit` 目录下的原始日志与 `error_report_state.txt`。
- **注意**：需要客户端与服务端均为 v2.26+ 才会产生数据，旧客户端不会上报。

## 十二、B 批性能优化（v2.26）

- **控制台**：终端页轮询 10 秒（原 5 秒）、审计页 15 秒（原 10 秒）、客户端错误 30 秒；页面切到后台自动暂停轮询，切回立即刷新一次；首屏由 9 个并发请求改为「先摘要+策略、再分组串行」；终端列表只渲染当前页 100 行（健康点也只算当前页）——5000 台规模下打开/切换页签更流畅、服务端瞬时压力更低。
- **客户端常驻**：水印重绘改为 tile 缓存 + 帧缓冲复用（模板不含时间且参数未变时不再重绘）；背景亮度采样降频到 10 秒且只在需要自动配色时才采样；WDA 调用去重（失败 30 秒退避）；服务监督沿用「一次进程快照 + 内存过滤」。单 exe 合并后这些优化保留，但旧三进程的 CPU/内存数字不能直接当作新单 exe 实测值。
- **服务端**：/api/clients 等热路径加内存快照/结果缓存、策略 KV 文本按版本预生成；审计与客户端错误文件按 30 天 / 容量上限滚动清理，避免长期运行膨胀。
- 以上优化包含在 v2.26 源码中，按常规流程重新构建并发布客户端/服务端；控制台页面随 `release/server/` 更新，浏览器刷新即生效（页面已禁用缓存）。

## 十三、服务端文件日志与「运行日志」页签（v2.27 新增）

- **日志文件**：服务端程序目录下 `logs\server_yyyyMMdd.log`，按天一个文件（如 `logs\server_20261029.log`），UTF-8 逐行追加；完整日志落在文件里，不再是只看 CMD 窗口。
- **编码提示**：日志为 UTF-8（无 BOM）；Win7 记事本可正常打开，Windows XP 自带记事本可能显示乱码，请用 Notepad++ / VS Code / 浏览器「运行日志」页签查看。
- **保留策略**（v2.29）：**每天一个文件，不设单日大小上限，保留 90 天**；启动时清理 90 天前的日志，不再按 200MB 总量提前删除。
- **CMD 窗口**：默认启动窗口只显示**启动过程 + 警告/错误**（INFO/DEBUG 不再刷屏）；排查问题先看控制台对应页签，或直接打开对应日期的日志文件。
- **控制台「运行日志」页签**（第 6 个页签，位于「部署与安全」之后）：
  - 顶部筛选：级别（ALL/DEBUG/INFO/WARN/ERROR）、类别（ALL/STARTUP/HTTP/AUTH/ADMIN/POLICY/HEARTBEAT/AUDIT/EVIDENCE/CLIENT/MAINT/TCP/SECURITY）、日期（8 位 `yyyymmdd`，留空=服务端当天）、关键字（匹配消息内容）、**重点操作**（只看登录/权限/策略/取证/维护/安全，排除心跳/普通 HTTP/TCP 噪声）；回车或点「刷新」立即查询，「清除筛选」一键复原。
  - 「自动刷新（10 秒）」默认开启：仅当本页签激活且浏览器页面可见时请求，页面切到后台自动暂停，切回立即刷新；与审计/终端轮询互不影响。
  - 表格按**最新在前**显示时间 / 级别 / 类别 / 消息；级别着色（ERROR 红、WARN 黄、INFO 绿、DEBUG 灰），超过 300 字的消息可「展开/收起」「复制」。
  - 统计行显示「共 N 行 / 当前筛选 M 条 · 日期 · 最后刷新」；文件尚未生成时提示「日志文件尚未生成（服务端启动后产生）」。
- **接口**：`GET /api/logs?limit=500&level=INFO&category=POLICY&q=关键字&date=yyyymmdd&scope=ops`，需管理员登录（携带 `X-Admin-Token`）；`level`/`category` 为空或 `ALL` 表示全部，`q` 空不过滤，`scope=ops` 只看重点操作，`limit` 上限 2000。
- **降级**：服务端仍是旧版（无 `/api/logs`，返回 404）时，该页签显示「接口不可用 / 服务端可能为旧版」，不影响其它页签与终端；升级 `WatermarkServer.exe` 后刷新浏览器即可。

## 十四、C 批：Win7 客户端无响应 + 运行日志交付（v2.27）

- **Win7 偶发“应用程序无响应”**：会话模式的 IP/MAC 网络枚举与工作集回收已移出 UI 线程；UI 看门狗在卡顿 >4.2 秒时退出会话客户端，由 SYSTEM 服务按监督策略重新拉起，`audit\overlay_error.log` 记录 `[Hang] lastOp=...` 明细。升级只需替换并重新安装新的 `WatermarkClient.exe` 与 `.config`，不再分别更新 Overlay/Guard/Service 三个 exe。
- **服务端运行日志**：见第十三章；默认 CMD 只显示启动 + WARN/ERROR，完整日志在 `logs\server_yyyyMMdd.log`，控制台“运行日志”页签可按级别/类别/日期/关键字筛选。
- **验证**：现行构建编译单 exe 客户端、构建辅助校验器与服务端；Win7 RTM VM 仅安装与水印出现已实测，监督复活与重启自启待用户回传。其它 XP/Win7/Win10/11 现场组合、长时间运行与具体性能仍须验收。
- **注意**：release 烘焙的服务器地址见 `release\VERSION.txt` 的 `Server baked` 行（当前为 `20.8.254.57`）；生产分发前核对是否为现场 IP，不一致则重跑 `build_all.bat`。

## 十五、安装位置与数据目录（v2.28 历史；v3.1 起存储已取代为"用户暂存 + 机器保管库"）

> **v3.1 现行**：截图暂存在**当前用户** `%LOCALAPPDATA%\NetGuard\Evidence\Staging`，机器保管库固定在 `%ALLUSERSPROFILE%\NetGuard\Vault`，不再使用 `<安装目录>\data\screens` 与 `<安装目录>\data\Vault`（历史段保留在下，仅作背景）。

### 15.1 安装位置
- 未显式指定目的地时，`install.cmd` 直接在脚本所在文件夹**原地安装**，不再执行 D 盘优先或其它默认目录探测；如需其它位置，显式 `/dest` 才沿用共享校验流程。
- `/user` 安装模式已退役；不再使用 `%LOCALAPPDATA%\NetGuardWatermark` 作为用户模式默认目录，也不探测数据盘。旧用户模式安装须先按提示卸载，再以管理员安装。
- 显式 `/dest` 仍要求 `NetGuardSetup.exe` 在脚本旁用于目的地校验；标准原地安装不调用它，因此交付包无需携带该 exe。
- 可用参数指定：`install.cmd /dest:D:\NetGuardWatermark`（必须是盘符绝对路径）。
- 安装目录主 ACL 为"用户只读"，普通用户不能替换 exe；`audit` 仍允许当前用户写入；管理员安装会在服务启动前创建并加固机器保管库（断继承，仅 SYSTEM+Administrators 完全控制），且不预写任何用户暂存目录（暂存由 `WatermarkClient.exe --session` 运行时创建）。

### 15.2 数据目录（v3.1 现行）
| 数据 | 路径 |
|---|---|
| 截图暂存（加密 .ngs，当前用户，通常约 3 秒窗口；用户注销后延长到下次可解析会话） | `%LOCALAPPDATA%\NetGuard\Evidence\Staging\年\月\日\` |
| 机器保管库（SYSTEM 独占） | `%ALLUSERSPROFILE%\NetGuard\Vault\年\月\日\` |
| 服务日志 | `<安装目录>\data\logs\service_log.txt` |
| 自愈备份 | `<安装目录>\backup\` |
| 客户端审计/错误日志 | `<安装目录>\audit\` |

### 15.3 旧数据迁移规则（v3.1）
- 服务启动后把旧根下的加密证据一次性迁入机器保管库：旧 `exe\screens`、当前安装根与**安装器记录的旧根**（`HKLM\SOFTWARE\NetGuard\MigrationSourcePath`——安装器在覆盖 `InstallPath` 前写入，两处注册表视图同写）下的 `data\screens` 与 `data\Vault`、旧 `ProgramData\NetGuard\Vault`。
- 每个文件走**校验复制**（复制后 SHA-256 一致才删源）；同名不同内容的文件两边都保留待人工比对；联接/重解析点绝不跟随。
- **迁移完整成功才由服务清除 `MigrationSourcePath` 标记**；安装器与回滚路径都不清除。任何一步失败下一轮幂等重试，绝不丢源、不重复。

### 15.4 卸载
`uninstall.cmd` 删除程序、注册表与服务，**保留**机器保管库、各用户暂存目录、安装目录 `data` 与旧根数据（含历史证据）；卸载结束会逐条提示残留位置，需要彻底清除时由管理员手动删除。

### 15.5 升级事务
- 升级前先备份旧程序到 `<安装目录>\rollback`；
- 不再先 `sc delete`，改为保留服务注册、只 `sc config` 更新 binPath；
- 复制/注册失败时还原旧程序、恢复旧 `InstallPath`、重启旧服务；
- 安装目录从 C: 换到 D: 时，旧 C: 安装不会被覆盖，回滚会回到旧路径；换目录前的旧根通过 `MigrationSourcePath` 记录，证据由服务迁移（15.3）。


## 十六、v2.28 补充：单安装包、日志 90 天、审计历史查询

- **分发方式（现行单 exe）**：直接分发 `release/client/` 文件夹（**1 个 exe + 1 个 config** + `_version.cmd` + install/uninstall/diagnose/export_shots 四个脚本；根目录只保留 `install.cmd`，`WatermarkClient.exe`、`.config` 与运维脚本收在 `bin\` 子目录，整文件夹含 `bin\` 原样分发）。单 exe 以 `--service` 和 `--session` 双角色运行。**标准交付包不再包含 `NetGuardSetup.exe` 或其 `.config`**，它只在构建目录保留供显式 `/dest` 使用；v2.28 旧 GUI 单文件安装包不恢复，当前 `NetGuardClientSetup.exe` 是专供管理员/SYSTEM 终端推送的 7 文件 bundle，两者不是同一入口。
  - 交互安装：把整个文件夹拷到终端并解压，**右键"以管理员身份运行" `install.cmd`**，确认 UAC 后就在解压目录原地安装。
  - 脚本安装：与交互入口相同，无需安装向导。
  - 静默推送：SCCM / 域启动脚本 / 管理软件执行 `install.cmd /silent`。
  - 显式 `/dest:` 自定义目录仍依赖 `NetGuardSetup.exe` 校验，仅限需要时把该 exe 放到脚本旁；标准原地安装不调用它。
  - 安装完成后不需要任何常驻快捷方式/托盘程序：水印由 SYSTEM 服务按登录会话拉起，用户只需使用电脑。
  - 修复/升级：用新包的 `install.cmd` 在终端重新安装即可原地升级，保留 `<安装目录>\data` 截图证据。
  - 卸载在交付包的 `bin\` 子目录运行 `uninstall.cmd`（需卸载密码；它不会复制进安装目录）。
- **服务端日志**：每天一个 `logs\server_yyyyMMdd.log`，不再按单日 200MB 滚动，保留 90 天；启动时只清理 90 天前日志。控制台「运行日志」页签支持级别/类别/日期/关键字 + **重点操作** 筛选（`scope=ops`）。
- **审计历史查询**：`GET /api/audit/events` 在带 `date`/`device`/`type`/`q`/`offset` 时从审计 `watermark_audit_yyyyMMdd.jsonl` 服务端过滤+分页（`stats.total/returned/hasMore`），不再受 20k 内存环限制；控制台审计页增加“历史日期、终端名、上一页/下一页”。截图存证查询用 `GET /api/shots?date=...&device=...&q=...&offset=...`（只返回 shot_archived 元数据，图像仍在终端保管库，按 shotId 取证）。
- **注意**：`release` 烘焙的服务器地址见 `release\VERSION.txt` 的 `Server baked` 行（当前为 `20.8.254.57`），生产分发前核对是否为现场 IP，不一致则重跑 `build_all.bat`。`release\VERSION.txt` 的构建清单含 **6 个 SHA256** 条目（`WatermarkClient.exe` + 其 `.config` + 构建辅助 `NetGuardSetup.exe` + 3 个服务端文件）；标准交付包只取其中实际随包的文件逐条核对，`NetGuardSetup.exe` 不再随包分发，仅限显式 `/dest` 需要时使用。

## 十七、v2.29：银河麒麟 V10 服务端、日志/数据独立目录、截图存储 ACL 自愈

面向 5000 台规模（主力终端 Windows 7 与 Windows XP）的可靠性批次，共四项：

### 17.1 银河麒麟 V10 服务端支持（原生自包含 + 路径加固）

- **新增 .NET 8 原生自包含发布线**：`build_server_linux.bat` 产出 `release/server/linux-arm64/NetGuardServer` 单文件（约 70MB，linux-arm64 飞腾/鲲鹏通用），麒麟侧**零运行时依赖、拷贝即跑**——针对"ARM64 + 纯离线内网"设计（Mono 官方无 ARM64 离线包、EPEL aarch64 RPM 与麒麟 glibc 2.28 冲突，Mono 路线在 ARM64 麒麟上不可行）。工程 `server-dotnet/NetGuardServer.csproj` 直接链接 `WatermarkServer.cs` + `ConfigBaked.cs`，与 Windows .NET 3.5 交付线共用同一份源码，无代码分叉。
- **数据文件全部改为绝对路径锚定**：`watermark_config.json`、`watermark_policies.json`、`watermark_groups.json`、`watermark_policy_ui.json`、`watermark_policy_history.jsonl`、`watermark_audit_yyyyMMdd.jsonl`、`watermark_clients.json`、`policy_state.json`、`admins.json`、`evidence/` 全部锚定到数据根目录。旧版用相对路径依赖进程工作目录，若在麒麟上不经过 `start_server.sh` 直接启动，会把配置/审计写进错误目录并重建默认策略；v2.29 起无论从哪里启动都写到固定位置。
- **`NG_LOG_DIR` / `NG_DATA_ROOT` 环境变量**（见上表）：日志与数据可分别指向独立持久卷（如 `/var/log/netguard`、`/var/lib/netguard`），systemd unit 已内置注释行。日志本身按天落盘、保留 90 天的策略不变——这满足"日志记录可存储"的审计要求，且控制台「运行日志」页签读取同一目录。
- **启动自检日志**：启动时记录 `os=`、`runtime=`（Mono/.NET）、`rootDir=`、`logDir=`，麒麟现场排障一眼确认环境与落盘位置。
- 部署步骤与现场验收清单见「Linux 服务端」一节。

### 17.2 修复：保管库父目录 ACL 加固弄坏截图暂存（v2.28 回归）

v2.28 把保管库从 `C:\ProgramData\NetGuard\Vault` 迁到 `<安装目录>\data\Vault` 后，服务仍沿用 v2.19 的"父目录 Users 只读（可继承）"加固——该继承 ACE 会传播到 `data\screens`（Guard 以登录用户身份写入的截图暂存目录），在手工升级、ACL 丢失等安装器未授权的机器上，新截图加密文件会**全部写入失败**。

v2.29 的修复：

- 服务不再加固 `data` 根目录（保管库自身的 SYSTEM/Admins 独占 DACL 已足够阻止删除/重命名，`data` 根由安装器负责）；
- 新增 `EnsureStagingWritable()` 自愈：每次启动检查 `data\screens` 是否对 Users 有写权限，没有则补授显式 Modify ACE（幂等）——被旧版污染过的机器升级后自动恢复可写；
- 该修复对正常 install.cmd 安装的机器无副作用（安装器本来就授予了 Users Modify）。

### 17.3 截图存储位置（v2.29 历史，v3.1 已取代）

v2.28/v2.29 的 `.ngs` 曾存于安装目录（暂存 `<安装目录>\data\screens`，保管库 `<安装目录>\data\Vault`）。**v3.1 起已取代**：暂存固定在当前用户 `%LOCALAPPDATA%\NetGuard\Evidence\Staging`，机器保管库固定在 `%ALLUSERSPROFILE%\NetGuard\Vault`，与安装目录位置解耦——安装目录在 C: 还是 D: 都不影响证据路径；旧数据由服务经校验复制一次性迁移（见第十五章 15.3）。v2.29 针对安装目录暂存的 ACL 自愈（17.2）随之退役，新暂存目录在用户 profile 内、用户天然可写。

### 17.4 构建注意（重要）

本机若未安装 .NET Framework 3.5，可用 `set NG_ALLOW_CLR4=1` 用 v4 编译器做**本机验证构建**，产物清单 `release\VERSION.txt` 会如实标注 `Compiler: .NET 4.x`。**CLR4 产物需要 .NET 4.x 运行时，不可发给 XP/仅装 3.5 的 Win7 终端**——正式对 5000 台分发前，必须在装有 .NET 3.5 的机器上（控制面板→启用或关闭 Windows 功能→勾选 .NET Framework 3.5）重跑 `build_all.bat`，并确认清单里编译器一行为 .NET 3.5。

### 17.5 Linux 原生服务端构建（build_server_linux.bat）

在 Windows 编译机上运行 `build_server_linux.bat`（需 .NET 8 SDK，用户目录安装即可：官方安装脚本下载地址 `https://dot.net/v1/dotnet-install.ps1`——离线内网请提前在有网环境下载后拷入编译机，再执行 `powershell -File %TEMP%\dotnet-install.ps1 -Channel 8.0 -InstallDir "%LOCALAPPDATA%\Microsoft\dotnet"`；脚本自带 SDK 五级探测，找不到会暂停提示）。产出：

- `release\server\linux-arm64\NetGuardServer`——linux-arm64 自包含单文件（飞腾/鲲鹏通用），拷到麒麟 `chmod +x` 即跑，零运行时依赖；
- 同源代码同时发布 win-x64 自包含版用于本机冒烟（已验证 v2.29 全部端点 + NG_LOG_DIR/NG_DATA_ROOT 行为与 .NET 3.5 版一致）。

麒麟交付物：`release\NetGuard-server-linux-arm64-v3.0.zip`（内含 NetGuardServer、start_server.sh、netguard-server.service、index.html、login.html 五个文件）。

### 17.6 编译机搬家（v3.0.13 便携离线构建）

`build_server_linux.bat` 支持把整套编译环境随仓库一起拷到**任何一台 Windows 电脑**离线编译，零安装：

| 拷什么 | 从 | 到（仓库本地，已 gitignore，勿提交） |
|---|---|---|
| .NET 8 SDK（约 727MB） | `%LOCALAPPDATA%\Microsoft\dotnet` | `<仓库>\dotnet\` |
| NuGet 包缓存（约 471MB，含 linux-arm64 运行时包） | `%USERPROFILE%\.nuget\packages` | `<仓库>\nuget-cache\` |

- 脚本探测顺序：**NG_DOTNET 环境变量 → 仓库 `dotnet\` → LOCALAPPDATA → ProgramFiles → 遍历用户 → PATH**；
- NuGet 缓存：**NG_NUGET_PACKAGES 环境变量 → 仓库 `nuget-cache\` → 默认用户目录**（无缓存时首次发布需联网下载 linux-arm64 运行时包，缓存就位后全程离线）；
- 也可以用环境变量显式指路：`set NG_DOTNET=D:\dotnet\dotnet.exe` + `set NG_NUGET_PACKAGES=D:\nuget-cache`。
- 脚本为纯 ASCII（英文注释），任何 Windows 代码页下双击即可运行；每步有进度、全部退出路径 pause。

## 十八、银河麒麟 V10 客户端（阶段 0/1 基础 + 阶段 2 水印与批推）

阶段 0/1 交付的是**无界面原生客户端核心**：`client-dotnet/`（.NET 8，与 Windows .NET 3.5 交付线共享 `WatchV1Protocol.cs`/`EvidenceCrypto.cs` 源码）提供能力自检（`--self-check`/`--version`）、机器级策略/凭据存储、logind 会话身份、Watch v1 客户端网络栈与可离线发布的自包含包。**阶段 0/1 核心本身不是完整 X11 水印客户端，无 X11 可见水印**；阶段 2 新增独立水印守护、事件取证与批推交付，但真机验收完成前不得据此宣称水印已经生效。设计文档见 `docs/superpowers/specs/2026-11-18-kylin-client-adaptation-design.md` 与 `docs/superpowers/specs/2026-12-15-kylin-watermark-daemon-and-batch-push-design.md`。

### 18.1 构建（build_client_kylin.bat，仅产出 client-dotnet\publish）

在 Windows 编译机上运行 `build_client_kylin.bat`（.NET 8 SDK 探测顺序与 `build_server_linux.bat` 完全一致：NG_DOTNET → 仓库 `dotnet\` → LOCALAPPDATA → ProgramFiles → 遍历用户 → PATH；NuGet 缓存 NG_NUGET_PACKAGES → 仓库 `nuget-cache\` → 默认用户目录）。脚本**从不联网下载**任何 SDK 或运行时包，离线迁移编译机沿用 17.6 的拷贝方案。产出仅写入 `client-dotnet\publish`：

- `client-dotnet\publish\win-x64\NetGuardKylinClient.exe` + `netguard-kylin-client.service`（自包含单文件，本机冒烟）；
- `client-dotnet\publish\linux-arm64\NetGuardKylinClient` + `netguard-kylin-client.service`（自包含单文件，发往麒麟；ARM64 ELF 二进制在 Windows 上不得执行）。

不写 `release\`——Windows .NET 3.5 客户端交付物不受影响。`publish` 仍保持上述两个 RID 各两文件的契约；阶段 2 水印单元、安装脚本和推送包只经 `kylin/bundle/` 交付。

### 18.2 systemd（既有 oneshot + 独立水印常驻单元）

`templates/netguard-kylin-client.service` 仍是 **oneshot 自检单元**，匹配阶段 0/1 核心自身只有 `--self-check`/`--version`、没有长期 Watch/水印 daemon 的边界，**不伪造** simple/Restart 常驻服务。硬化：`NoNewPrivileges=true`、`ProtectSystem=strict`、`ReadOnlyPaths=/etc/netguard`、`ReadWritePaths=/var/lib/netguard`（仅此一处可写）、`ProtectHome=true`（不放开 /home，凭据文件经本单元不可写）。Linux 单文件宿主启动前需要解包本机运行库，因此单元显式设置 `Environment=DOTNET_BUNDLE_EXTRACT_BASE_DIR=/var/lib/netguard/bundle-extract`；该目录位于唯一可写机器数据根之下并受 `UMask=0077` 限制，避免默认 `/root/.net` 被 `ProtectHome=true` 阻断。

阶段 2 另交付 `templates/netguard-watermark.service`，执行 `/opt/netguard/client/NetGuardKylinClient --daemon`，为 root、`Type=simple`、`Restart=always`、`RestartSec=5`；为读取活动会话 xauth 而使用 `ProtectHome=read-only`，并固定 `HOME=/root` 与同一 `DOTNET_BUNDLE_EXTRACT_BASE_DIR=/var/lib/netguard/bundle-extract`。两个单元职责独立，安装器会执行 `daemon-reload` 和一次 `enable --now`。真实 systemd 在麒麟实机上的执行、解包、重启与验收仍为 not_run。

### 18.3 基础能力边界（诚实说明，not_run 清单）

- **阶段 0/1 核心无 X11 可见水印；阶段 2 新增水印守护，生效以 M1 真机验收为准**；**无完整剪贴板管控**（阶段 3），当前剪贴板位图监视只触发取证，不拦截复制或剪贴板；
- Windows WDA 在 Linux 不存在：`wdaEffective=false`，无等效能力，不得把任何后续水印/管控宣传为等效 WDA；
- Wayland 会话明确降级（wayland-degraded），未知显示服务器报 display-server-degraded；
- 龙芯 LoongArch64 与 MIPS64 无官方 .NET 8 运行时，不支持；
- win-x64 包只证明 Windows 开发机本机行为（--self-check/--version 冒烟）；linux-arm64 包在 Windows 上仅做 ELF/大小/内容静态核验，不执行；
- 所有麒麟实机项（systemd、loginctl、/etc 权限、X11 现场、字体、剪贴板 IM、性能、真实批推与规模、长期稳定性）not_run；
- 机器布局：/etc/netguard（配置与 device.credential，root 所有）与 /var/lib/netguard（policy.cache、identity-v1.json、policy-generation-v1.json、watch-time-v1.txt 机器数据，root 所有）保持 root 所有、普通用户不可写；用户暂存在 HOME 下 .local/share/netguard。发布包绝不包含 device.credential、任何运行时状态文件或测试哨兵。

### 18.4 阶段 2 水印、取证与能力真话

水印守护由 root 连接活动 UKUI/X11 会话，按策略绘制多输出平铺水印，并通过 logind 身份围栏、缓存策略、看护重建和 systemd 重启维持运行。Linux 自检的 `x11Libraries` 已接入六库真实探测：全部可加载时为 `loaded`，首个缺失时为 `missing:<soname>`，非 Linux 为 `n/a-linux-only`；这不是真机 X11 渲染已经通过的证明。自检仍固定输出 11 字段，`wdaEffective=false`；`credential` 为 `provisioned`/`missing`/`unknown`，其中 `unknown` 表示 HOME 与 UserProfile 均不可解析、无法判定凭据环境。

取证是剪贴板出现位图时的事件驱动捕获，不是定时截图，也不拦截复制。X11 root 捕获默认包含水印 override-redirect 窗口，因此取证口径要求**水印必在截屏**；这是 X11 捕获机制的事实，不表示阻止截屏，更不是 Windows WDA。`screenshot_policy=allow` 不取证，block/audit/watermark 均照常按各自策略取证；密文写入 `/var/lib/netguard/vault`，显式 `--export-evidence` 默认导出到调用者用户目录，自动上传沿用既有 `/api/forensic/sync`；若环境设置了 `NG_INSTALL_ROOT`，导出来自该重定向根（与同环境下守护读取一致）。该口径是否达成只以 M2 真机清单通过为准。

能力真话只有**两通道 + 手册声明**：① `--self-check` JSON（含 `credential`、`x11Libraries`、`degraded`、`reason` 等字段）；② 守护日志哨兵 `NG-KYLIN daemon degraded <reason>` 与成功绘制后的 `NG-KYLIN daemon active user= policy= rev=`。控制台设备健康列不新增字段，控制台看不到能力列；Watch 心跳无 `degraded` 字段，协议零改动，不得把心跳或设备健康列当作能力验收证据。

当前实现边界也须保留：Prune 只枚举 `*.ngs`，不会清理相邻 `.sent`，`.sent` 不计入配额字节，可能遗留孤儿标记和非空日期目录；自动上传在守护 `_gate` 内同步执行，单个 HTTP 请求超时为 30 秒，网络黑洞时可能阻塞同一 gate 的守护与看护工作。真机阻塞时长与性能影响尚未测量，继续按 M2 清单验收。

### 18.5 麒麟推送包：构建与交付物

先完成 18.1 的 linux-arm64 发布，再在仓库根目录运行：

```bash
bash build_kylin_bundle.sh
```

组包器默认读取 `client-dotnet/publish/linux-arm64` 与 `templates`，只在 `kylin/bundle/` 生成以下四个文件：

| 文件 | 用途 |
|---|---|
| `NetGuardKylinClientSetup.run` | 单文件薄外层：解开内嵌 tar → 按包内 `payload.sha256` 校验 → 调用唯一安装引擎 `kylin-install.sh --silent` → 透传退出码 |
| `kylin-client-payload.tar.gz` | 含客户端、两个 unit、`kylin-install.sh`、`kylin-uninstall.sh` 和包内 `payload.sha256` |
| `payload.sha256` | 外置副本；包内同一清单逐文件覆盖除自身外的五个 payload 文件 |
| `SHA256SUMS` | 覆盖 `.run`、tar.gz、外置 `payload.sha256` 三个交付文件，推送前校验 |

`.run` 与 tar.gz 使用同一安装引擎，不存在第二套安装语义。生产布局固定为 `/opt/netguard/client/NetGuardKylinClient`、`/etc/systemd/system/` 下两个 unit；`--server host:port` 写入 root 0644 的 `/etc/netguard/server.conf`。`--dest` 只接受默认值 `/opt/netguard/client`，其他值按用法错误退出。

### 18.6 推送命令与凭据带外核验

在仓库根目录、具有 ssh/scp 的管理机上执行（将 `<host>`、`<ip>` 替换为实际值）：

```bash
(cd kylin/bundle && sha256sum -c SHA256SUMS)
scp kylin/bundle/NetGuardKylinClientSetup.run root@<host>:
ssh root@<host> 'sh NetGuardKylinClientSetup.run --silent --server <ip>:8888'
ssh root@<host> '/opt/netguard/client/NetGuardKylinClient --self-check'
```

成功时安装器输出 `[RESULT] SUCCESS rc=0`；失败按下一节退出码处置，不得只看 ssh 已连接或文件已复制。需要卸载时，先把交付目录中的 `kylin-client-payload.tar.gz` 推到目标机（`.run` 外层退出即删除自己的解包目录，`/opt` 也不安装卸载脚本，卸载脚本只随包内 tar 分发）：`scp kylin/bundle/kylin-client-payload.tar.gz root@<host>:`，随后以 root 在目标机执行 `tar -xzf kylin-client-payload.tar.gz kylin-uninstall.sh && sh kylin-uninstall.sh`，其退出码为 `0/10/13`；卸载只移除程序与两个 unit，保留 `/etc/netguard/device.credential`、`/etc/netguard/server.conf` 和 `/var/lib/netguard` 数据。

**凭据是安装完成后的另一次 root-only 带外下发步骤。** 安装脚本与 `.run` 绝不生成、嵌入或回显凭据，交付包也不得携带 `device.credential`。管理员按既有受控流程下发非空 `/etc/netguard/device.credential` 后，再次运行：

```bash
/opt/netguard/client/NetGuardKylinClient --self-check
```

必须核验 JSON 中 **`credential=="provisioned"`**；`missing` 表示未 provisioning，`unknown` 表示环境不可判定，都不能当作已下发。不要拿 `evidenceKey=="baked"` 代替凭据核验——后者是编译期常量，恒真，只证明烘焙状态，不能证明凭据存在。

### 18.7 install.sh 退出码表

`.run` 原样透传安装器退出码；哈希不匹配时同样在 `11` 停止，不能继续安装。

| 退出码 | 含义 |
|---:|---|
| 0 | 安装成功：哈希通过、布局落位、两个单元已启用，本次新鲜自检含固定 11 字段且 `"supported":true` |
| 1 | 用法错误：参数缺失/非法、`--server` 格式非法，或 `--dest` 不是 `/opt/netguard/client` |
| 10 | 非 root 执行 |
| 11 | payload 或 manifest 缺失、哈希校验失败 |
| 12 | 暂存、备份、目录创建或文件落位失败 |
| 13 | `systemctl daemon-reload` 或 `enable --now` 失败；脚本进入逆序回滚路径 |
| 14 | 本次新鲜自检门失败（执行失败、末行非 JSON、字段缺失或 `supported` 非 true）；脚本进入逆序回滚路径 |
| 15 | 交互安装被手动取消，或确认输入遇到 EOF |

回滚目标不含凭据与 `/var/lib/netguard`；上表不替代真实故障注入、信号中断和回滚结果验收。

### 18.8 验收四口径与真实环境边界

- **批推成功口径 = 字节已校验 + root 布局就位 + 单元已启用 + 本次新鲜自检证据**。它只证明安装门通过，不等于水印可见。
- **水印生效口径 = M1 真机清单通过（含手机实拍）**。2303/2403 的 root xauth、可见/置顶/锁屏/换用户/多屏/重启与手机实拍均须逐项回填；截图放大可见不能代替肉眼和手机实拍可读性。
- **防杀口径 = 普通用户 kill 失败实测**。只验证普通用户不能杀死 root 守护，不宣称防 root。
- **取证口径 = M2 清单通过**。截图含水印、Windows/服务端解密、用户目录导出、auto_sync、allow 零新增、SafeBaseline、能力哨兵与性能项均须实测。

在上述口径通过前，任何文档不得宣称生效。真实二次推送幂等、真实幂等卸载、安装/卸载信号安全、不同麒麟 tar 品种的 mode/hash 断言、真实批量规模和长期稳定性仍为 not_run；Git Bash 沙箱里的哈希、mode 和 stub 断言只证明脚本回归，不代替这些真机项目。

## 十九、代码签名（sign_all.cmd）

`build_all.bat` 完成后可对三个原始 exe 做 Authenticode 代码签名（SHA-256），再构建并签外层 bundle，合计四个签名目标。先签内部，再构建 bundle，最后只签外层：
```
sign_all.cmd               rem 先签 3 个原始目标；bundle 尚未生成只 WARN，再验证
build_singlefile_installer.cmd
sign_all.cmd /sign-bundle  rem 只签 NetGuardClientSetup.exe，再验证现有签名
sign_all.cmd /verify       rem 只验证已有签名；bundle 存在时合计四个目标
```

签名对象：`release\client\NetGuardSetup.exe`、`release\client\bin\WatermarkClient.exe`、`release\server\WatermarkServer.exe`，以及独立构建的 `release\client\NetGuardClientSetup.exe`。原始客户端文件缺失即失败；服务端与尚未生成的 bundle 缺失只 WARN。`/sign-bundle` 则强制要求 bundle 存在且只重写它的签名，避免嵌入后再次改写内部 exe 导致资源字节与 `release-client/bin/*`、`SHA256SUMS` 分叉。脚本调用系统自带 PowerShell 的 `Set-AuthenticodeSignature -Hash SHA256`，不依赖 signtool / Windows SDK，纯离线内网可用；密码只经环境变量传入，绝不回显。

### 19.1 证书从哪来（重要）

- 代码签名证书**必须以单位名义向 CA 申请**（OV/EV 类型；2023 年起的规范要求私钥存放于 USB token 或云 HSM，不接受纯文件私钥）。国内可选 CFCA 等，也可用国际 CA。
- 或者使用**企业内部 CA** 签发——但内部 CA 的根证书必须**下发到全部终端**并加入受信任根，终端上才会显示"有效"；没装根证书的终端会提示"未知发布者"。
- **证书无法由程序自动注册/代办**：sign_all.cmd 只做签名与验证，不生成、不申请、不导入根证书。

### 19.2 sign_all.cmd 用法（两种证书输入）

```bat
rem 方式一：证书已在编译机证书库中（按指纹查找，先 Cert:\CurrentUser\My 后 Cert:\LocalMachine\My）
set NG_SIGN_THUMBPRINT=<证书指纹>
sign_all.cmd

rem 方式二：直接给 PFX 文件（临时内存载入 EphemeralKeySet，不永久装进系统证书库）
set NG_SIGN_PFX=D:\certs\my-org-codesign.pfx
set NG_SIGN_PFX_PASS=<PFX 密码>
sign_all.cmd
```

- 可选 `set NG_SIGN_TSA=<时间戳服务器URL>`：RFC 3161 时间戳（`-TimestampServer`）。**隔离内网通常不设**——不设时间戳时，**签名有效期等于证书有效期**（证书到期后签名即失效，需换证书重签）；能连通时间戳服务器时建议设置。
- 可选 `set NG_SIGN_PUBLISHER=<期望的主题文本>`：验证阶段额外要求签名者 Subject 包含该文本（防止签错证书）。
- 退出码：`0`=全部有效；`1`=签名或验证失败（逐文件打印原因）；`2`=用法错误（未设置或同时设置两种证书输入）。
- 运行环境需要 Windows PowerShell 5.1 / .NET 4.6.2+（EphemeralKeySet 与 SHA256 参数），Win10/11 构建机默认满足。
- sign_all.cmd 的目标清单为默认文件名构建；服务改名（自定义 `NG_SVCNAME`）不影响固定 `WatermarkClient.exe` 路径，其它自定义产物名需自行扩展签名清单。

### 19.3 三端兼容结论

| 终端 | 结论 |
|------|------|
| Windows XP | **无法校验 SHA-256 Authenticode**（不影响运行，XP 也没有 SmartScreen） |
| Windows 7 | 需安装 **KB4474419（SHA-2 更新）** 才能校验签名；不装不影响运行，只是看不到"有效" |
| 银河麒麟 / Linux | Authenticode 不适用；交付包根目录附带 **SHA256SUMS** 清单（打包时生成，覆盖 release-client 全部文件与 kylin/linux-arm64 产物），在包根目录用 `sha256sum -c SHA256SUMS` 校验 |

### 19.4 预期管理（诚实说明）

- 签名提升**合规性与杀软信誉**（火绒、Defender 等对已签名程序的启发式拦截明显更少），但**不保证**未知 exe 首次运行零拦截——杀软仍可能按行为启发式提示。
- 建议把安装包**从可移动介质拷贝到本地固定磁盘后再运行**（部分杀软对直接运行 U 盘/网络共享里的 exe 更敏感，且可避免介质拔出导致安装中断）。
- 首次运行 `install.cmd` 或其部署的水印 exe 时出现杀软提示属**正常现象**（首次见到的未知名可执行文件），确认发布者信息后放行即可。

## 二十、组织架构与服务器迁移（v3.2 新增）

### 20.1 组织架构（按部门/小组/个人下发策略）

控制台新增「组织架构」页签：粘贴或导入 CSV（每行 `部门,小组,用户名`，首行表头可省略），整份生效（任一非法行拒绝整份导入并提示行号）。导入后：

- 终端心跳自报的用户名命中名单时，自动把该终端的部门标签设为「部门/小组」（如 `研发部/一组`）；
- 同一人在不同机器登录会自动归到同一组（按用户名，不按设备）；
- 定向策略令牌新增两级用法：
  - `dept:研发部/一组` —— 精确命中某小组（既有精确部门匹配）；
  - `dept:研发部` —— **层级覆盖**该部门全部小组（新增：终端复合标签以令牌为部门前缀即命中）；
- 优先级不变：精确 deviceId > 精确 username > 精确 ip > 部门标签（精确 → 部门前缀）> ip/host 前缀。

API（管理员）：`POST /api/org/import`（body = 裸 CSV 文本）、`GET /api/org`（树视图）、
`POST /api/org/clear`（清空名单；已派生的部门标签保留）。构建产物 `release\purge\NetGuardPurge.exe`
为存量终端统一清理工具（老三 exe / 带 bug 单 exe / 现行版一rench全部卸载，保留取证数据）。

规模评估见 `docs/server-scale-assessment.md`（5000 终端轮询/心跳/取证/磁盘量化与建议）。

### 20.2 服务器迁移到银河麒麟（serverEndpoint 策略字段）

v2.26 起策略字段表内建 `serverEndpoint`（bare host 或 host:port）。**Windows 终端从旧服务器
迁移到麒麟服务器的完整链路已内建，无需重装**：

1. 麒麟服务器按第十七章部署（推荐 .NET 8 自包含路线 A）并完成设备 Watch 凭据配置；
2. 在**旧**服务器的策略中加入 `serverEndpoint=<麒麟服务器地址:端口>`（控制台策略编辑或 API）；
3. 各 Windows 终端在下一个轮询周期拿到该字段后，持久化到 `server_endpoint.txt` 并把后续
   watch/心跳全部指向新服务器（麒麟 .NET 8 原生服务端为首选目标）；
4. 新服务器上以同一 device/keyId/secret 名单（或重新配发）接续服务；全部终端切换完成后，
   把旧服务器策略中的 `serverEndpoint` 移除（避免网络故障时的回退振荡），随后旧服务器即可下线。

回退保护：指向 `serverEndpoint` 的传输失败一轮即自动回连烘焙地址（旧服务器），不会失联。
对**无法识别该字段的更老终端**（三 exe 架构），用 `NetGuardPurge.exe` 统一清理后重装修复版交付包。
