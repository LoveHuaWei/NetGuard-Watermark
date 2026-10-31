# NetGuard v2.28 — D 批：单安装包 + 日志/审计历史查询

## 后续维护改动
- 标语及底纹位置支持虚拟屏幕范围内按比例调节；策略字段 `badgePosX/badgePosY` 范围为 0~1000。
- 截图自动同步策略 `shot_auto_sync` 默认关闭。启用后 SYSTEM 服务在后台错峰流式上传加密存证；服务端限并发/单图大小/证据目录配额，保存来源/IP索引，控制台支持按需预览。
- 同步截图的索引 IP 优先取该终端最近心跳登记值；上传经过代理或 NAT 时仍按终端地址归类。
- Linux 服务端增补 Mono 启动检查及 systemd 模板；麒麟/Ubuntu 仍需现场运行与并发验收。
- Ubuntu 22.04 x86_64 作为首轮 Linux 服务端目标；Windows 构建同时打包 Linux shell/systemd 文件并纳入 SHA256 清单，systemd 通过 `/bin/sh` 启动脚本。
- Ubuntu 22.04.5 / Mono 6.8.0.105 实际启动、HTTP/TCP 监听、systemd enable/start/restart、心跳与截图解密同步已在 WSL2 验证；40,000 次合成心跳无失败，真实 5000 台网络及实体 Ubuntu/Kylin 主机仍需现场验收（详见 README）。
- 解密后的证据原图目录新增权限加固：Linux 目录 0700 / 文件 0600，并限制创建时 umask；Windows 目录和已有文件 ACL 只允许 SYSTEM/Administrators。Linux 下以 `nobody` 读取原图被拒绝；Windows 非提升权限冒烟测试确认 ACL 无法收紧时拒绝写入且未生成原图；提权运行后的正向 ACL 仍需目标机验证。
- 控制台证据原图预览改为 64KB 缓冲流式传输，并设置禁止缓存与 MIME 嗅探响应头，避免管理员并发预览时按图片总量分配服务端内存。
- 截图原图改为同目录临时文件写完后原子改名；重复上传仅在已有内容逐字节一致时按幂等成功处理，内容冲突返回 409。Windows 风格存证路径在 Linux 侧先统一分隔符，异常重启遗留的 `.tmp` 文件在首次权限检查时清理。
- WSL2 / Mono 端到端验证：有效 NGSV1 首次上传成功、相同内容重传幂等、损坏/冲突内容返回 409 且不被覆盖，Windows 风格反斜杠路径正确提取 shotId；以服务账户创建的遗留 `.tmp` 在证据权限初始化时清理。
- Guard 增加消息泵卡死监测，连续 4.5 秒无心跳时退出，由 SYSTEM 服务重启。
- 看门狗计时在启动消息泵前重新起算，避免慢速 Windows/XP 机器初始化较久时误判卡死。
- Guard 消息泵卡顿退出前在 `audit\\guard_error.log` 写入卡顿时长、最后处理的消息编号、策略和 Windows 版本，便于 XP/Win7 现场定位；不把单一消息泵监测当作根因修复。

## 1. 单文件安装包
- 新增 `setup/NetGuardSetup.cs`（WinForms，.NET 3.5）与 `build_setup.bat`。
- 产物：`release/client/NetGuard-Setup.exe`（约 250KB），嵌入 3 个客户端 exe、3 个 config、install/uninstall/diagnose/export_shots。
- 运行：解压到 `%TEMP%\NetGuardSetup_<guid>` → `install.cmd /silent /elevated` → 清理；检测到已安装则询问修复/升级。
- 卸载仍需安装目录 `uninstall.cmd`（需卸载密码），Setup 不保存密码。
- 仍保留 3 个进程：Service 在 Session 0，Overlay/Guard 在用户会话，这是 Windows 会话隔离的硬约束；用户侧无托盘/快捷方式，安装后看不到常驻程序。

## 2. 服务端日志
- 每天一个 `logs\server_yyyyMMdd.log`，**不设单日大小上限**；保留 90 天；启动时清理 90 天前文件；去掉 200MB 总量提前删除。
- `/api/logs` 支持 `level/category/date/q/scope=ops`；`scope=ops` 只返回登录/权限/策略/取证/维护/安全等重点操作，过滤心跳/普通 HTTP/TCP 噪声。
- 控制台「运行日志」页签增加“重点操作”复选；CMD 默认只显示启动 + WARN/ERROR。

## 3. 审计/截图历史查询
- `GET /api/audit/events?date=yyyymmdd&device=&type=&q=&offset=&limit=`：从 `watermark_audit_yyyyMMdd.jsonl` 扫描过滤 + 分页（单次最多 32MB），返回 `stats.total/scanned/returned/hasMore`；内存 20k 环保留为实时快路径。
- `GET /api/shots?date=&device=&q=&offset=&limit=`：返回 `shot_archived` 元数据（不搬图像），支持历史/分页。
- 控制台审计页增加“历史日期/终端名/上一页/下一页”；不填日期维持原实时 300 条视图，旧服务端自动回退。

## 4. 验证
- 4 组件 .NET 3.5 csc 编译通过；`server_smoke.sh` 44 项全 PASS；JS 语法 4 页面 OK。
- 审计历史 API 用 fixture 验证：`PC-001` 两条、`offset=0&limit=1` 返回 1 条、`hasMore=true`；截图历史同。
- 日志保留：创建 2020 年旧日志，重启服务端后被清理；`scope=ops` 返回重点操作。
- Setup payload 反射/解压验证 10 个文件齐全；未在本机执行真实安装（会改系统）。
- release 已按 127.0.0.1 测试构建重建；正式分发前按现场 IP 重跑 `build_all.bat` + `build_setup.bat`。

## 5. 已知限制
- 审计历史是按日期文件扫描，未建倒排索引；90 天×5000 台的海量检索建议后续加“按设备/类型”索引文件。
- 单进程不可行；如需减到 2 进程，需要把 Guard 合并进 Overlay（大重构，暂未做）。
- 真实 XP/Win7 安装、D 盘选择、卸载保留 data、升级回滚仍需真机验收。
