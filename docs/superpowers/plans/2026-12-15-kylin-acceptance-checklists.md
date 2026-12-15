# 麒麟客户端真机验收清单

本文件按里程碑顺序追加：M1 随 Task 8 交付，M2/M3 后续追加，不改写已回填的实测记录。所有复选框的初始结果均为 **not_run**；只有在对应银河麒麟真机上执行并记录证据后，才可改为通过或失败。Windows 编译机上的单元测试、fake seam 和静态 ELF 检查不能替代下列验收。

## M1：X11 水印守护（2303 / 2403）

### 前置布置与记录

- [ ] **状态：not_run。** 在两台 ARM64 验收机（银河麒麟 V10 SP1 2303、2403，UKUI/X11）分别记录版本、架构、会话和测试二进制来源；本清单不宣称 M3 批推能力。

```bash
uname -m
cat /etc/os-release
loginctl list-sessions --no-legend
export NG_STAGE=/path/to/m1-staging
test -x "$NG_STAGE/NetGuardKylinClient"
test -f "$NG_STAGE/netguard-watermark.service"
```

预期输出：架构为 `aarch64`，系统分别为 2303/2403，存在活动 UKUI/X11 用户会话；暂存目录含本轮构建的 `NetGuardKylinClient` 和新单元。手工安装时以 root 将二进制放到 `/opt/netguard/client/NetGuardKylinClient`、单元放到 `/etc/systemd/system/netguard-watermark.service`，执行 `systemctl daemon-reload`，并按既有带外流程下发非空 `/etc/netguard/device.credential`（不得把凭据打入交付物或复制到本清单）。

```bash
/opt/netguard/client/NetGuardKylinClient --self-check
systemctl show netguard-watermark.service -p Type -p Restart -p RestartSec
```

预期输出：自检是依次含 `OS, arch, displayServer, wdaEffective, supported, degraded, reason, x11Libraries, evidenceKey, credential, daemon` 的 11 字段 JSON；`wdaEffective=false`、`evidenceKey="baked"`、带外凭据存在时 `credential="provisioned"`、`daemon="available"`。当前 Linux 的 `x11Libraries` 由六库探测产生：六库均可加载时为 `loaded`，首个缺失时为 `missing:<soname>`，非 Linux 为 `n/a-linux-only`，不得再写死 `not_run`；真机探测与渲染验收前本项状态仍为 **not_run**，不得预先写成加载成功。单元显示 `Type=simple`、`Restart=always`、`RestartSec=5`。

### M1-00 root xauth 连接放行（最大实机假设，首先执行）

- [ ] **状态：not_run。** root 守护能读取活动会话 xauth cookie，并被该 X 服务接受；这是后续所有显示项的前置门。

```bash
systemctl enable --now netguard-watermark.service
systemctl status netguard-watermark.service --no-pager
journalctl -u netguard-watermark.service -b --no-pager
loginctl list-sessions --no-legend
```

预期输出：服务为 `active (running)`；活动图形会话的 xauth 路径可被 root 解析和读取；日志无 `xauth-unreadable`、`display-open-failed`、`x11-libs-missing`、`font-missing`。若 XSECURITY/kysec 拒绝 root 连接，本项即失败并停止后续显示验收，记录真实降级原因，不得绕过访问控制制造通过。

### M1-01 水印可见与策略身份正确

- [ ] **状态：not_run。** 肉眼检查活动桌面，水印以服务器策略模板平铺，用户名、部门、IP、时间与当前会话一致。

```bash
journalctl -u netguard-watermark.service -b --no-pager
/opt/netguard/client/NetGuardKylinClient --self-check
```

预期输出：桌面可见完整平铺水印；日志出现实际用户的 `NG-KYLIN daemon active user=<username> policy=<policy_id> rev=<rev>`，不是把 `supported/degraded` 自检当成已绘制证据。系统截图中也能看到水印。

### M1-02 置顶与看护重建

- [ ] **状态：not_run。** 打开并切换普通应用、最大化窗口和全屏窗口，等待至少一个 2 秒看护周期，水印仍在最上层且不接受鼠标输入。

```bash
sleep 3
systemctl status netguard-watermark.service --no-pager
journalctl -u netguard-watermark.service -b --no-pager
```

预期输出：各应用之上仍可见水印，点击穿过 overlay 到达下面对象；服务保持运行，无持续重连或异常刷屏。此项只证明 X11 override-redirect/raise 行为，不宣称 Linux WDA。

### M1-03 锁屏后仍在

- [ ] **状态：not_run。** 在当前图形会话锁屏，观察 UKUI 锁屏画面，再解锁。

```bash
loginctl lock-session <活动会话ID>
journalctl -u netguard-watermark.service -b --no-pager
```

预期输出：锁屏画面仍有水印，解锁后水印继续存在；若连接被 X 服务断开，日志如实记录降级并恢复，不留下重复 overlay。

### M1-04 换用户重解析

- [ ] **状态：not_run。** 从用户 A 切换到用户 B 的活动图形会话，核对水印身份与日志。

```bash
loginctl list-sessions --no-legend
journalctl -u netguard-watermark.service -b --since '-10 min' --no-pager
```

预期输出：换用户后重新解析 DISPLAY/xauth 和身份，水印显示 B 的用户信息；最新 `active user=` 为 B，旧 A overlay 被清理，身份围栏不沿用 A。

### M1-05 登出清理与重登重画

- [ ] **状态：not_run。** 登出当前用户，确认旧 overlay 消失，再以另一用户登录。

```bash
loginctl terminate-session <待登出会话ID>
loginctl list-sessions --no-legend
journalctl -u netguard-watermark.service -b --since '-10 min' --no-pager
xwininfo -root -tree
```

预期输出：无活动图形会话时旧连接和旧 overlay 被清理；重新登录后只为新会话建立连接并重画，`xwininfo` 中无累积的僵尸 overlay 窗口。

### M1-06 重启自启

- [ ] **状态：not_run。** 确认单元 enabled 后重启整机，登录图形会话。

```bash
systemctl is-enabled netguard-watermark.service
systemctl reboot
# 重启并登录后：
systemctl status netguard-watermark.service --no-pager
journalctl -u netguard-watermark.service -b --no-pager
```

预期输出：重启前为 `enabled`；重启后无需手工启动即为 `active (running)`，水印随活动会话出现，journal 为本启动的新记录。

### M1-07 多屏、分辨率变化与热插拔

- [ ] **状态：not_run。** 接入至少两块显示器，逐屏检查；随后改变分辨率、拔插输出并观察重画。

```bash
xrandr --query
journalctl -u netguard-watermark.service -b --since '-10 min' --no-pager
```

预期输出：每个活动输出都有几何正确的平铺水印，不只在字典序首个输出；分辨率和输出变化后无错位、漏屏、静默空窗或旧窗口堆积。输出名/热插拔竞态若可复现，记录 `xrandr` 前后输出和日志，判失败而不是豁免。

### M1-08 离线冷启动显示缓存策略

- [ ] **状态：not_run。** 先在线下发一个含唯一可识别文本/视觉参数的缓存策略，确认已显示；保留有效凭据和 `policy.cache`，断网后冷启动守护。

```bash
test -s /etc/netguard/device.credential
test -s /var/lib/netguard/policy.cache
nmcli networking off
systemctl restart netguard-watermark.service
journalctl -u netguard-watermark.service -b --since '-5 min' --no-pager
# 验收结束后恢复：nmcli networking on
```

预期输出：离线重启后立即显示先前缓存的唯一策略，而不是退回内置基线；Watch 失败按有界退避重试。另以缓存缺失/损坏夹具重验时 fail-closed 到 SafeBaseline 且仍有基线水印。完成后必须恢复网络并记录结果。

### M1-09 普通用户 kill 失败

- [ ] **状态：not_run。** 以非 root 普通用户尝试杀死守护，随后由 root 检查进程。

```bash
pidof NetGuardKylinClient
sudo -u <普通用户> kill -KILL <上一步守护PID>
systemctl status netguard-watermark.service --no-pager
```

预期输出：普通用户的 kill 返回非零并提示权限拒绝（如 `Operation not permitted`），守护 PID/服务仍存活，水印不消失。本项不宣称防 root；root 管理员可停止和移除服务。

### M1-10 systemd 下守护不因 HOME 缺失退出

- [ ] **状态：not_run。** 从不带 HOME 的管理员调用环境重启系统服务，验证单元自身固定 HOME，而非继承调用者环境。

```bash
env -u HOME systemctl restart netguard-watermark.service
systemctl show netguard-watermark.service -p Environment
systemctl status netguard-watermark.service --no-pager
journalctl -u netguard-watermark.service -b --since '-5 min' --no-pager
```

预期输出：单元 Environment 含 `HOME=/root` 和 `DOTNET_BUNDLE_EXTRACT_BASE_DIR=/var/lib/netguard/bundle-extract`；服务保持 `active (running)` 并能绘制，日志无 HOME 缺失异常、重复退出或 Restart 循环。

### M1-11 致命 X11 I/O 后由 systemd 兜底重启

- [ ] **状态：not_run。** 在允许中断桌面会话的验收窗口制造一次真实 X 连接丢失，观察原生进程与 systemd；不得用 managed fake 结果代替。

```bash
systemctl show netguard-watermark.service -p Restart -p RestartSec
journalctl -u netguard-watermark.service -b --no-pager
# 中断并恢复验收机 X display 后：
systemctl status netguard-watermark.service --no-pager
```

预期输出：致命 I/O 回调记录 `NG-KYLIN daemon degraded x11-connection-lost` 后，进程按真实 Xlib 行为退出；`Restart=always`/`RestartSec=5` 拉起新进程并恢复水印，不形成密集重启循环。记录 display-manager 中断方式、退出时间戳和重启证据。

### M1-12 手机实拍可读性

- [ ] **状态：not_run。** 分别在 2303、2403 的普通办公距离和常见亮/暗背景下，以肉眼和手机系统相机实拍；不得仅放大截图判定。

```bash
xrandr --query
journalctl -u netguard-watermark.service -b --since '-5 min' --no-pager
```

预期输出：原始手机照片中平铺文字可辨认，关键用户名/策略文本可读，亮度分两档后没有融入背景；照片保留分辨率、机型和对应桌面版本记录。截图放大可见但实拍不可读仍判失败。

### M1-13 2303 与 2403 分别闭环

- [ ] **状态：not_run（2303）。** 在银河麒麟 V10 SP1 2303 ARM64 上逐项完成 M1-00 至 M1-12，回填命令输出、日志和实拍证据位置。
- [ ] **状态：not_run（2403）。** 在银河麒麟 V10 SP1 2403 ARM64 上逐项完成 M1-00 至 M1-12，回填命令输出、日志和实拍证据位置。

预期输出：两个版本各自全部通过，任何共享代码测试均不得代替另一版本实测；若某版本失败，记录具体项、根因和修复后的复验提交。只有两项均回填通过，才可宣称 M1 真机验收完成。

## M2：证据、导出上传与能力真话（2303 / 2403）

本章节所有结果均为 **not_run**。先在 M1 已通过的同版本验收机上执行，再分别闭环 2303 与 2403；Windows fake seam、共享密钥 golden 和静态检查只能作为前置回归，不能回填下列真机结果。所有策略变更均通过既有控制台/Watch 链路下发并记录 `effective_policy_id/effective_rev`，不得为验收修改服务端协议或控制台设备健康列。

### M2-00 前置证据链与六库自检

- [ ] **状态：not_run。** 确认当前构建、活动 X11 会话、带外凭据和 root 保管库；记录六库探测的真实结果。

```bash
export NG_BIN=/opt/netguard/client/NetGuardKylinClient
export NG_VAULT=/var/lib/netguard/vault
"$NG_BIN" --self-check
systemctl status netguard-watermark.service --no-pager
loginctl list-sessions --no-legend
find "$NG_VAULT" -maxdepth 4 -type f -name '*.ngs' -printf '%p %s bytes\n' 2>/dev/null | sort
```

预期输出：自检仍为固定顺序的 11 字段 JSON，`wdaEffective=false`、`credential="provisioned"`、交付构建 `evidenceKey="baked"`；Linux 的 `x11Libraries` 在六库均可加载时为 `loaded`，任一缺失时逐项如实为 `missing:libX11.so.6`、`missing:libXext.so.6`、`missing:libXrandr.so.2`、`missing:libXrender.so.1`、`missing:libXft.so.2` 或 `missing:libfontconfig.so.1`。正常验收前置要求 `loaded`；缺失项必须记录并判对应能力失败，不得再写成 `not_run` 或虚构加载成功。

### M2-01 剪贴板位图触发截图且画面含水印

- [ ] **状态：not_run。** 下发 `screenshot_policy=audit`、`shot_vault=on`、`shot_auto_sync=off`，复制一张带唯一标记的测试图片，等待守护检测并生成一条证据。

```bash
grep -E '^(effective_policy_id|effective_rev)=' /var/lib/netguard/policy.cache
journalctl -u netguard-watermark.service -b --since '-10 min' --no-pager
find "$NG_VAULT" -type f -name '*.ngs' -printf '%T@ %p %s bytes\n' | sort -n
```

预期输出：只在剪贴板出现位图后产生新的 `vault/yyyy/MM/dd/NG_*.ngs`，文件为 root-only，非 `allow` 的 block/audit/watermark 均不伪装 WDA 拦截。按 M2-02 导出该文件后，PNG 中同时可见测试图片唯一标记和当前平铺水印；这是 X11 root 捕获包含 override-redirect 水印的证据，不表示“禁止截屏”。无定时截图，未复制位图时不得凭等待凭空新增证据。

### M2-02 默认导出落调用者用户目录

- [ ] **状态：not_run。** 以 root 执行读取保管库的显式导出操作，但把 HOME 指到实际调用用户；不得放宽 `/var/lib/netguard` 或 `.ngs` 的 ACL。

```bash
export NG_USER=<实际调用用户>
export NG_HOME=$(getent passwd "$NG_USER" | cut -d: -f6)
export NG_EXPORT="$NG_HOME/Desktop/NetGuard取证_$(date +%Y%m%d)"
test -n "$NG_HOME" && test -d "$NG_HOME"
HOME="$NG_HOME" "$NG_BIN" --export-evidence
find "$NG_EXPORT" -maxdepth 4 -type f -path '*/????/??/??/*.png' -printf '%p %s bytes\n' | sort
# 仅将本次明文导出物交给调用用户；不 chown/chmod 保管库：
chown -R "$NG_USER":"$NG_USER" "$NG_EXPORT"
```

预期输出：命令返回 0，明文 PNG 位于 `<调用用户HOME>/Desktop/NetGuard取证_yyyyMMdd/yyyy/MM/dd/`，保持日期结构并可由该用户打开；输出不是 `/root/Desktop`、systemprofile 或安装目录。空保管库返回 21、全部解密失败返回 22 的边界另行记录。导出是显式操作，验收后按现场明文处置要求清理测试导出物。

### M2-03 现有 Windows 工具可解密同一麒麟证据

- [ ] **状态：not_run。** 将 M2-01 的原始 `.ngs` 通过受控通道复制到 Windows 验收目录，使用现有 `WatermarkGuard.exe`，不为麒麟另写解密器。

```cmd
rem 在既有 Windows 工具目录执行；两个目录均为本次验收副本：
WatermarkGuard.exe /exportshots "C:\NetGuard-M2\kylin-input" "C:\NetGuard-M2\windows-output"
certutil -hashfile "C:\NetGuard-M2\windows-output\<yyyy\MM\dd\same-name.png>" SHA256
```

预期输出：现有工具成功解出 PNG，年月日结构和文件名与麒麟 M2-02 导出一致；Windows 输出与麒麟 `sha256sum` 的同相对路径 PNG 哈希相同，图像内容与水印也相同。不得只验证 NGSV1 magic 或文件非空；若同一构建密钥不一致、GZip/AES/PNG 任一环节不兼容，本项失败。

### M2-04 shot_auto_sync 上传且服务端可解

- [ ] **状态：not_run。** 确认测试设备已通过 Watch 注册，下发 `shot_auto_sync=on`，复制另一张唯一标记图片；记录首拍 300..3600 秒抖动和后续调度所要求的真实等待时间。

```bash
date --iso-8601=seconds
journalctl -u netguard-watermark.service -b --since '-90 min' --no-pager | grep 'NG-KYLIN forensic sync'
find "$NG_VAULT" -type f \( -name '*.ngs' -o -name '*.sent' \) -printf '%T@ %p\n' | sort -n
# 服务端既有日志中核对同一 device/shotId 的 EVIDENCE 自动截图同步记录。
```

预期输出：客户端向既有 `/api/forensic/sync` 上传原始 NGSV1 密文，服务端返回成功后，对应 `.ngs.sent` 内容为 UTC ISO 时间；服务端既有证据目录出现该 device/shotId 的可打开 PNG，唯一标记和水印清晰，SHA/路径元数据对应上传密文。失败响应不得生成 `.sent`，后续成功重试才可生成。不得新增服务端字段、修改解密材料或以本机导出代替服务端解密验收。

### M2-05 screenshot_policy=allow 零新增证据

- [ ] **状态：not_run。** 在专用测试时段记录保管库清单，下发 `screenshot_policy=allow`，连续复制多张不同测试图片并等待多个守护周期。

```bash
before=$(mktemp); after=$(mktemp)
find "$NG_VAULT" -type f -name '*.ngs' | sort >"$before"
# 复制多张不同图片并等待至少 60 秒后：
find "$NG_VAULT" -type f -name '*.ngs' | sort >"$after"
diff -u "$before" "$after"
journalctl -u netguard-watermark.service -b --since '-10 min' --no-pager
rm -f "$before" "$after"
```

预期输出：前后 `.ngs` 清单逐字一致，新增文件数、捕获数和上传数均为零；不得把 `block` 的“照常取证”误套到 `allow`。测试结束恢复本轮所需策略，并再次核对 active 哨兵的 policy/rev。

### M2-06 SafeBaseline 强制策略与身份围栏

- [ ] **状态：not_run。** 先下发一个可识别的非基线策略（含 `screenshot_policy=allow`、`shot_vault=off`），再通过既有控制台吊销测试身份或制造已定义的身份未定状态；不得直接删凭据或伪造通过。

```bash
journalctl -u netguard-watermark.service -b --since '-15 min' --no-pager
grep -E '^(effective_policy_id|effective_rev)=' /var/lib/netguard/policy.cache 2>/dev/null || true
find "$NG_VAULT" -type f -name '*.ngs' -printf '%T@ %p\n' | sort -n
```

预期输出：身份未定/吊销期间显示内置基线水印而非先前的非基线模板；SafeBaseline 取证策略强制为 `screenshot_policy=block`、`shot_vault=on`、512 MB、90 天，所以前一下发的 allow/off 不得禁用基线取证。复制新位图所得 PNG 应含基线水印；身份恢复并收到新的有效策略后才退出强制基线。保留默认值可由回归测试佐证，但真机仍须记录上述强制行为，且不得在共享证据库为验证保留期而删除历史证据。

### M2-07 剪贴板监控无拦截声明

- [ ] **状态：not_run。** 在同一活动会话分别从文本编辑器、图片查看器复制内容，并粘贴到另一个普通应用；同时观察守护日志和 M2-01 证据。

预期输出：复制/粘贴内容、顺序和目标应用行为与未运行守护时一致，用户可正常粘贴；守护只读取 TARGETS 来判断是否存在 `image/*`，不成为 CLIPBOARD owner，不清空、替换、阻断或拦截剪贴板。M2 仅声明“位图监控触发取证”，不得写成剪贴板管控或防复制；阶段 3 拦截能力不在本次验收范围。

### M2-08 能力真话两通道与日志哨兵

- [ ] **状态：not_run。** 在可控验收环境逐项注入降级条件，核对 `--self-check` JSON 与 journal；无法安全注入的项保留 not_run，不得用 fake 结果回填。

```bash
"$NG_BIN" --self-check
journalctl -u netguard-watermark.service -b --no-pager | grep -E 'NG-KYLIN daemon (active|degraded)'
grep -E '^(effective_policy_id|effective_rev)=' /var/lib/netguard/policy.cache
```

预期输出：正常绘制后逐字出现 `NG-KYLIN daemon active user=<username> policy=<effective_policy_id> rev=<effective_rev>`，用户名和 policy/rev 与当前会话、缓存 KV 一致。各故障使用以下精确行首和原因，不合并、不改名：

```text
NG-KYLIN daemon degraded endpoint-missing
NG-KYLIN daemon degraded multi-graphical-session
NG-KYLIN daemon degraded wayland-session
NG-KYLIN daemon degraded xauth-unreadable
NG-KYLIN daemon degraded display-open-failed
NG-KYLIN daemon degraded x11-libs-missing
NG-KYLIN daemon degraded font-missing
NG-KYLIN daemon degraded evidence-key-missing
```

endpoint 缺失用备份/恢复 `server.conf` 的受控步骤验证；多图形会话、Wayland、xauth/display 故障用专用测试会话验证；缺库和字体链全败用隔离验收构建/环境验证，不删除宿主机系统库或字体；缺钥哨兵只使用专用缺钥验收构建，交付构建仍须 `evidenceKey="baked"`。自检任何场景均 `wdaEffective=false`，block 不宣称防截屏生效。能力通道仅为“自检 JSON + 守护日志”两通道；Watch 载荷无 degraded 字段，控制台设备健康列不新增字段、看不到能力列。手册限制声明归 T17，本项不得提前宣称手册或第三通道已完成。

### M2-09 Prune 不清理 .sent 的现状核验

- [ ] **状态：not_run。** 仅对本轮已上传的测试证据执行保留期夹具，记录 T13 复审指出的现状；不得在含历史证据的共享保管库操作。

```bash
target=<本轮已上传且有.sent的测试NGS绝对路径>
test -f "$target" && test -f "$target.sent"
touch -d '91 days ago' "$target"
# 在 shot_vault_days=90、vault=on、非 allow 下触发下一次取证/Prune 后：
test ! -e "$target" && test -f "$target.sent"
find "$(dirname "$target")" -maxdepth 1 -type f -printf '%f\n' | sort
```

预期输出：当前实现 Prune 只枚举 `*.ngs`，超期 `.ngs` 被删除后相邻 `.sent` 仍保留，日期目录也可能因此非空；`.sent` 不参与配额字节统计，也不会被 Prune 清理。这是需要如实记录的现状/后续清理边界，不得写成“上传标记随证据自动清理”或“孤儿标记已修复”。

### M2-10 _gate 内同步上传的真机性能观察

- [ ] **状态：not_run。** 在低性能 ARM64 验收机上分别测量正常网络、服务端拒绝和网络黑洞；记录时间戳、CPU、水印置顶及会话切换响应。

```bash
date --iso-8601=seconds
journalctl -u netguard-watermark.service -b --since '-30 min' --no-pager
systemctl show netguard-watermark.service -p MainPID -p CPUUsageNSec
```

预期输出：如实记录 `SyncForensicEvidenceLocked` 在守护 `_gate` 内调用同步 `SyncTick` 所造成的等待；单个 HTTP 请求当前 Timeout/ReadWriteTimeout 均为 30000 ms，网络黑洞时可能阻塞同 gate 的守护与看护工作。记录实际阻塞秒数、水印 raise/切换延迟、重连和恢复情况，并附性能结论；不得把单元 fake 的即时返回写成“真机无阻塞”，也不得在未测量时宣称满足性能预算。

### M2-11 2303 与 2403 分别闭环

- [ ] **状态：not_run（2303）。** 在银河麒麟 V10 SP1 2303 ARM64 上逐项完成 M2-00 至 M2-10，回填命令输出、服务端证据位置、Windows 解密哈希和性能记录。
- [ ] **状态：not_run（2403）。** 在银河麒麟 V10 SP1 2403 ARM64 上逐项完成 M2-00 至 M2-10，回填命令输出、服务端证据位置、Windows 解密哈希和性能记录。

预期输出：两个版本分别通过各自适用项；故障注入或性能观察无法执行的项目继续标 not_run 并说明阻塞，不以另一版本或 Windows 回归替代。任何截图无水印、Windows/服务端不能解密、allow 新增证据、SafeBaseline 未强制或哨兵文本不符均判失败并修复后复验。只有两项均完成回填，才可宣称 M2 真机验收完成。
