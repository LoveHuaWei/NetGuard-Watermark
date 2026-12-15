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

预期输出：桌面可见完整平铺水印；旋转瓦片绕各自计划位置旋转，无整屏绕角落旋转造成的大片未覆盖；日志出现实际用户的 `NG-KYLIN daemon active user=<username> policy=<policy_id> rev=<rev>`，不是把 `supported/degraded` 自检当成已绘制证据。系统截图中也能看到水印。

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

预期输出：每个活动输出都有几何正确的平铺水印，不只在字典序首个输出；分辨率和输出变化后无错位、漏屏、静默空窗或旧窗口堆积（变化在一个重绘节拍内生效——默认 ≤60 秒或下一次 watch 响应，即 F11 裁定的延迟上限；节拍内的旧几何不判失败，超过节拍仍错位才判失败）。输出名/热插拔竞态若可复现，记录 `xrandr` 前后输出和日志，判失败而不是豁免。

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

## M3：批推包真机验收（2303 / 2403）

本章节所有结果均为 **not_run**。在专用验收机与可回滚的维护窗口中，以 root 走真实 scp/ssh、真实 ARM64 二进制和真实 systemd；Windows/Git Bash 的 stub systemctl、隔离安装根、静态 ELF/tar 检查只作前置回归。批推成功的唯一口径是“字节已校验 + root 布局就位 + 单元已启用 + 本次新鲜自检证据”，不等于水印、取证或防杀已生效。`NG_KYLIN_TEST_INSTALL_ROOT`、`NG_KYLIN_SYSTEMCTL_STUB` 只允许非真机调试使用，本章验收命令不得用它们重定向安装根或替换 systemctl。

### M3-00 四产物、传输前哈希与验收机身份

- [ ] **状态：not_run。** 在管理机确认本轮 bundle 恰有四个交付文件、外置哈希通过，并记录两台验收机的版本、架构、tar/stat 品种和 root 身份。

```bash
export NG_BUNDLE=/path/to/kylin/bundle
cd "$NG_BUNDLE"
find . -maxdepth 1 -type f -printf '%f\n' | LC_ALL=C sort
sha256sum -c SHA256SUMS
wc -c NetGuardKylinClientSetup.run
ssh root@<host> 'uname -m; cat /etc/os-release; id -u; tar --version; stat --version'
```

预期输出：文件集合仅为 `NetGuardKylinClientSetup.run`、`kylin-client-payload.tar.gz`、`payload.sha256`、`SHA256SUMS`，不得出现第五个交付文件；`sha256sum -c` 依次显示 `NetGuardKylinClientSetup.run: OK`、`kylin-client-payload.tar.gz: OK`、`payload.sha256: OK` 并返回 0。验收机 `uname -m` 为 `aarch64`、`id -u` 为 `0`，系统分别为 2303/2403；记录 `.run` 实际字节数（复审所述真实 ARM64 载荷约 73 MB，以本轮实测和 SHA256SUMS 为准，不预设逐字节大小）以及 tar/stat 的实际版本。tar/stat 不支持下述 GNU 风格显示参数时须如实记录，不得拿 Git Bash 输出顶替真机结果。

### M3-01 root 推送、安装与四口径成功门

- [ ] **状态：not_run。** 从管理机向验收机 root 推送单文件并静默安装，保留本次控制台输出、退出码、布局和单元状态；不得只凭 scp/ssh 已连接判成功。

```bash
scp kylin/bundle/NetGuardKylinClientSetup.run root@<host>:
ssh root@<host> 'unset NG_KYLIN_TEST_INSTALL_ROOT NG_KYLIN_SYSTEMCTL_STUB; sh NetGuardKylinClientSetup.run --silent --server <服务器IP>:8888'
rc=$?
printf 'INSTALL_RC=%s\n' "$rc"
test "$rc" -eq 0
ssh root@<host> 'stat -c "%a %U:%G %n" /opt/netguard/client/NetGuardKylinClient /etc/systemd/system/netguard-watermark.service /etc/systemd/system/netguard-kylin-client.service /etc/netguard/server.conf; systemctl is-enabled netguard-watermark.service netguard-kylin-client.service; systemctl is-active netguard-watermark.service'
```

预期输出：`.run` 外层与安装器的两次 payload 逐文件校验均静默执行，不打印任何逐文件 `: OK` 行；正确静默安装的控制台只有以下一行成功哨兵，且 `INSTALL_RC=0`：

```text
[RESULT] SUCCESS rc=0
```

payload 被篡改时校验静默但失败如实：`.run` 外层打印 `payload sha256 mismatch` 并以退出码 11 停止（见本节退出码表第 11 行与后文损坏包用例），不得因校验不打印逐文件 OK 行而误判通过。

`[RESULT] SUCCESS rc=0` 只在本次新建暂存捕获中的 `--self-check` 末行通过固定 11 字段和 `"supported":true` 成功后打印；该暂存 JSON 会随暂存目录清理，须保存本项控制台日志，不能拿旧 journal 冒充本次新鲜自检。二进制为 root 0755，两个 unit 和 `server.conf` 为 root 0644；`server.conf` 仅一行 `<服务器IP>:8888`。两个 `is-enabled` 均为 `enabled`，水印单元 `is-active` 为 `active`；oneshot 自检单元只要求 enabled，不要求常驻 active。布局只能是 `/opt/netguard/client/NetGuardKylinClient`，`--dest` 不接受其他生产路径。

安装失败按交付表现行退出码表记录，`.run` 原样透传；不得自行增加或改义：

| 退出码 | 当前实现含义 |
|---:|---|
| 0 | 字节校验、root 布局、两个单元启用和本次新鲜自检门全部通过 |
| 1 | 用法错误：参数缺失/非法、`--server` 不是 `host:port`，或 `--dest` 不是 `/opt/netguard/client` |
| 10 | 非 root 执行 |
| 11 | payload/manifest 缺失或哈希校验失败 |
| 12 | 暂存、备份、目录创建或文件落位失败 |
| 13 | `systemctl daemon-reload` 或 `enable --now` 失败，进入逆序回滚 |
| 14 | 本次新鲜自检执行/末行 JSON/字段/`supported` 门失败，进入逆序回滚 |
| 15 | 交互安装手动取消或确认输入 EOF |

### M3-02 凭据带外、自检、守护起与水印出现

- [ ] **状态：not_run。** 安装成功后按既有受控流程另做一次 root-only 凭据带外下发；包和安装器不得生成、嵌入或回显凭据。随后核验自检、重启守护并观察真实桌面。

```bash
# 先按既有带外流程下发非空 /etc/netguard/device.credential；不得把内容复制到本清单。
ssh root@<host> 'test -s /etc/netguard/device.credential && /opt/netguard/client/NetGuardKylinClient --self-check'
ssh root@<host> 'systemctl restart netguard-watermark.service; sleep 3; systemctl is-active netguard-watermark.service; journalctl -u netguard-watermark.service -b --since "-5 min" --no-pager'
```

预期输出：自检是依次含 `OS, arch, displayServer, wdaEffective, supported, degraded, reason, x11Libraries, evidenceKey, credential, daemon` 的 11 字段 JSON，`supported=true`、`wdaEffective=false`、`evidenceKey="baked"`、**`credential="provisioned"`**、`daemon="available"`；`missing` 和 `unknown` 均不算带外下发完成，不能用 `evidenceKey` 代替凭据核验。纯 SSH 环境没有 DISPLAY/XDG_SESSION_TYPE 时，自检可如实为 `displayServer="unknown"`、`degraded=true`、`reason="display-server-degraded"`，不得为追求好看而伪造 x11。守护为 `active`，最新日志出现 `NG-KYLIN daemon active user=<username> policy=<policy_id> rev=<rev>`；活动桌面肉眼和手机实拍可见可读水印。水印生效仍以 M1-00 至 M1-13（含手机实拍）分别通过为准，本项的批推 SUCCESS 不是替代品。

### M3-03 同版本二次推送幂等与保留边界

- [ ] **状态：not_run。** 在已安装且凭据已带外的机器上再次完整 scp + 安装同一 `.run`，对比前后哈希与运行状态。 Watch 合法更新的 `policy.cache` 不做静态相等假设，另用本轮 root-only sentinel 检查安装器不碰机器数据。

```bash
ssh root@<host> 'umask 077; printf "%s\n" m3-preserve > /var/lib/netguard/m3-acceptance.sentinel; sha256sum /etc/netguard/device.credential /etc/netguard/server.conf /var/lib/netguard/m3-acceptance.sentinel /opt/netguard/client/NetGuardKylinClient /etc/systemd/system/netguard-watermark.service /etc/systemd/system/netguard-kylin-client.service > /root/m3-before.sha256'
scp kylin/bundle/NetGuardKylinClientSetup.run root@<host>:
ssh root@<host> 'unset NG_KYLIN_TEST_INSTALL_ROOT NG_KYLIN_SYSTEMCTL_STUB; sh NetGuardKylinClientSetup.run --silent --server <服务器IP>:8888'
rc=$?
printf 'SECOND_INSTALL_RC=%s\n' "$rc"
test "$rc" -eq 0
ssh root@<host> 'sha256sum /etc/netguard/device.credential /etc/netguard/server.conf /var/lib/netguard/m3-acceptance.sentinel /opt/netguard/client/NetGuardKylinClient /etc/systemd/system/netguard-watermark.service /etc/systemd/system/netguard-kylin-client.service > /root/m3-after.sha256; diff -u /root/m3-before.sha256 /root/m3-after.sha256; systemctl is-active netguard-watermark.service; find /opt/netguard /etc/systemd/system -maxdepth 1 \( -name ".kylin-install.*" -o -name ".netguard-*.backup.*" \) -print'
```

预期输出：第二次仍显示五个 payload 文件 `OK`、`[RESULT] SUCCESS rc=0` 和 `SECOND_INSTALL_RC=0`；前后六个被保护/交付文件的 SHA256 清单 `diff` 无输出，凭据、server.conf、本轮数据 sentinel 与同版本交付字节不变，守护恢复 `active`，正常结束后无暂存/备份残留。不得以 stub 重推记录回填本项；真实二次推送的 systemd 重载、运行中替换与新鲜自检均须留证。

### M3-04 共享传输副本先被 SHA256SUMS 拦下

- [ ] **状态：not_run。** 只在临时副本模拟共享传输字节变化，先验证管理机的外置哈希门；损坏副本不得推送，原 bundle 不得修改。

```bash
export NG_CORRUPT=$(mktemp -d)
cp "$NG_BUNDLE/NetGuardKylinClientSetup.run" "$NG_BUNDLE/kylin-client-payload.tar.gz" "$NG_BUNDLE/payload.sha256" "$NG_BUNDLE/SHA256SUMS" "$NG_CORRUPT/"
printf '%s\n' 'shared-transfer-corruption' >> "$NG_CORRUPT/NetGuardKylinClientSetup.run"
(cd "$NG_CORRUPT" && sha256sum -c SHA256SUMS)
outer_rc=$?
printf 'CORRUPT_BUNDLE_RC=%s\n' "$outer_rc"
test "$outer_rc" -ne 0
```

预期输出：未改动的 tar.gz 和外置 `payload.sha256` 为 `OK`，被改动的 `.run` 显示 `NetGuardKylinClientSetup.run: FAILED`，命令返回非零并给出校验和不匹配警告；流程在此停止，不执行 scp。本项证明传输前外置门，不宣称任意截断/任意 tar 损坏都必然映射为安装器退出码 11。

### M3-05 .run 内嵌 payload 哈希失败返回 11

- [ ] **状态：not_run。** 另行制作“tar 可解、其中客户端字节与内嵌 manifest 不符”的受控副本，验证真实 `.run` 在调用安装器和 systemctl 前拒绝。使用已安装机器时须先记录守护状态，失败不得清除既有安装。

```bash
mkdir "$NG_CORRUPT/repack"
tar -xzf "$NG_BUNDLE/kylin-client-payload.tar.gz" -C "$NG_CORRUPT/repack"
printf '%s\n' 'tampered-after-manifest' >> "$NG_CORRUPT/repack/NetGuardKylinClient"
tar -czf "$NG_CORRUPT/kylin-client-payload.tar.gz" -C "$NG_CORRUPT/repack" NetGuardKylinClient netguard-kylin-client.service netguard-watermark.service kylin-install.sh kylin-uninstall.sh payload.sha256
awk '{print} $0 == "__NG_PAYLOAD__" {exit}' "$NG_BUNDLE/NetGuardKylinClientSetup.run" > "$NG_CORRUPT/run-header"
cat "$NG_CORRUPT/run-header" "$NG_CORRUPT/kylin-client-payload.tar.gz" > "$NG_CORRUPT/NetGuardKylinClientSetup-corrupt.run"
scp "$NG_CORRUPT/NetGuardKylinClientSetup-corrupt.run" root@<host>:
ssh root@<host> 'sh NetGuardKylinClientSetup-corrupt.run --silent'
corrupt_rc=$?
printf 'CORRUPT_RUN_RC=%s\n' "$corrupt_rc"
test "$corrupt_rc" -eq 11
ssh root@<host> 'systemctl is-active netguard-watermark.service; test -s /etc/netguard/device.credential'
```

预期输出：`.run` 先成功解 tar，再打印精确文本 `payload sha256 mismatch`，`CORRUPT_RUN_RC=11`，不得出现 `[RESULT] SUCCESS rc=0`；既有守护保持 `active`，凭据仍在。该受控用例对应内嵌哈希分支； gzip/tar 结构本身损坏时可由 tar 以其自身非零码中止，不得篡写成 11。测试结束仅删除损坏包副本，保留原始交付物。

### M3-06 真机 tar 解包、GNU 风格断言兼容与实际 mode/hash

- [ ] **状态：not_run。** 把原始 tar.gz 送到每种麒麟版本，实际解包并核对六成员、五文件 manifest 与 mode；同时留下卸载脚本所在的受控解包目录。

```bash
scp kylin/bundle/kylin-client-payload.tar.gz root@<host>:
ssh root@<host> 'test ! -e /root/m3-kylin-payload && mkdir -m 700 /root/m3-kylin-payload && tar -xzf kylin-client-payload.tar.gz -C /root/m3-kylin-payload && cd /root/m3-kylin-payload && tar -tzf /root/kylin-client-payload.tar.gz && sha256sum -c payload.sha256 && stat -c "%a %n" NetGuardKylinClient kylin-install.sh kylin-uninstall.sh netguard-kylin-client.service netguard-watermark.service payload.sha256 && tar -tvzf /root/kylin-client-payload.tar.gz'
```

预期输出：tar 恰含 `NetGuardKylinClient`、两个 unit、`kylin-install.sh`、`kylin-uninstall.sh`、`payload.sha256` 六成员；manifest 五个文件均 `OK`。客户端和两个脚本实际 mode 为 `755`，两个 unit 与 manifest 为 `644`。现有回归解析的是 GNU `tar -tvzf` 首列和 `stat -c` 格式；若某麒麟 tar/stat 品种的列表格式或参数不同，须保存真实输出并用等价的只读方式核实相同 mode/hash 语义，不得把解析器不兼容伪报为产品通过，也不得用 Windows 沙箱结果代替。M3-01/M3-03 必须已经执行真实约 73 MB 级 ARM64 `.run`，本项不接受只解 stub 小包作为充分证据。

### M3-07 卸载保留凭据/数据与真实二次卸载

- [ ] **状态：not_run。** 从上一项解包目录以 root 执行卸载，比较凭据、server.conf 和本轮数据 sentinel；随后再执行一次，专门观察缺失单元下的真实幂等性。

```bash
ssh root@<host> 'sha256sum /etc/netguard/device.credential /etc/netguard/server.conf /var/lib/netguard/m3-acceptance.sentinel > /root/m3-uninstall-before.sha256; sh /root/m3-kylin-payload/kylin-uninstall.sh'
uninstall_rc=$?
printf 'UNINSTALL_RC=%s\n' "$uninstall_rc"
test "$uninstall_rc" -eq 0
ssh root@<host> 'set -e; test ! -e /opt/netguard/client && test ! -e /etc/systemd/system/netguard-watermark.service && test ! -e /etc/systemd/system/netguard-kylin-client.service; sha256sum /etc/netguard/device.credential /etc/netguard/server.conf /var/lib/netguard/m3-acceptance.sentinel > /root/m3-uninstall-after.sha256; diff -u /root/m3-uninstall-before.sha256 /root/m3-uninstall-after.sha256; systemctl is-active netguard-watermark.service || true'
ssh root@<host> 'sh /root/m3-kylin-payload/kylin-uninstall.sh'
second_uninstall_rc=$?
printf 'SECOND_UNINSTALL_RC=%s\n' "$second_uninstall_rc"
```

预期输出：首次 `UNINSTALL_RC=0`，程序目录和两个 unit 文件删除，守护停止；凭据、server.conf、`/var/lib/netguard` 中本轮 sentinel 的哈希前后一致，`diff` 无输出。卸载脚本只返回 `0/10/13`，不得删除 `/etc/netguard` 或机器数据。

当前卸载脚本删除 unit 后**不执行 `daemon-reload`，也没有缺失单元特殊处理**。幂等验收目标是第二次仍返回 0；若真实 systemctl 对已缺失单元返回失败，脚本会按现状返回 `SECOND_UNINSTALL_RC=13`，本项须判失败并记录真实 stderr，不能宣称二次卸载幂等已通过。首次删除后 systemd 是否仍有缓存视图也须记录；如需在记录后手工执行 `systemctl daemon-reload` 清理验收机，该管理员工步不得反写为脚本自身已执行。

### M3-08 安装信号中断观察（仅 EXIT trap 的现状）

- [ ] **状态：not_run。** 只在具有可恢复快照的专用验收机、维护窗口内观察 TERM/KILL 中断；不得在唯一生产机上做破坏性注入。先记录正常安装和布局，再在覆盖暂存/备份/落位窗口的时刻中断真实 `.run`，检查现场并恢复快照。

```bash
ssh root@<host> 'cd /root && timeout --signal=TERM --kill-after=5s <覆盖暂存或备份窗口的实测延迟> sh NetGuardKylinClientSetup.run --silent --server <服务器IP>:8888'
signal_rc=$?
printf 'SIGNAL_PROBE_RC=%s\n' "$signal_rc"
ssh root@<host> 'find /opt/netguard /etc/systemd/system -maxdepth 1 \( -name ".kylin-install.*" -o -name ".netguard-*.backup.*" \) -print; ls -ld /opt/netguard/client /etc/systemd/system/netguard-watermark.service /etc/systemd/system/netguard-kylin-client.service 2>&1; systemctl status netguard-watermark.service --no-pager || true'
```

预期输出：如实记录实际信号时刻、返回码、旧/新布局、unit 状态和残留目录；`timeout` 的 124 或 shell 的 143 不是 install.sh 退出码表的新定义。当前安装器和 `.run` 仅有 EXIT 清理 trap，没有独立 INT/TERM/KILL 回滚编排，kill 落在旧目的地已移入暂存之后时可能搁浅 `.kylin-install.*` 或 unit 备份并破坏可用布局；一旦出现，必须按快照/备份人工恢复并保留失败证据，不得写成“信号安全”或“所有中断均自动回滚”。KILL 无法由 shell trap 处理，不得纳入自动清理承诺。卸载脚本同样没有信号回滚编排；若另做卸载中断，只能在同一类可恢复快照环境记录实际停止/删除阶段，不得因本项只测安装而宣称卸载信号安全。

### M3-09 批推后既有证据边界回归（关联 M2-09 / M2-10）

- [ ] **状态：not_run。** 在重推后的真实守护上复验 M2-09 和 M2-10，确认批推 SUCCESS 没有掩盖既有 `.sent` 清理与 `_gate` 内同步上传边界；不得为 M3 重复删除共享历史证据。

```bash
# 严格按 M2-09 的专用夹具触发 Prune 后（target 仅指本轮已上传测试证据）：
target=<本轮已上传且有.sent的测试NGS绝对路径>
test ! -e "$target" && test -f "$target.sent"
find "$(dirname "$target")" -maxdepth 1 -type f -printf '%f\n' | sort
# 按 M2-10 分别观察正常网络、拒绝与网络黑洞：
date --iso-8601=seconds
journalctl -u netguard-watermark.service -b --since '-30 min' --no-pager
systemctl show netguard-watermark.service -p MainPID -p CPUUsageNSec
```

预期输出：Prune 仍只删除超期 `.ngs`，相邻 `.sent` 保留、可能留下非空日期目录，且 `.sent` 不计入配额字节；不得宣称孤儿标记已修复。自动上传仍在守护 `_gate` 内同步调用，单个 HTTP Timeout/ReadWriteTimeout 均为 30000 ms，网络黑洞可能阻塞同 gate 的 Raise/Watch 和会话切换；记录实际阻塞秒数、置顶延迟与恢复情况，不把 fake 即时返回写成“真机无阻塞”。完整判定步骤与通过标准分别沿用 M2-09、M2-10，两项初值仍为 not_run。

### M3-10 2303 与 2403 分别闭环

- [ ] **状态：not_run（2303）。** 在银河麒麟 V10 SP1 2303 ARM64 上逐项完成 M3-00 至 M3-09，回填四产物哈希、真实安装/重推/损坏拦截/卸载输出、凭据与数据前后哈希、tar/stat 版本、守护与水印证据以及信号/性能观察位置。
- [ ] **状态：not_run（2403）。** 在银河麒麟 V10 SP1 2403 ARM64 上逐项完成 M3-00 至 M3-09，回填四产物哈希、真实安装/重推/损坏拦截/卸载输出、凭据与数据前后哈希、tar/stat 版本、守护与水印证据以及信号/性能观察位置。

预期输出：两个版本分别满足批推成功四口径，真实二次推送幂等、损坏包被哈希拦下、卸载保留凭据/数据，并由 M1 清单证明水印出现与手机实拍可读。任何正向安装/重推非零、凭据/数据被安装或卸载触碰、二次卸载非零、缺失单元/daemon-reload 异常、暂存搁浅或 mode/hash 不符均须按真实结果记录并修复后复验；观察项无法安全执行时继续 not_run，不得豁免。真实批量规模、5000 规模与长期稳定性不在两台单机构造通过证据之内，仍保持 **not_run**；只有两版本各自完成适用项回填，才可宣称 M3 真机验收完成。
