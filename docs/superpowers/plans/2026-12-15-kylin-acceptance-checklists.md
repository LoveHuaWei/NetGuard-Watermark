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

预期输出：自检是依次含 `OS, arch, displayServer, wdaEffective, supported, degraded, reason, x11Libraries, evidenceKey, credential, daemon` 的 11 字段 JSON；`wdaEffective=false`、`evidenceKey="baked"`、带外凭据存在时 `credential="provisioned"`、`daemon="available"`。本里程碑 Linux 的 `x11Libraries="not_run"` 仅表示六库探测尚未验收，不得写成加载成功。单元显示 `Type=simple`、`Restart=always`、`RestartSec=5`。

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
