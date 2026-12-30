# macOS 十项保护部署与验收

适用于有本机管理权限、使用规则模式和固定出口的单用户测试机。以下十项会互相依赖。**默认只生成文件，安装技能不会改变网络。** 用已有生产配置升级时先做副本，禁止把新服务直接覆盖到旧目录。全程不要上传订阅、节点、IP、LuLu 导出、日志或账号目录。

## 1 · 准备及生成

按[基础安装第 1 节](setup.md)准备 P、CORE、权限和三个私有输入文件。以下命令在含 SKILL.md 的目录执行，替换 TUN 为实际核验的接口。需要 Python 3.9+、可受信任的 PyYAML 环境、可用的 GeoSite、GeoIP、ASN 分类数据以及可以通过本机 Unix socket 查询的 Mihomo。不要把控制接口开放到局域网。

~~~sh
umask 077
P="$HOME/.local/share/claude-guard"
D="$P/full-candidate"
CORE="/Applications/Clash Verge.app/Contents/MacOS/verge-mihomo"
TUN="utun9"  # 示例，请替换
python3 -m venv "$P/check-env"
PY="$P/check-env/bin/python"
"$PY" -m pip install PyYAML
"$PY" -I scripts/build.py --full --tun "$TUN" --node "$P/node.json" --verify "$P/verify.json" --cn "$P/cn.txt" --core "$CORE" --out "$D"
"$CORE" -t -d "$D" -f "$D/core.json"
plutil -lint "$D/agent.plist" "$D/daemon.plist"
~~~

每一步失败都停止。完整模式的出口检测域名须有公网 A 记录。若没有审核过的国内地址清单，可省略 --cn 和路径，此时 PF 会拦截国内公网网页。不要提交 D 或把它放进同步盘。

**可选通话例外**　上述命令默认拒绝所有进入规则的 UDP。仅当另有已验证的本机 SOCKS5 UDP 转发器时，在生成命令追加 --voice-uid 和 --voice-port 及各自的值。要求专用非登录 UID ≥ 1000、独占回环端口、独立校验国内 IPv4 目标及调用方。确认桌面用户能用 lsof 读取其监听 UID，无法核验则停止。主规则只把 TUN 中指定路径的微信主程序发往 CN 的 UDP 送往该端口，PF 允许该 UID 到清单内 IPv4。其他本机进程若能滥用转发器仍有风险。仓库不提供转发器，未验证通话时不要承诺可用。

可选[国内直连、自动回退和精简规则](domestic.md)。生成前阅读，使用同一批私有候选。默认不启用。

## 2 · 核对分流

在原始配置副本的最后一步应用 D/full.js，替代基础版 JS。保留原逻辑，避免重复应用两套模式。脚本开启 TUN 自动路由和严格进程查询，固定接口名。客户端可能在之后覆盖配置。原尾部须依次为以下三条，原有策略名可以不同。

~~~text
GEOSITE,geolocation-!cn,原境外策略
GEOIP,CN,DIRECT
MATCH,原最终策略
~~~

检查更早的直连、拒绝、规则集、其他 VPN、TUN 排除、DNS 劫持和节点底层路由。匿名兜底只匹配指定入口中进程名与路径都为空且走到尾部的连接。浏览器没有全进程代理。规则可能压过更严格的订阅限制，有冲突时不要应用。脚本失败可能继续沿用旧配置。

## 3 · LuLu 与 PF

先退出受保护应用。取得设备所有者对防火墙和联网变更的明确授权。备份并试还原，先以一个测试对象试点。在 [LuLu](https://github.com/objective-see/LuLu) 中核对应用签名和路径，手工配置持久规则。不要直接写入系统规则库。关闭被动模式，检查白名单、全局放行、路径放行和自动允许规则。不要盲目删除其他应用的规则。

下表的「一对」指一条禁止任意地址任意端口，加一条仅允许 127.0.0.1 和生成时的 --listen 端口，默认 18128。均使用普通地址匹配。文件夹需为目录通配规则。先用受控连接确认具体允许与广泛阻止的优先级。只拦截导致无法联网也不能算验收通过。

| 规则对象 | 要求 |
| --- | --- |
| Anthropic 签名的 com.anthropic.claudefordesktop 和 com.anthropic.claude-code | 每个标识一对 |
| /Applications/Claude.app/* | 一对 |
| ~/Library/Application Support/ClaudeGuardProfiles/A/claude-code/* 和 B 对应目录 | 每个目录只设任意阻止，展开为绝对路径 |
| 可选 Duet 的 com.anthropic.aibo.macOS、同标识后接 .widget、.computer-use-helper | 每项一对，核验时加 --duet |

先在本机确认实际二进制和目录存在。可预建权限 700 的空目录，禁止复制已有账号或凭据。若 LuLu 无法添加相应规则、签名不符、缺少 Code 或规则库不可读，停止完整部署。不要为了生成规则裸启动应用。检查器读取特定版本的 LuLu plist，格式不兼容时会拒绝启动。

按[安装第 2 至 3 节](setup.md)分步接入独立守卫、主规则与 PF，跳过基础版 JS 的复制。PF 的 pilot、on、status 和开机维护都要核验。使用本版本配套的维护脚本，旧版没有检查记录。每 20 秒维护一次，检查器要求 35 秒内 root 写出的候选摘要匹配。该记录仅说明最近检查过挂载点、表名和数量，不能证明实时规则内容、顺序或接口没有变化。

## 4 · 检查与启动

参数应来自同一运行内核。RUNTIME 指向由客户端生成的实际 YAML，SOCK 指向其受信任的本机控制套接字。检查会通过守卫访问核准的出口检测服务和加密解析服务，可能使用近期缓存。无需 sudo，禁止以 root 启动桌面程序。

~~~sh
SOCK="/path/to/controller.sock"
RUNTIME="/path/to/runtime.yaml"
"$PY" -I "$D/launch.py" --socket "$SOCK" --runtime "$RUNTIME"
~~~

安装 Duet 时每次追加 --duet。仅检查成功且用户要求启动时，在同一命令追加 --launch A 或 --launch B。一次只运行一个，切换前自行正常退出已有实例。两个全新目录不会迁移登录态。先核对实际数据目录、代理参数和连接，再使用账号。客户端可能忽略参数或复用会话。直接点开应用、自动更新重启、浏览器拉起辅助程序和单独启动 Duet 都会跳过启动检查。检查器不会持续监控已启动程序。

## 5 · 十项验收清单

| 项 | 验收方法 |
| --- | --- |
| 1 双账号检查 | 分别移除测试副本中 A 或 B 的必要规则，两个入口都应拒绝启动 |
| 2 固定代理 | 核对两个独立目录、[Electron 参数](https://www.electronjs.org/docs/latest/api/command-line-switches)和子进程代理变量，检查实际连接 |
| 3 LuLu | 确认扩展启用，检查直连阻止、回环可达及 Duet 三项，核查签名变化 |
| 4 TUN | 对照运行接口、模式与实际路由，分别验证 IPv4 和 IPv6 |
| 5 进程 | 用自有测试域名验证 Desktop、Code、Helper 和 Duet 的路径或名称命中 |
| 6 目的地 | 分别验证浏览器域名、分类、ASN、IPv4 与 IPv6，抽查国内直连 |
| 7 匿名兜底 | 测进程信息为空的境外、国内和最终匹配，排查更早的直连 |
| 8 独立守卫 | 在隔离机模拟错误出口、节点中断、守卫停止，检查实际 TLS 和数据传输 |
| 9 加密解析与 UDP | 模拟两个解析器都不可用，确认守卫拒绝新域名。另测 WebRTC、QUIC、系统 DNS 和微信 |
| 10 PF | 获准后在隔离机测试 Clash 退出、关开保护与重启，检查物理接口是否发出 SYN 和 UDP |

守卫经独立内核查询 [Cloudflare](https://developers.cloudflare.com/1.1.1.1/encryption/dns-over-https/make-api-requests/dns-json/) 或 [Google](https://developers.google.com/speed/public-dns/docs/doh/json)。解析方可见查询域名。仅处理交给守卫的域名，直接提供公网 IPv4 时无须解析。系统、浏览器及主内核可能更早发起 DNS 请求。出口成功缓存 15 秒，失败缓存 3 秒。已有连接不会自动撤销。PF 有端口、地址和接口例外。更新应用、订阅、分类库或切换网络后重新验收。

回退时先停测试流量，按[安装第 4 节](setup.md)恢复服务、脚本和 PF，按备份恢复本次改过的 LuLu 规则。保留账号数据。PF 关闭或检查记录过期时不要绕开启动检查。
