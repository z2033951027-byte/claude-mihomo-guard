# macOS 独立守卫与整机网页断网保护

先在测试 Mac 操作。生成候选无需管理员权限。以下安装步骤会改变整机联网，须由设备所有者看过影响并明确批准后分阶段执行。远程管理、正在通话、已有同名服务或 PF 冲突时暂停安装。不要让助手上传配置或打印密钥。

## 保护范围

主 Mihomo 命中的 Claude TCP 443 → 回环 CONNECT 守卫 → 带随机认证的独立 Mihomo → 一个指定的静态节点。网关丢弃原代理认证头，只在独立内核持有指定监听端口后启动。内核只允许 TCP 443 到 Pinned，末条为 REJECT。它不依赖主 Clash 的策略组。一个端口被占用时换两个未占用端口并重建。回环入口向本机进程开放，不适合不受信任的多用户环境。

PF 在主 Clash 退出后仍可运行。所有应用共享同一套例外，按目的 IP、端口及接口过滤。范围如下。

| 流量 | PF 行为 |
| --- | --- |
| TCP 80、443、8443 | 拦截例外以外的新连接。例外为本地网段、用户审核的国内 CIDR 和固定节点 IP |
| 其他 TCP | 沿用系统策略。非标准网页端口没有统一保护 |
| UDP | 拦截非本地目的地的 1–65535 端口，保留 DNS 53 和 NTP 123。会影响游戏、QUIC、语音和部分代理 |
| 语音例外 | 仅可选专用转发 UID 至已审核的国内 IPv4。规则会提前放行该 UID 的匹配流量 |
| 指定 TUN 接口 | 该接口跳过本套 PF 规则。须检查隧道外层实际出站接口及路由 |

默认不信任任何国内公网段。要保留国内直连，提供自己核验的 IPv4 和 IPv6 CIDR 清单，一行一段，不要混入代理节点、保留地址和全网段。工具拒绝部分危险范围，无法判断地域。未覆盖的国内网站也会被拦。可参考 [APNIC 地区登记资料](https://www.apnic.net/about-apnic/corporate-documents/documents/resource-guidelines/rir-statistics-exchange-format/) 整理并定期复核，注册地不保证实际服务位置。

启用 TUN 时从当前运行状态核实接口名，再用 --tun 指定。接口变更、名称复用或其他 VPN 可能导致误拦或绕行。检查固定节点 IP 未被主 TUN 重复接管，必要时由管理员配置精确的节点主机路由。切勿排除整个应用或整段公网。节点 IP 例外对整机网页端口有效，优先选专用地址。

微信语音需要另有隔离的 UDP 转发进程和独占的无登录账号，主内核仅将微信国内 UDP 送到该转发器。确认账号仅用于这个转发器，才可附加 --voice-uid 和数字 UID。不要填桌面登录用户的 UID。此仓库不安装微信转发器。没有独立转发器时不加此项，通话可能失败。

## 1 · 生成私有候选

需要本机 Python 3.9+、Mihomo、pfctl、lsof 和 launchctl。以下命令在包含 SKILL.md 的目录执行。先用本地编辑器在仓库外创建仅本人可读的 node.json。不要把真实密码写进终端命令或对话。示例保留地址会被拒绝。

~~~json
{"type":"trojan","server":"192.0.2.10","port":443,"sni":"edge.example","password":"REPLACE_LOCALLY"}
~~~

另建 verify.json，填写自己信任的 HTTPS 检测服务及预期出口。示例中的域名和地址均为占位，需在本机替换。服务必须在 443 端口返回 HTTP 200 和纯文本 IP，不能重定向。先确认所用 Python 的证书信任库有效。

~~~json
{"host":"check.example","path":"/ip","ip":"192.0.2.20"}
~~~

每次需要校验时，守卫只通过独立内核访问这个服务。服务可看到节点出口。校验成功缓存 15 秒，失败缓存 3 秒。证书错误、超时或地址不符都会拒绝这次新请求。校验无法证明不同目的地都走同一出口，缓存期及已建立连接不做实时撤销。动态出口变化后要自行重新核验并生成候选。

支持原生 TCP Trojan、AnyTLS 和基础 Shadowsocks AEAD。前两者需要有效证书以及匹配的 sni，不能关闭证书验证。ss 用 cipher 代替 sni，可选 aes-128-gcm、aes-256-gcm 或 chacha20-ietf-poly1305。不要使用插件、链式代理或订阅 URL。仅输入一个固定公网 IP 节点。

~~~sh
umask 077
P="$HOME/.local/share/claude-guard"
mkdir -p "$P"
chmod 700 "$P"
# 在这里准备 $P/node.json 、$P/verify.json 和 $P/cn.txt
chmod 600 "$P/node.json"
CORE="/Applications/Clash Verge.app/Contents/MacOS/verge-mihomo"
D="$P/candidate"
python3 -I scripts/build.py --node "$P/node.json" --verify "$P/verify.json" --core "$CORE" --out "$D" --cn "$P/cn.txt"
"$CORE" -t -d "$D" -f "$D/core.json"
plutil -lint "$D/agent.plist" "$D/daemon.plist"
~~~

如果尚无清单，可去掉 --cn 和对应路径做严格候选。使用 TUN 时给生成命令补上 --tun 和实际接口名。目录必须全新，修改参数时另选目录。生成器只写文件，调用 pfctl -n 检查语法。core.json 含明文凭据，rules.pf 含网络信息，整目录留在本机。测试失败时不继续。候选路径和解释器、内核路径写入启动项，安装后不要移动。

## 2 · 接入独立守卫

备份并试还原原增强脚本、订阅配置和既有服务。检查两个监听端口均空闲。以下仅用于新安装，遇到同名文件或服务就停。逐段执行，任何一步失败都应停止，并按后文回退。

~~~sh
L=local.claude.mihomo.guard
A="$HOME/Library/LaunchAgents/$L.plist"
mkdir -p "$HOME/Library/LaunchAgents"
test ! -e "$A" && test ! -L "$A" && install -m 600 "$D/agent.plist" "$A" && launchctl bootstrap "gui/$(id -u)" "$A"
launchctl print "gui/$(id -u)/$L"
lsof -nP -iTCP:18128 -iTCP:18129 -sTCP:LISTEN
~~~

核对两个进程均只在回环监听。复制 assets/claude-guard.js 到本地配置副本，把 options 改成下方内容。更改 --listen 后同步修改 guardPort。该选项优先于 target，自动加入回环节点，若同名节点不符合要求则阻断。保留原订阅的其他增强逻辑。

~~~js
const options = { target: "", guardPort: 18128, anonymous: false, geo: false };
~~~

对最终生成配置做内核语法检查。使用自有测试域名验证端到端 TLS 和出口 IP，核查第二内核的物理路由，无其他出口才启用。遇到早期 CONNECT 200 必须继续检查实际数据。核验 A/B 账号的进程路径、浏览器目的域名、国内直连和语音，再考虑下一步。

## 3 · 安装系统保护

仅在本机控制台进行。检查 sudo pfctl -sr 的 com.apple/* 挂载点、前置 quick 规则和其他防火墙。记录已有状态，确认没有同名锚点和服务。只复制审查过的脚本、静态规则和计数，禁止以 root 运行用户目录的脚本。根目录必须由 root 持有且普通用户不可写。以下同一 shell 函数遇错会停止。

~~~sh
B="/Library/PrivilegedHelperTools/$L"
F="/Library/LaunchDaemons/$L.pf.plist"
guard_pf() { sudo /bin/sh "$B/firewall.sh" "$@"; }
stage_guard() {
  sudo test ! -e "$F" && sudo test ! -L "$F" || return 1
  sudo mkdir -m 700 "$B" || return 1
  for item in firewall.sh rules.pf counts; do
    sudo install -o root -g wheel -m 600 "$D/$item" "$B/$item" || return 1
    sudo cmp "$D/$item" "$B/$item" || return 1
  done
  guard_pf pilot
}
stage_guard
~~~

pilot 只为文档保留地址 192.0.2.67 的 TCP 443 加一条临时阻断。先检查它出现在独立锚点，核对其他应用联网正常，再继续。若原来 PF 关闭，启动 PF 也会激活已有系统规则。

~~~sh
sudo pfctl -a com.apple/000.local.claude.guard -sr
guard_pf on && guard_pf status
~~~

用自有测试目的地同时检查物理接口 IPv4 和 IPv6。仅在隔离测试机、获准断网后模拟主 Clash 退出。确认受保护端口没有发出 SYN，国内对照正常，UDP 例外不外溢。若存在直连或影响不可接受，停止 Claude 测试并回退。通过后再配置开机维护。

~~~sh
sudo test ! -e "$F" && sudo test ! -L "$F" &&
  sudo install -o root -g wheel -m 644 "$D/daemon.plist" "$F" &&
  sudo launchctl bootstrap system "$F" && guard_pf status
~~~

## 4 · 开关、故障和回退

重新打开终端时先定义上面的 L、A、B、F 和 guard_pf。用 guard_pf status 检查，guard_pf off 关闭，guard_pf on 重开。关闭后标记会跨重启保留。off 仅移除本锚点并释放本服务的 PF 引用，不切换主 Clash。独立守卫仍会运行。不要执行全局清空规则、清空连接或关闭系统 PF 的命令。

维护服务启动时及每 20 秒检查挂载点、PF、表名和规则数量，按需重载。检查不证明表内容、规则有效顺序或所有端口都安全。系统重启、其他软件重载 PF、已有连接、DNS、回环端口被抢占、未命中进程及隧道切换均有风险。异常退出遗留锁目录时先确认没有正在执行的维护进程，由管理员核实后仅移走该锁。升级前再次做完整验收。

回退时先停止受保护应用，恢复并核对原订阅和脚本。已装系统维护服务时先执行 sudo launchctl bootout system "$F"。执行 guard_pf off，核查独立锚点为空。已装用户服务时执行 launchctl bootout "gui/$(id -u)" "$A"。将本次安装的启动项移至受控备份目录，防止重启后再次加载。保留私有配置供恢复。任何步骤失败时核实实际状态，不要强制覆盖其他服务。

参考 [Apple 启动服务说明](https://developer.apple.com/library/archive/documentation/MacOSX/Conceptual/BPSystemStartup/Chapters/CreatingLaunchdJobs.html)、[Mihomo 规则](https://wiki.metacubex.one/config/rules/) 和本机 man pfctl、man pf.conf。
