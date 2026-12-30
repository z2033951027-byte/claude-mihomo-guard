# Claude 分流守卫

给 macOS 上使用 Clash Verge Rev / Mihomo 规则模式的人。让 Claude Desktop、Claude Code 和网页的已识别连接使用一个指定出口，保留其他应用原有的分流顺序。

**默认阻断命中的 Claude 流量。** 安装技能不会启用规则。脚本生效后，只有选好合适的出口才能联网。仓库不提供节点、订阅或个人配置。

## 国内直连和单站自动回退

完整模式可选 [国内网页配置与验收](skills/claude-mihomo-guard/references/domestic.md)。传入 `--web` 后，国内网页优先直连，连接失败时只为该主机和端口尝试指定代理。支持 .cn、GeoSite CN 及自选域名，合并重复后缀，保留其他 TCP 端口直连。Claude 保护和微信 UDP 规则优先。不会重发已提交的业务数据。

默认关闭。需要本机分类库、国内地址清单、固定代理和独立的本机转发器。端口由使用者选择，认证口令在本机生成。不要公开生成文件。网站自身报错、验证码和已建立连接中断无法靠此功能修复。

## 完整模式的十项保护

[完整模式部署和逐项验收](skills/claude-mihomo-guard/references/full.md) · [基础安装、开关与回退](skills/claude-mihomo-guard/references/setup.md) · [私有配置生成器](skills/claude-mihomo-guard/scripts/build.py)

| 位置 | 机制 |
| --- | --- |
| 启动入口 | ① A/B 任一必要规则缺失就拒绝启动，② 两个独立目录固定本机代理 |
| 应用防火墙 | ③ 核对手工配置的 LuLu 规则，支持额外检查 Duet 三个进程 |
| 主 Mihomo | ④ TUN 接管，⑤ 进程和辅助程序，⑥ 域名、网段和 ASN，⑦ 未识别进程的境外与最终匹配兜底 |
| 独立守卫 | ⑧ 单节点内核与出口核验，⑨ 守卫域名加密解析及主内核 UDP 限制 |
| 系统防火墙 | ⑩ macOS PF 整机网页端口保护、开关与开机维护 |

十项相互依赖。完整模式需显式使用 --full，默认拒绝进入规则的 UDP，可能中断微信通话。可选对接自备的专用转发器。只在本机填入自己的节点、出口和国内地址清单。LuLu 需自行安装配置。直接打开应用会跳过启动检查。PF 存在例外，不能据此保证零泄漏或账号安全。

## 两种用法

### 让助手生成候选

在仓库根目录选一条执行。目标已存在时先比较版本。

~~~sh
# Codex
mkdir -p ~/.codex/skills && test ! -e ~/.codex/skills/claude-mihomo-guard && cp -R skills/claude-mihomo-guard ~/.codex/skills/
# Claude Code
mkdir -p ~/.claude/skills && test ! -e ~/.claude/skills/claude-mihomo-guard && cp -R skills/claude-mihomo-guard ~/.claude/skills/
~~~

新会话中输入「使用 $claude-mihomo-guard 按完整模式生成十项保护，核实微信 UDP 转发器是否可用，先生成候选和测试结果，不改现网。」Claude Code 可用 /claude-mihomo-guard 调用。

### 仅手工配置基础分流

1. 备份原配置和增强脚本，创建测试副本。确认处于规则模式、进程识别开启，目标流量确实进入内核。
2. 打开 [JS 脚本](skills/claude-mihomo-guard/assets/claude-guard.js)，在本地副本中把 target 改成 proxies 中已有的单节点名称，例如下方的 MyFixedProxy。只引用自己信任的节点。脚本不核实上游出口。
3. 在测试副本的脚本增强入口使用完整脚本。若已有 main 函数，保留旧逻辑并在其生成配置后调用重命名的守卫函数。避免两个同名 main。每次从原配置生成。
4. 用本机内核检查最终配置，再核对实际命中顺序。脚本前置规则可能覆盖原先更严的限制。遇到冲突、脚本报错或仍在使用旧配置时不要登录。回退时先停止 Claude 流量，再恢复原配置和脚本。

~~~js
const options = { target: "MyFixedProxy", guardPort: 0, anonymous: false, geo: false };
~~~

| 出口或选项 | 行为 |
| --- | --- |
| 空、缺失、重名、策略组、链式 dialer-proxy、未支持类型 | 命中后 REJECT |
| ss、trojan、vmess、vless、hysteria2、tuic、anytls 单节点 | 转发匹配的 TCP，拒绝匹配的 UDP |
| 已有本机 HTTP 守卫节点，server 为 127.0.0.1 | 仅允许匹配的 TCP 443，须自行验证守卫不会回退直连 |
| geo | 增加 GEOSITE anthropic 和 AS399358，需可用分类库 |
| anonymous | 仅对指定入口且进程名和路径均为空的连接增加两处兜底，可能阻断其他应用 |

匿名选项要求原末三条依次为 GEOSITE,geolocation-!cn,策略、GEOIP,CN,DIRECT 和 MATCH,策略。两处兜底分别插在第一条和第三条之前。更早命中的规则仍然有效。

## 覆盖边界

- 进程规则覆盖常见 macOS 应用路径、ClaudeTwin 的 A/B 子目录和部分辅助进程名。浏览器依赖域名等目的地信息。静态域名与地址段会变化，共享 IP 可能误匹配。
- 使用基础版 JS 时不新增微信 UDP 例外，不全局封锁 UDP。原有国内分流和通话规则保留，优先级低于 Claude 匹配。其他应用访问命中地址也受影响。
- 内核退出、绕过代理、已有连接、未识别流量、DNS 和 WebRTC 需要独立验证。此脚本不能保证握手前拦截，也不保证账号状态。

## 复测

使用 Node.js 22 运行结构测试。其余命令还需要 macOS、sandbox-exec、Python 3 和本机 Mihomo。测试只用合成配置，在临时目录启动只允许回环外连的内核，将域名替换为 .test，验证正常转发、拒绝非 443、模拟守卫关闭和直连对照。不会登录账号或启动微信。

~~~sh
node tests/check.cjs
python3 tests/loopback.py "/Applications/Clash Verge.app/Contents/MacOS/verge-mihomo"
python3 -B tests/guard.py "/Applications/Clash Verge.app/Contents/MacOS/verge-mihomo"
python3 -B tests/guard.py "/Applications/Clash Verge.app/Contents/MacOS/verge-mihomo" --full
python3 -B tests/full.py "/Applications/Clash Verge.app/Contents/MacOS/verge-mihomo" "/path/to/geo-data"
python3 -B tests/domestic.py "/Applications/Clash Verge.app/Contents/MacOS/verge-mihomo" "/path/to/geo-data"
~~~

最后两条需本机 geosite.dat、Country.mmdb、ASN.mmdb 和 geoip.dat。隔离内核关闭 TUN，读取真实规则顺序，模拟 TUN 状态和 LuLu 条目。独立守卫测试使用真实本机内核、临时 TLS 证书和模拟上游，分别验证出口匹配、地址不符与上游离线。PF 使用系统解析器检查语法，开关逻辑用模拟命令测试。没有加载系统规则或验证真实重启与发包。

[技能工作流](skills/claude-mihomo-guard/SKILL.md) · [Mihomo 规则文档](https://wiki.metacubex.one/config/rules/) · [Claude Code 网络文档](https://code.claude.com/docs/en/network-config) · [社区域名参考](https://github.com/v2fly/domain-list-community/blob/master/data/anthropic) · [分类数据](https://github.com/MetaCubeX/meta-rules-dat)
