# Claude 分流守卫

给 macOS 上使用 Clash Verge Rev / Mihomo 规则模式的人。让 Claude Desktop、Claude Code 和网页的已识别连接使用一个指定出口，保留其他应用原有的分流顺序。

**默认阻断命中的 Claude 流量。** 安装技能不会启用规则。脚本生效后，只有选好合适的出口才能联网。仓库不提供节点、订阅或个人配置。

## 三层保护

| 层级 | 做什么 | 依赖 |
| --- | --- | --- |
| 分流 | 识别双账号、辅助进程和 Claude 域名 | 主 Mihomo 已接管连接 |
| [独立守卫](skills/claude-mihomo-guard/scripts/relay.py) | 限制 CONNECT 443，通过独立单节点内核校验预期出口 IP，末条拒绝 | 自备固定 IP 的 Trojan、AnyTLS 或指定 SS 节点 |
| [整机网页保护](skills/claude-mihomo-guard/scripts/firewall.sh) | 主 Clash 退出后仍可拦截未获豁免的 TCP 80、443、8443 和大部分公网 UDP，带开关和开机维护 | macOS PF、管理员授权、自备国内地址清单 |

**[完整安装、验证、开关与回退指南](skills/claude-mihomo-guard/references/setup.md)** · [私有配置生成器](skills/claude-mihomo-guard/scripts/build.py)

建议先说「生成独立守卫与 PF 候选，保留国内直连，列出我还缺哪些条件，暂不安装」。只在本机填配置，切勿把节点和订阅发到 Issues。PF 会影响所有应用。未配置专用转发器时微信语音视频可能中断。系统级保护不包含应用级防火墙、启动前强制检查或微信转发服务。

## 两种用法

### 让助手生成候选

在仓库根目录选一条执行。目标已存在时先比较版本。

~~~sh
# Codex
mkdir -p ~/.codex/skills && test ! -e ~/.codex/skills/claude-mihomo-guard && cp -R skills/claude-mihomo-guard ~/.codex/skills/
# Claude Code
mkdir -p ~/.claude/skills && test ! -e ~/.claude/skills/claude-mihomo-guard && cp -R skills/claude-mihomo-guard ~/.claude/skills/
~~~

新会话中输入「使用 $claude-mihomo-guard 检查双账号和网页分流，保留微信国内 UDP，先生成候选和测试结果，不改现网。」Claude Code 可用 /claude-mihomo-guard 调用。

### 手工配置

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
- 单独使用 JS 时不新增微信 UDP 例外，不全局封锁 UDP。原有国内分流和通话规则保留，优先级低于 Claude 匹配。其他应用访问命中地址也受影响。
- 内核退出、绕过代理、已有连接、未识别流量、DNS 和 WebRTC 需要独立验证。此脚本不能保证握手前拦截，也不保证账号状态。

## 复测

使用 Node.js 22 运行结构测试。后两条命令还需要 macOS、sandbox-exec、Python 3 和本机 Mihomo。测试只用合成配置，在临时目录启动只允许回环外连的内核，将域名替换为 .test，验证正常转发、拒绝非 443、模拟守卫关闭和直连对照。不会登录账号或启动微信。

~~~sh
node tests/check.cjs
python3 tests/loopback.py "/Applications/Clash Verge.app/Contents/MacOS/verge-mihomo"
python3 -B tests/guard.py "/Applications/Clash Verge.app/Contents/MacOS/verge-mihomo"
~~~

独立守卫测试使用真实本机内核、临时 TLS 证书和模拟上游，分别验证出口匹配、地址不符与上游离线。PF 使用系统解析器检查语法，开关逻辑用模拟命令测试。没有加载系统规则或验证真实重启与发包。

[技能工作流](skills/claude-mihomo-guard/SKILL.md) · [Mihomo 规则文档](https://wiki.metacubex.one/config/rules/) · [Claude Code 网络文档](https://code.claude.com/docs/en/network-config) · [社区域名参考](https://github.com/v2fly/domain-list-community/blob/master/data/anthropic) · [分类数据](https://github.com/MetaCubeX/meta-rules-dat)
