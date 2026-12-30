# 可选国内直连与自动回退

适用于 macOS 上的完整模式。基础模式及未传入 `--web` 的配置保持原行为。启用前确认使用者同意国内网站看到直连出口、失败时由代理处理，以及安装一个额外的登录服务。主配置、增强脚本、口令和登录项必须存放在仓库及同步目录外。

## 生成私有候选

先按[完整模式](full.md)准备环境、经审核的国内地址清单和原始配置副本。核对主内核能通过本机 Unix socket 读取连接状态，已安装相容的 CN、Anthropic 和境外分类库。数据可参考 [MetaCubeX 分类库](https://github.com/MetaCubeX/meta-rules-dat)。本功能不下载或覆盖分类、DNS、SNI 或防火墙数据。

在私有目录创建 web-input.json。以下仅为示例，必须替换目标、控制接口和三处端口。目标是主配置 proxies 中的单个固定代理名，不能使用策略组、直连、守卫或带 dialer-proxy 的节点。检查端口在本机空闲，避开客户端、守卫、微信转发器及其他服务。domains 是可选业务后缀组成的数组，字段必须存在，可填空数组。只填写已核实的国内域名。不要加入公共托管平台的整个后缀。

~~~json
{
  "target": "ExampleFixedExit",
  "controller": "/absolute/path/to/controller.sock",
  "port": 28140,
  "direct": 28141,
  "proxy": 28142,
  "domains": ["chaoxing.com", "weixin.qq.com", "servicewechat.com", "douyin.com", "douyinstatic.com", "xiaohongshu.com", "xhscdn.com", "bilibili.com"]
}
~~~

沿用完整模式的变量，在技能根目录生成到尚不存在的私有目录。已有微信通话例外时保留经审核的两个 voice 参数。缺少它们会导致完整模式拒绝被接管的 UDP。不要为网页回退额外开放 UDP。

~~~sh
umask 077
D="$P/web-candidate"
"$PY" -I scripts/build.py --full --tun "$TUN" --node "$P/node.json" --verify "$P/verify.json" --cn "$P/cn.txt" --core "$CORE" --web "$P/web-input.json" --out "$D"
plutil -lint "$D/web.plist"
~~~

生成器会为两个方向分别生成随机口令。full.js、web.json、web_retry.py 和 web.plist 必须来自同一次生成。脚本包含口令，只在本机加载，禁止上传或粘贴到在线工具。主配置、生成文件及日志应限制到当前用户。若客户端会同步脚本或暴露认证信息，停止部署。

## 优先级和边界

1. 保持完整模式的微信例外、UDP 拒绝和 Claude 保护前缀。保留更早的订阅例外。在匿名境外判断前插入两条规则。早先的 DIRECT、规则集或其他策略仍可能先命中，需核对实际顺序。
2. 国内集合包含 .cn、GEOSITE CN 和自选后缀。去掉大小写重复及已由父后缀覆盖的子项。只合并紧邻插入位置、被集合覆盖的连续 DIRECT 规则，遇到其他例外就停止。保留其他 TCP 端口直连，wechat.com 及子域沿用原分流。不要照抄固定条数。
3. TCP 80、443、8443 先经认证回环入口尝试直连。完整单记录 TLS ClientHello 在等到首个服务器握手响应前允许重试。普通 HTTP、分片握手通过本机控制接口确认直连成功后再传数据。直连失败或超过 2.8 秒时尝试一次指定代理，同一主机和端口 60 秒内优先代理。双路失败则关闭连接。转发器不解密 HTTPS，不重放已发送的业务内容。
4. 两个入口只监听回环，要求认证，子规则先拒绝 Claude 选择器，最后拒绝未匹配目标。对主内核未识别的应用、误分类、共享地址、已有连接和本机口令泄露仍需单独评估。控制接口不可读会影响普通 HTTP 的直连判断。转发器停机可能中断网页。证书错误、验证码、网站报错和中途断线不触发重放。

## 验收与回退

先运行仓库的 tests/domestic.py。再用私有副本核对完整模式、订阅重放、命名冲突、微信和两个账号的启动检查。检查控制接口访问权限以及监听端口归属。发现已有代理名、监听器、子规则或端口冲突就停止。通过后在获准时段备份、试还原并小范围验证。

仅在明确授权安装后，将 web.plist 安装到当前用户的 LaunchAgents。确认目录和目标名称，禁止覆盖已有服务。登录项引用 D 的绝对路径，安装后不要移动该目录。

~~~sh
L="$HOME/Library/LaunchAgents/local.claude.mihomo.guard.web.plist"
test ! -e "$L" && test ! -L "$L" && install -m 600 "$D/web.plist" "$L" && launchctl bootstrap "gui/$(id -u)" "$L"
launchctl print "gui/$(id -u)/local.claude.mihomo.guard.web"
~~~

确认转发器已运行后，按完整模式应用同批 full.js。核对主内核两条本机入口的认证，实测国内直连、单站超时转代理、双路失败和其他端口，检查 Edge、Safari 及双账号的 Claude 请求仍走独立守卫。真实断网测试须额外授权，避开通话。订阅更新后重新运行原始配置副本，检查去重结果及路由日志。

回退先恢复原脚本和主配置并验证不再引用 GuardWeb，再对本次创建的服务执行下列命令。确认成功后将本次安装的 plist 移出 LaunchAgents，保留私有备份。不要停止 Claude 守卫或清空 PF。

~~~sh
launchctl bootout "gui/$(id -u)/local.claude.mihomo.guard.web"
~~~
