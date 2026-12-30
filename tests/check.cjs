const fs = require("node:fs");
const assert = require("node:assert/strict");
const vm = require("node:vm");
const src = fs.readFileSync(__dirname + "/../skills/claude-mihomo-guard/assets/claude-guard.js","utf8");
function run(config, opts={}) {
  return vm.runInNewContext(src + "\nObject.assign(options,opts);main(config)",{config,opts});
}
const tail = ["AND,((NETWORK,UDP),(PROCESS-NAME,WeChat),(GEOIP,CN)),DIRECT",
  "GEOSITE,geolocation-!cn,REJECT","GEOIP,CN,DIRECT","MATCH,REJECT"];
const relay = {name:"Guard",type:"http",server:"127.0.0.1",port:18080};
const make = () => ({mode:"rule",rules:tail.slice(),proxies:[relay]});
const opts = {target:"Guard",anonymous:true,geo:true};
if (process.argv[2] === "fixture") {
  const c = make();
  relay.port = Number(process.argv[3]);
  c["mixed-port"] = Number(process.argv[4]);
  c["log-level"] = "warning";
  const geo = process.argv[5] === "geo";
  if (!geo) c.rules = ["DOMAIN,localhost,DIRECT","MATCH,REJECT"];
  console.log(JSON.stringify(run(c,{...opts,anonymous:geo,geo})));
} else {
  for (const o of [{},opts,{target:"Guard"}]) {
    const c = run(make(),o);
    const snapshot = JSON.stringify(c);
    assert.equal(JSON.stringify(run(c,o)),snapshot);
    assert.deepEqual(c.rules.filter(r=>tail.includes(r)),tail);
    assert(c.rules.indexOf("DOMAIN-SUFFIX,claude.ai,REJECT") < c.rules.indexOf(tail[0]));
  }
  const c = run(make(),opts);
  const path = new RegExp(c.rules[1].split(",")[1].replace("(?i)",""),"i");
  for (const id of ["A","B"])
    assert(path.test("/Users/demo/Library/Application Support/ClaudeTwin/"+id+"/claude-code/1/bin"));
  assert(path.test("/Applications/Claude.app/Contents/Frameworks/helper"));
  assert(!path.test("/Applications/WeChat.app/Contents/MacOS/WeChat"));
  const name = new RegExp(c.rules[3].split(",")[1]);
  for (const p of ["Claude","claude","Claude Helper (Renderer)"]) assert(name.test(p));
  assert(!name.test("WeChat"));
  assert(c.rules.includes("AND,((NETWORK,TCP),(DST-PORT,443),(DOMAIN-SUFFIX,claude.ai)),Guard"));
  assert(c.rules.at(-2).includes("PROCESS-NAME-REGEX,^$"));
  for (const change of [{proxies:[]},{proxies:[relay,relay]},{"proxy-groups":[{name:"Guard"}]},
    {proxies:[{...relay,type:"direct"}]},{proxies:[{...relay,"dialer-proxy":"DIRECT"}]}])
    assert.equal(run({...make(),...change},opts).rules[0].split(",").at(-1),"REJECT");
  assert(run({...make(),proxies:[{...relay,type:"ss"}]},opts).rules[0].endsWith(",Guard"));
  assert.throws(()=>run({...make(),rules:["MATCH,DIRECT"]},opts),/order/);
  assert.throws(()=>run({...make(),mode:"global"}),/rule mode/);
  assert.throws(()=>run({...make(),"find-process-mode":"off"}),/disabled/);
  const locked = {guardPort:18128,target:"Guard"};
  const guarded = run(make(),locked);
  assert(guarded.rules[0].endsWith(",ClaudeGuard"));
  assert.equal(run(guarded,locked).proxies.length,2);
  for (const bad of [{type:"ss"},{server:"proxy.test"},{port:18127},{"dialer-proxy":"DIRECT"}]) {
    const clash = {...make(),proxies:[{...relay,name:"ClaudeGuard",port:18128,...bad}]};
    assert(run(clash,locked).rules[0].endsWith(",REJECT"));
  }
  assert(run(make(),{guardPort:99999}).rules[0].endsWith(",REJECT"));
  console.log("OK: process, domain, fallback, relay, fixed proxy, preservation, idempotence");
}
