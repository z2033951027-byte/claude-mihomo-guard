// Clash Verge Rev • Edit this local copy only. Empty target blocks Claude.
// Use one existing fixed proxy name, or a verified loopback HTTP CONNECT relay.
const options = { target: "", guardPort: 0, anonymous: false, geo: false, full: false };

function main(config) {
  const rules = config.rules;
  if (!Array.isArray(rules) || !rules.length || rules.some(r => typeof r !== "string"))
    throw Error("Expected a populated Mihomo rules array");
  if (config.mode && String(config.mode).toLowerCase() !== "rule")
    throw Error("Use rule mode in a separate candidate profile");
  if (config["find-process-mode"] === "off") throw Error("Process lookup disabled");

  if (options.full) {
    if (!options.guardPort || !options.geo || !options.anonymous)
      throw Error("Full mode requires a guard port, geo and anonymous dispatch");
    if (!/^utun[0-9]{1,5}$/.test(options.device) ||
        (config.tun && config.tun.device && config.tun.device !== options.device))
      throw Error("Verify TUN interface before applying");
    config.mode = "rule";
    config["find-process-mode"] = "strict";
    config.tun = Object.assign({}, config.tun, {enable:true,device:options.device,"auto-route":true});
  }
  const guarded = options.guardPort !== undefined && options.guardPort !== 0;
  const name = guarded ? "ClaudeGuard" : options.target;
  const validPort = Number.isInteger(options.guardPort) && options.guardPort >= 1024 && options.guardPort <= 65535;
  if (guarded && validPort && !(config.proxies || []).some(p => p.name === name)) {
    config.proxies = (config.proxies || []).concat([{
      name, type:"http", server:"127.0.0.1", port:options.guardPort
    }]);
  }
  const matches = (config.proxies || []).filter(p => p.name === name);
  const proxy = matches.length === 1 && matches[0];
  const conflict = (config["proxy-groups"] || []).some(g => g.name === name);
  const relay = proxy && proxy.type === "http" && proxy.server === "127.0.0.1";
  const fixed = proxy && ["ss","trojan","vmess","vless","hysteria2","tuic","anytls"].includes(proxy.type);
  const pinned = !guarded || (validPort && relay && proxy.port === options.guardPort &&
    Object.keys(proxy).every(k => ["name","type","server","port"].includes(k)));
  const safe = pinned && (relay || fixed) && !conflict && !proxy["dialer-proxy"] &&
    typeof name === "string" && name.trim() === name && name.length &&
    !/[,\r\n]/.test(name) && !/^(direct|reject.*|pass|global|compatible)$/i.test(name);
  const target = safe ? name : "REJECT";

  const selectors = [
    "PROCESS-PATH-REGEX,(?i)^(/Applications/Claude[.]app/|/Users/[^/]+/(Applications/Claude[.]app/|Library/Application Support/(Claude(-3p)?|ClaudeTwin/[AB]|ClaudeGuardProfiles/[AB])/claude-code/)).+",
    "PROCESS-NAME-REGEX,^(Claude|claude|Claude Helper( [(](GPU|Plugin|Renderer)[)])?|claude-ios-sim)$"
  ];
  if (options.full) {
    const duet = "/Applications/Claude Duet[.]app/Contents/";
    const helpers = ["MacOS/Aibo",
      "PlugIns/AiboDirectWidgetExtension[.]appex/Contents/MacOS/AiboDirectWidgetExtension",
      "XPCServices/AiboComputerUseHelper[.]xpc/Contents/MacOS/AiboComputerUseHelper"];
    selectors.push("PROCESS-PATH-REGEX,^" + duet + "(" + helpers.join("|") + ")$",
      "PROCESS-NAME-REGEX,^(Aibo|AiboDirectWidgetExtension|AiboComputerUseHelper)$");
  }
  for (const d of ["anthropic.com","claude.ai","claude.com","claude.dev","clau.de",
    "claudemcpclient.com","claudemcpcontent.com","claudeusercontent.com",
    "claudeassets.com","anthropicusercontent.com","claudefiles.com","claude.site"])
    selectors.push("DOMAIN-SUFFIX," + d);
  for (const d of ["anthropic.auth0.com","anthropic.com.cdn.cloudflare.net",
    "servd-anthropic-website.b-cdn.net","anthropic-com.ghost.io"])
    selectors.push("DOMAIN," + d);
  if (options.geo) selectors.push("GEOSITE,anthropic","IP-ASN,399358");
  selectors.push("IP-CIDR,160.79.104.0/21","IP-CIDR6,2607:6bc0::/32");

  function protect(s) {
    const end = s.startsWith("IP-") ? ",no-resolve" : "";
    const allowed = relay ? "(NETWORK,TCP),(DST-PORT,443)" : "(NETWORK,TCP)";
    const block = s + ",REJECT" + end;
    if (!safe) return [block];
    return ["AND,(" + allowed + ",(" + s + end + "))," + target, block];
  }
  const prefix = [];
  for (const s of selectors) prefix.push(...protect(s));
  // No app-wide UDP exception. This opt-in profile blocks all captured UDP.
  if (options.full) prefix.unshift("NETWORK,UDP,REJECT");
  if (options.full && options.voicePort) {
    const port = options.voicePort;
    const voice = {name:"GuardVoice",type:"socks5",server:"127.0.0.1",port,udp:true};
    const existing = config.proxies.filter(p => p.name === voice.name);
    if (!Number.isInteger(port) || port < 1024 || port > 65535 || port === options.guardPort ||
        (config["proxy-groups"] || []).some(g => g.name === voice.name) ||
        existing.length > 1 || (existing.length && JSON.stringify(existing[0]) !== JSON.stringify(voice)))
      throw Error("Voice relay conflict");
    if (!existing.length) config.proxies.push(voice);
    prefix.unshift("AND,((NETWORK,UDP),(IN-TYPE,TUN),(PROCESS-PATH,/Applications/WeChat.app/Contents/MacOS/WeChat),(GEOIP,CN)),GuardVoice");
  }
  const out = rules.slice();
  if (options.anonymous) {
    const n = out.length;
    const anon = "(IN-TYPE,TUN/HTTP/HTTPS/SOCKS),(PROCESS-PATH-REGEX,^$),(PROCESS-NAME-REGEX,^$)";
    const late = protect("AND,(" + anon + ")");
    const early = protect("AND,(" + anon + ",(GEOSITE,geolocation-!cn))");
    function removeBefore(index, list) {
      if (index >= list.length && list.every((r,i) => out[index-list.length+i] === r))
        out.splice(index-list.length, list.length);
    }
    removeBefore(n-1, late);
    removeBefore(out.length-3, early);
    const i = out.length-3;
    if (i < 0 || !/^GEOSITE,geolocation-!cn,[^,]+$/.test(out[i]) ||
        out[i+1] !== "GEOIP,CN,DIRECT" || !/^MATCH,[^,]+$/.test(out[i+2]) ||
        out.slice(0,i).some(r => /^MATCH,/i.test(r)))
      throw Error("Unsupported anonymous fallback order");
    out.splice(i+2,0,...late);
    out.splice(i,0,...early);
  }
  if (!prefix.every((r,i) => out[i] === r)) out.unshift(...prefix);
  if (options.web) {
    if (!options.full || !safe) throw Error("Web retry requires the full guard");
    domestic(config,out,selectors,options.web);
  }
  config.rules = out;
  return config;
}

// Only manage our own block just before anonymous dispatch. Preserve earlier exceptions.
function domestic(config, out, selectors, web) {
  const name = "GuardWeb", set = "guard-domestic";
  const proxies = config.proxies || [], groups = config["proxy-groups"] || [];
  const exits = proxies.filter(p => p.name === web.target);
  if (exits.length !== 1 || !["ss","trojan","vmess","vless","hysteria2","tuic","anytls"].includes(exits[0].type) ||
      exits[0]["dialer-proxy"] || !web.target.trim() || web.target !== web.target.trim() ||
      /^(direct|reject.*|pass|global|compatible|guardweb|claudeguard|guardvoice)$/i.test(web.target) ||
      groups.some(p => [name,web.target].includes(p.name)))
    throw Error("Choose a unique fixed web exit");
  const ports = [web.port,web.direct,web.proxy];
  const listeners = config.listeners || [];
  const used = ["port","mixed-port","socks-port","redir-port","tproxy-port"].map(k => Number(config[k]));
  if (ports.some(port => used.includes(port))) throw Error("Web listener conflict");
  const sites = web.domains.map(d => "DOMAIN-SUFFIX,"+d).concat("GEOSITE,cn");
  const eligible = "(NOT,((DOMAIN-SUFFIX,wechat.com))),(RULE-SET,"+set+")";
  const match = "AND,((NETWORK,TCP),(DST-PORT,80/443/8443),"+eligible+")";
  const block = [match+","+name,"AND,((NETWORK,TCP),"+eligible+"),DIRECT"];
  const at = out.length-7;
  const replay = block.every((r,i) => out[at-block.length+i] === r);
  const add = (obj,key,value) => {
    if (Object.prototype.hasOwnProperty.call(obj,key)) {
      if (!replay || JSON.stringify(obj[key]) !== JSON.stringify(value)) throw Error("Web resource conflict");
    } else obj[key] = value;
  };
  function append(items, item) {
    const same = items.filter(p => p.name === item.name);
    if (!same.length) items.push(item);
    else if (!replay || same.length !== 1 || JSON.stringify(same[0]) !== JSON.stringify(item))
      throw Error("Web name conflict");
  }
  const providers = config["rule-providers"] || {};
  add(providers,set,{type:"inline",behavior:"classical",payload:sites});
  config["rule-providers"] = providers;
  const local = "127.0.0.1";
  append(proxies,{name,type:"http",server:local,port:web.port,username:"web",password:web.front});
  const sub = config["sub-rules"] || {};
  const deny = selectors.map(s => s+",REJECT"+(s.startsWith("IP-") ? ",no-resolve" : ""));
  if (listeners.some(l => ports.includes(Number(l.port)) &&
      !(replay && ["cn-web-direct","cn-web-proxy"].includes(l.name))))
    throw Error("Web port already in use");
  for (const path of ["direct","proxy"]) {
    const lane = "cn-web-"+path;
    append(listeners,{name:lane,type:"http",listen:local,port:web[path],rule:lane,
      users:[{username:"web",password:web.back}]});
    add(sub,lane,deny.concat(match+","+(path==="direct" ? "DIRECT" : web.target),"MATCH,REJECT"));
  }
  config.listeners = listeners;
  config["sub-rules"] = sub;
  if (!replay) {
    if (out.some(r => r.includes(","+name) || r.includes("RULE-SET,"+set)))
      throw Error("Stale web rules");
    // Only absorb an adjacent run of equivalent DIRECT rules. Never cross an exception.
    let start = at;
    while (start > 0) {
      const rule = out[start-1];
      const suffix = /^DOMAIN-SUFFIX,([a-z0-9.-]+),DIRECT$/.exec(rule);
      if (rule !== "GEOSITE,cn,DIRECT" && !(suffix &&
          web.domains.some(d => suffix[1] === d || suffix[1].endsWith("."+d)))) break;
      start--;
    }
    out.splice(start,at-start,...block);
  }
}
