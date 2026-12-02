import { load, JSON_SCHEMA } from "./yaml.mjs";

const scalar = v => typeof v === "string" || typeof v === "number";
const enc = v => encodeURIComponent(String(v)).replace(/'/g, "%27");
const encode64 = text => btoa(Array.from(new TextEncoder().encode(text), b => String.fromCharCode(b)).join(""));
const fail = reason => { throw new Error(reason); };
function required(p, key) {
  if (!scalar(p[key]) || String(p[key]).length === 0) fail("缺少或无效的 " + key);
  return String(p[key]);
}
function unique(name, used, prefix) {
  const base = String(name).replace(/[^A-Za-z0-9_]+/g,"_").replace(/^_+|_+$/g,"").replace(/^(?=\d)/,prefix+"_") || prefix;
  let id = base;
  for (let n=2; used.has(id); n++) id = base + "_" + n;
  used.add(id);
  return id;
}
function endpoint(p) {
  const address = required(p,"server").replace(/^\[|\]$/g,"");
  if (/[\s/?#@'"\\]/u.test(address)) fail("无效服务器地址");
  const port = Number(required(p,"port"));
  if (!Number.isInteger(port) || port<1 || port>65535) fail("无效端口");
  const host = address.includes(":") ? "["+address+"]" : address;
  new URL("http://"+host+":"+port);
  return {address,port,authority:host+":"+port};
}
function node(p) {
  const name = required(p,"name"), protocol = required(p,"type").toLowerCase();
  for (const k of ["dialer-proxy","smux","multiplex","ports","ech-opts"]) {
    if (p[k] != null && p[k] !== false && p[k]?.enabled !== false) fail("不支持 "+k);
  }
  const {address,port,authority}=endpoint(p);
  const q=new URLSearchParams();
  const set=(k,v)=>{if(v!==undefined && v!==null && v!=="") q.set(k,String(v));};
  const sni=p.servername || p.sni;
  const insecure=p["skip-cert-verify"]===true;
  const transport=p.network || "tcp";
  if (!["ws","grpc","tcp"].includes(transport)) fail("不支持传输 "+transport);
  const ws=p["ws-opts"] || {}, grpc=p["grpc-opts"] || {};
  const headers=Object.entries(ws.headers || {});
  if (headers.some(([k])=>k.toLowerCase()!=="host")) fail("不支持自定义 WS 请求头");
  const host=headers.find(([k])=>k.toLowerCase()==="host")?.[1];
  let credentials="", scheme=protocol,uri;
  switch(protocol) {
  case "vmess": {
    if (p["reality-opts"]) fail("不支持此 VMess Reality 选项");
    const vm={v:"2",ps:name,add:address,port:String(port),id:required(p,"uuid"),aid:String(p.alterId || 0),scy:p.cipher || "auto",net:transport,type:transport==="grpc"?"gun":"none",host:host || "",path:transport==="grpc"?grpc["grpc-service-name"] || "":ws.path || "",tls:p.tls?"tls":"",sni:sni || "",alpn:(p.alpn || []).join(","),fp:p["client-fingerprint"] || ""};
    if (insecure) vm.skipCertVerify = true;
    uri="vmess://"+encode64(JSON.stringify(vm)); break;
  }
  case "vless":
  case "trojan": {
    credentials=enc(required(p,protocol==="vless"?"uuid":"password"))+"@";
    set("type",transport);set("host",host);set("path",ws.path);set("serviceName",grpc["grpc-service-name"]);set("sni",sni);set("fp",p["client-fingerprint"]);
    set("alpn",p.alpn?.join(","));if(insecure)set("allowInsecure","1");
    if(protocol==="vless"){set("flow",p.flow);set("encryption",p.encryption || "none");}
    const reality=p["reality-opts"];
    if(reality){set("security","reality");set("pbk",required(reality,"public-key"));set("sid",reality["short-id"]);set("spx",reality["spider-x"]);}
    else set("security",p.tls || protocol==="trojan"?"tls":"none");
    break;
  }
  case "ss": {
    credentials=encode64(required(p,"cipher")+":"+required(p,"password")).replace(/\+/g,"-").replace(/\//g,"_").replace(/=+$/,"")+"@";
    if(p.plugin){
      if(!["obfs","obfs-local","v2ray-plugin"].includes(p.plugin))fail("不支持 SS 插件 "+p.plugin);
      const opts=p["plugin-opts"] || {};
      const parts=[p.plugin==="obfs"?"obfs-local":p.plugin];
      for(const [k,v] of Object.entries(opts)){
        if(/[;=\\]/.test(k)||/[;\\]/.test(String(v)))fail("不支持插件参数分隔符");
        const key=parts[0]==="obfs-local"?({mode:"obfs",host:"obfs-host"}[k] || k):k;
        if(v!==false)parts.push(v===true?key:key+"="+v);
      }
      set("plugin",parts.join(";"));
    }
    break;
  }
  case "hysteria2":
    credentials=enc(required(p,"password"))+"@";set("sni",sni);if(insecure)set("insecure",1);
    set("obfs",p.obfs);set("obfs-password",p["obfs-password"]);break;
  case "tuic":
    credentials=enc(required(p,"uuid"))+":"+enc(required(p,"password"))+"@";
    set("sni",sni);set("congestion_control",p["congestion-controller"]);set("alpn",p.alpn?.join(","));if(insecure)set("allow_insecure",1);break;
  case "socks5":
  case "http":
    if(p.tls && protocol==="socks5")fail("不支持 SOCKS5 over TLS");
    if(p.tls)scheme="https";
    if(p.username!=null || p.password!=null)credentials=enc(p.username || "")+":"+enc(p.password || "")+"@";
    break;
  default: fail("不支持协议 "+protocol);
  }
  uri ||= scheme+"://"+credentials+authority+(q.size?"?"+q:"")+"#"+enc(name);
  return {name,protocol,address,port,uri,subTag:"openclash",subId:"",enabled:true,region:"OTHER",latencyMs:-1};
}
function ruleAtom(type, value) {
  const kind={"DOMAIN-SUFFIX":"suffix","DOMAIN-KEYWORD":"keyword",DOMAIN:"full",GEOSITE:"geosite",GEOIP:"geoip","IP-CIDR":"cidr","IP-CIDR6":"cidr","SRC-IP-CIDR":"sip","DST-PORT":"dport","SRC-PORT":"sport","PROCESS-NAME":"pname",NETWORK:"l4proto"}[type];
  if(!kind)fail("不支持规则 "+type);
  if(!/^[\p{L}\p{N}_.@!:/-]+$/u.test(value))fail("匹配值含非法字符");
  if(kind==="cidr" || kind==="sip"){
    const [ip,bits,...extra]=value.split("/");
    const isV6=type==="IP-CIDR6" || ip.includes(":");
    if(extra.length || !/^\d+$/.test(bits) || Number(bits)>(isV6?128:32)) fail("无效 CIDR");
    if(isV6){if(!ip.includes(":"))fail("需要 IPv6");new URL("http://["+ip+"]");}
    else if(!/^\d+\.\d+\.\d+\.\d+$/.test(ip) || ip.split(".").some(n=>Number(n)>255))fail("无效 IPv4");
  }
  if(kind==="dport" || kind==="sport"){
    if(!/^\d+(?:-\d+)?$/.test(value))fail("无效端口范围");
  }
  if(kind==="l4proto" && !/^(tcp|udp)$/i.test(value))fail("无效协议 "+value);
  if(kind==="geoip") return "dip(geoip:"+(value.toLowerCase()==="lan"?"private":value.toLowerCase())+")";
  if(kind==="cidr") return "dip('"+value+"')";
  if(kind==="sip") return "sip('"+value+"')";
  if(kind==="geosite") return "domain(geosite:"+value.toLowerCase()+")";
  if(kind==="dport") return "dport("+value+")";
  if(kind==="sport") return "sport("+value+")";
  if(kind==="pname") return "pname("+value+")";
  if(kind==="l4proto") return "l4proto("+value.toLowerCase()+")";
  return "domain("+kind+": "+value+")";
}
function splitTopLevelCSV(str) {
  const out=[]; let depth=0, start=0;
  for(let i=0;i<str.length;i++){
    const ch=str[i];
    if(ch==="(") depth++;
    else if(ch===")") depth--;
    else if(ch==="," && depth===0){ out.push(str.slice(start,i).trim()); start=i+1; }
  }
  out.push(str.slice(start).trim());
  return out;
}
function parseLogicExpr(raw) {
  const s=raw.trim();
  if(!s.startsWith("(") || !s.endsWith(")")) fail("不支持的组合规则语法");
  const inner=s.slice(1,-1).trim();
  const items=splitTopLevelCSV(inner);
  const exprs=[];
  for(const item of items){
    if(item.startsWith("(") && item.endsWith(")")){
      const parts=splitTopLevelCSV(item.slice(1,-1));
      const t=(parts[0] || "").toUpperCase();
      if(t==="AND" || t==="OR" || t==="NOT"){
        if(parts.length!==2) fail("不支持的组合规则语法");
        const sub=parseLogicExpr(parts[1]);
        exprs.push(renderLogic(t,sub));
      } else {
        if(parts.length<2) fail("不支持的规则参数");
        exprs.push(ruleAtom(t, parts[1]));
      }
    } else fail("不支持的组合规则语法");
  }
  if(!exprs.length) fail("组合规则为空");
  return exprs;
}
function renderLogic(type, terms) {
  if(type==="AND") return terms.join(" && ");
  if(type==="NOT" && terms.length===1 && !terms[0].includes(" && ") && !terms[0].startsWith("!")) return "!"+terms[0];
  fail("此组合无法表示为单条 dae 分流规则："+type);
}
function rule(line) {
  if(typeof line!=="string")fail("规则须为字符串");
  const parts=splitTopLevelCSV(line);
  const type=(parts[0] || "").toUpperCase();
  if(type==="MATCH")fail("兜底规则 MATCH 由面板默认出口控制，无需导入");
  if(type==="AND" || type==="OR" || type==="NOT"){
    if(parts.length!==3)fail("不支持的组合规则参数");
    const sub=parseLogicExpr(parts[1]);
    const expr=renderLogic(type,sub);
    const upperAct=parts[2].toUpperCase();
    return {enabled:true,name:line,rawExpr:expr,conditions:[],outbound:upperAct==="DIRECT"?"direct":/^REJECT(?:-DROP)?$/.test(upperAct)?"block":"proxy"};
  }
  const [value,action,...rest]=parts.slice(1);
  if(!value || !action || rest.some(x=>x!=="no-resolve" && x!=="src"))fail("不支持的规则参数");
  let expr=ruleAtom(type, value);
  if(rest.includes("src")){
    if(!expr.startsWith("dip("))fail("此规则不支持 src 参数");
    expr="sip("+expr.slice(4);
  }
  const upperAct=action.toUpperCase();
  return {enabled:true,name:line,rawExpr:expr,conditions:[],outbound:upperAct==="DIRECT"?"direct":/^REJECT(?:-DROP)?$/.test(upperAct)?"block":"proxy"};
}
export function convertClash(text) {
  if(new TextEncoder().encode(text).length>4*1024*1024)fail("文件超过 4 MiB");
  const doc=load(text,{schema:JSON_SCHEMA});
  if(!doc || typeof doc!=="object" || Array.isArray(doc))fail("需要 Clash YAML 配置");
  const out={nodes:[],subscriptions:[],rules:[],skipped:[]}, tags=new Set(), subs=new Set();
  const collect=(label,fn)=>{try{fn();}catch(e){out.skipped.push(label+"："+e.message);}};
  for(const [i,p] of (doc.proxies || []).entries())collect(p?.name || "节点 "+(i+1),()=>{const n=node(p);n.tag=unique(n.name,tags,"node");out.nodes.push(n);});
  for(const [name,p] of Object.entries(doc["proxy-providers"] || {}))collect(name,()=>{
    if(p?.type!=="http" || !/^https?:$/.test(new URL(p.url).protocol))fail("只支持 HTTP(S) 订阅源");
    out.subscriptions.push({name,tag:unique(name,subs,"airport"),url:p.url,enabled:true,format:"auto",autoUpdateHours:0});
  });
  for(const [i,line] of (doc.rules || []).entries())collect("规则 "+(i+1),()=>out.rules.push(rule(line)));
  return out;
}

export function importPreview(state, data, selected, merge) {
  const id=()=>Array.from(crypto.getRandomValues(new Uint32Array(4)),x=>x.toString(16).padStart(8,"0")).join("");
  const identity=n=>JSON.stringify([n.address.toLowerCase(),Number(n.port),n.name]);
  for(const [key,incoming,identityOf] of [["nodes",data.nodes,identity],["subscriptions",data.subscriptions,s=>s.url]]) {
    if(!selected[key])continue;
    const list=state[key], tags=new Set(list.map(i=>i.tag)), byKey=new Map(list.map((n,i)=>[identityOf(n),i]));
    for(const entry of incoming){
      const k=identityOf(entry), index=merge?byKey.get(k):undefined;
      if(index!==undefined){const old=list[index]; list[index]={...old,...entry,id:old.id,tag:old.tag};}
      else{const n={...entry,id:id(),tag:unique(entry.tag,tags,key==="nodes"?"node":"airport")};byKey.set(k,list.length);list.push(n);}
    }
  }
  if(selected.rules){
    const rt=state.routing, keys=new Set((rt.rules || []).map(r=>r.rawExpr+" -> "+r.outbound));
    const rules=data.rules.filter(r=>{const key=r.rawExpr+" -> "+r.outbound;if(merge && keys.has(key))return false;keys.add(key);return true;});
    if(rt.mode==="dsl"){
      const lines=rules.map(r=>r.rawExpr+" -> "+r.outbound).filter(l=>!merge || !(rt.rawDsl || "").split("\n").some(s=>s.trim()===l));
      const raw=rt.rawDsl || "";
      rt.rawDsl=raw.match(/^\s*routing\s*\{/) ? raw.replace(/^(\s*routing\s*\{)/,"$1\n"+lines.join("\n")+"\n") : lines.join("\n")+"\n"+raw;
    } else rt.rules=[...rules.map(r=>({...r,id:id()})),...(rt.rules || [])];
    if(rules.some(r=>r.outbound==="proxy") && !state.groups.some(g=>g.name==="proxy" && g.enabled)){
      const existing=state.groups.find(g=>g.name==="proxy");
      if(existing)existing.enabled=true;
      else state.groups.push({id:id(),name:"proxy",enabled:true,mode:"smart",filter:{},policy:"min_moving_avg"});
    }
  }
}
