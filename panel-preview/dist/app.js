"use strict";

// Responses for the original panel. All writes stay in this tab.
{
  const now = Math.floor(Date.now()/1000);
  const url = "https://vpn.example.test";
  const values = {
    subscriptions: ["https://provider-one.example.test/sub/demo", "vless://demo@direct.example.test:443#Manual"],
    users_subscriptions: ["https://provider-two.example.test/sub/demo"],
    node_identity:"endpoint", gateway_name:"Балансировщик", exit_check:true,
    blocked_exit_countries:["RU"], default_action:"proxy", rules:[], node_exclusions:["name:лимит"],
    switch_margin:1.15, switch_confirm:3, probe_urls:["https://example.test/"],
    min_speed_kbps:0, required_services:[], services:[],
    site_domain:"vpn.example.test", site_name:"VPN", site_enabled:true, site_registration:true, site_trial_days:3,
    site_theme:"dark", site_palette:"blue", site_channel:"users", forum_images:true, forum_files:false,
    site_payment:"manual", user_default_subs:["balancers"], user_default_days:30
  };
  const defaults = structuredClone(values);
  const help = Object.fromEntries(Object.keys(values).map(key=>[key,"Значение из тестовой конфигурации"]));
  const overridden = new Set();
  const settings = ()=>({values,help,overridden:[...overridden]});
  const sub = (kind,title,id)=>({kind,title,link:url+"/sub/demo-"+id+"/"+kind});
  const types=[["","Текущий"],["speed","Лучшая скорость"],["ping","Лучший пинг"],["spread","По трафику"],["stable","Стабильный IP"]];
  const people = [
    {id:1,name:"anna",nick:"Анна",enabled:true,channel:"users",expires:now+5*86400,plan_id:1,traffic_30:870000000},
    {id:2,name:"operator",nick:"Оператор",enabled:true,channel:"admin",expires:0,traffic_30:450000000},
    {id:3,name:"alex",nick:"Алексей",enabled:true,channel:"users",expires:now+19*86400,plan_id:1,traffic_30:120000000}
  ].map(u=>({...u,subscription:url+"/sub/demo-"+u.id,subs:[sub("balancers","Балансировщики",u.id)],sub_keys:["balancers"],
    modes:types.map(([mode,title])=>sub(mode||"current",title,u.id)),sub_source:"default",traffic_all:u.traffic_30,last_seen:now-600,sub_fetches:2,sub_fetched:now-900}));
  const nodes = [
    ["n-demo01","Frankfurt 01","de.example.test","DE","admin","subscription",92],
    ["n-demo02","Amsterdam 02","nl.example.test","NL","users","subscription",85],
    ["n-demo03","Warsaw 03","pl.example.test","PL","both","subscription",78],
    ["n-demo04","Свой выход","direct.example.test","FI","admin","manual",80],
    ["n-demo05","Лимитный тариф","quota.example.test","DE","admin","subscription",0]
  ].map(([tag,name,server,exit_country,pool,origin,score])=>({tag,name,server,exit_country,pool,origin,score,
    type:"vless",latency_ms:48,allowed:score>0,check_at:now-60,exclusion:score ? "" : "name:лимит",
    modes:tag==="n-demo01"?["speed"]:tag==="n-demo02"?["u","u-speed"]:[],current:tag==="n-demo01"}));
  const storageKey="vpn-panel-preview.channels.v1";
  const initialChannel=(id,name,sources,tags)=>({id,name,sources,tags,groupIds:[],bindings:{}});
  const state=JSON.parse(localStorage.getItem(storageKey)||"null")||{
    channels:[
      initialChannel("admin","Админы",values.subscriptions,nodes.filter(n=>n.pool!=="users").map(n=>n.tag)),
      initialChannel("users","Пользователи",values.users_subscriptions,nodes.filter(n=>n.pool!=="admin").map(n=>n.tag))
    ], defaultId:"users", assignments:{}
  };
  const persist=()=>localStorage.setItem(storageKey,JSON.stringify(state));
  state.collections??=[];
  state.sourceIds??={};
  state.manualIds??={};
  state.routes??=[{id:"sample",name:"Через свой сервер",steps:["node:n-demo04","group:provider-one"]}];
  const firstSource=defaults.subscriptions[0], secondSource=defaults.users_subscriptions[0];
  state.sourceIds[firstSource]="provider-one";
  state.sourceIds[secondSource]="provider-two";
  if(!state.library){
    const sources=[...new Set(state.channels.flatMap(c=>c.sources||[]))];
    const records=[],feeds=[];
    for(const source of sources){
      if(/^https?:\/\//i.test(source)){
        let name;try{name=new URL(source).hostname;}catch{name="Подписка";}
        const id=state.sourceIds[source]||crypto.randomUUID();
        const tags=source===firstSource?["n-demo01","n-demo03","n-demo05"]:source===secondSource?["n-demo02","n-demo03"]:[];
        feeds.push({id,name,url:source,tags});
        for(const n of nodes.filter(n=>tags.includes(n.tag))) if(!records.some(r=>r.tag===n.tag)) records.push({...n});
      }else{
        let u;try{u=new URL(source);}catch{continue;}
        const n=source===defaults.subscriptions[1]?nodes[3]:{tag:state.manualIds[source]||crypto.randomUUID(),name:u.hostname,server:u.hostname,type:u.protocol.slice(0,-1),origin:"manual",allowed:true,score:1,modes:[]};
        records.push({...n,url:source});
      }
    }
    records.push({tag:"delivery",name:"Резервная ссылка",server:"separate.example.test",url:"trojan://demo@separate.example.test:443",origin:"manual",type:"trojan",score:1,allowed:true,modes:[]},
      {tag:"installed",name:"Конечный сервер",server:"end.example.test",origin:"installed",type:"endnode",score:1,allowed:true,modes:[]});
    feeds.push({id:"partner",name:"Подписка партнёра",url:"https://partner.example.test/sub/demo",tags:[]});
    state.library={records,feeds,ids:{delivery:1,partner:1},next:2};
    for(const c of state.channels){
      c.groupIds=feeds.filter(f=>c.sources.includes(f.url)).map(f=>f.id);
      delete c.sources;
    }
    persist();
  }
  function inventory(){
    const {records,feeds}=state.library;
    const groups=feeds.map(f=>({...f,kind:"Подписка"}));
    groups.push({id:"manual",name:"Все ручные серверы",kind:"Добавлены вручную",tags:records.filter(n=>n.origin==="manual").map(n=>n.tag)});
    return {nodes:records,groups:[...groups,...state.collections]};
  }
  people.forEach(u=>u.channel=state.assignments[u.name]||u.channel);
  window.previewChannels={state,persist,inventory,types,create(name){
    const channel=initialChannel(crypto.randomUUID(),name,[],[]);
    delete channel.sources;
    state.channels.push(channel);
    persist();
    return channel;
  }};
  const modes=types.map(([mode,title],i)=>{
    const node=nodes[[0,0,2,3,0][i]];
    return {mode,title,node:node.name,tag:node.tag};
  });
  const plans = [{id:1,name:"Стандарт",days:30,price_cents:39000,enabled:true,subs:["balancers"]}];
  const payments = [{id:1,user_id:1,username:"anna",plan_name:"Стандарт",amount_cents:39000,status:"pending",created:now-500}];
  const accounts = [{id:1,user:"anna",username:"anna",balance_cents:0,created:now-220000}];
  const catalog = {
    subs:[{key:"balancers",title:"Балансировщики"},{key:"b:friends",title:"Для друзей"}],
    bundles:[{id:1,slug:"friends",name:"Для друзей",enabled:true,sort:1,main:true,nodes:[1],servers:[1],sources:[1],order:["main","n:1","s:1","x:1"]}],
    nodes:[{id:1,name:"Резервная ссылка",type:"trojan",server:"separate.example.test",port:443,mode:"direct",enabled:true}],
    sources:[{id:1,name:"Подписка партнёра",host:"partner.example.test",nodes:2,enabled:true,mode:"direct",refreshed:now-3600}],
    servers:[{id:1,name:"Конечный сервер",kind:"endnode",enabled:true,route:"direct"}]
  };
  const bundles=state.bundles??=structuredClone(catalog.bundles);
  if(!bundles.some(b=>b.builtin)){
    let slug="main";
    while(bundles.some(b=>b.slug===slug))slug+="-main";
    bundles.unshift({id:Math.max(0,...bundles.map(b=>b.id))+1,builtin:true,slug,name:"Основная",sort:0,enabled:true,main:true,nodes:[],sources:[],servers:[],order:["main"]});
  }
  const groupKey=b=>b.builtin?"balancers":"b:"+b.slug;
  for(const b of bundles){
    b.channelId??=b.main?"assigned":"";
    delete b.types;
  }
  state.defaultSubs??=["balancers"];
  values.user_default_subs=state.defaultSubs;
  function deliveryUsers(){
    return people.map(u=>{
      const keys=u.sub_source==="default"?state.defaultSubs:u.sub_keys;
      const groups=state.bundles.filter(b=>b.enabled&&keys.includes(groupKey(b)));
      const channels=new Set(groups.map(b=>b.channelId==="assigned"?u.channel:b.channelId).filter(Boolean));
      return {...u,sub_keys:groups.map(groupKey),subs:groups.map(b=>sub(groupKey(b),b.name,u.id)),
        modes:state.channels.filter(c=>channels.has(c.id)).flatMap(c=>types.map(([mode,title])=>{
          const item=sub(mode||"current",c.name+" · "+title,u.id);
          return {...item,channel:c.id,link:item.link+"?channel="+encodeURIComponent(c.id)};
        }))};
    });
  }
  function deliveryCatalog(){
    const {nodes,groups}=inventory(), lib=state.library;
    const id=key=>lib.ids[key]??=lib.next++;
    const result={...catalog,nodes:nodes.filter(n=>n.origin!=="installed").map(n=>({...n,id:id(n.tag),mode:"direct"})),
      sources:groups.map(g=>({id:id(g.id),name:g.name,nodes:g.tags.length})),
      servers:nodes.filter(n=>n.origin==="installed").map(n=>({id:n.installId||1,name:n.name,route:n.route||"direct",kind:n.type,enabled:n.allowed,info:{host:n.server}})),
      default_subs:state.defaultSubs,default_days:values.user_default_days,bundles:state.bundles};
    result.subs=result.bundles.filter(b=>b.enabled).map(b=>({key:groupKey(b),title:b.name}));
    persist();return result;
  }
  const net = {role:"default",panel:url,servers:[{...catalog.servers[0],last_seen:new Date().toISOString(),info:{host:"end.example.test",version:"3.14.0",links:[]},down:7500000,up:1800000}]};
  const pages = [{slug:"android",title:"Подключение на Android",body:"Импортируйте подписку в приложение.",published:true,sort:1}];
  const wg = {port:51820,network:"10.77.0.0/24",server_address:"10.77.0.1",server_public_key:"demo-key",running:false,peers:[]};
  const stats = {sys:{cpu:18,mem:36,disk:28,mem_used:1500000,mem_total:4000000,disk_used:9000000,disk_total:32000000,conns:4,users:2},
    static:{cpus:4,uptime_sec:286000},users:[],sessions:[],other:[],invalid:[]};
  const overview=()=>({snapshot:{net_down:false,switches:7,nodes:inventory().nodes,modes,current:nodes[0].name},
    switches:[{from:nodes[2].name,to:nodes[0].name,reason:"better",ts:new Date().toISOString()}],
    ready:true,role:"default",public_url:url,gateway:{active:0,slots:[]}});
  const fakeData = {
    "/api/overview":overview, "/api/settings":settings,
    "/api/site":()=>({settings:values,cert:{ok:true,running:true,issuer:"Тестовый сертификат",not_after:new Date(Date.now()+864000000).toISOString()},accounts:1,active:1,public_url:url}),
    "/api/site/pages":()=>({pages}), "/api/forum/topics":()=>({topics:[]}),
    "/api/users":deliveryUsers,"/api/accounts":()=>accounts,"/api/plans":()=>plans,"/api/payments":()=>payments,
    "/api/promos":()=>({promos:[]}),"/api/catalog":deliveryCatalog,"/api/servers":()=>({...net,servers:deliveryCatalog().servers}),
    "/api/traffic/network":()=>null,"/api/stats":()=>stats,"/api/stats/history":()=>({points:[]}),
    "/api/logs":()=>({lines:[],last:0,epoch:1}),"/api/wg":()=>wg,
    "/api/terminal/help":()=>({groups:[],keys:[]}),"/api/backups":()=>({backups:[],keep:7,dir:"/var/lib/balancer/backups",interval:"24ч"})
  };
  function reply(body,status=200){
    return new Response(JSON.stringify(body),{status,headers:{"Content-Type":"application/json"}});
  }
  window.fetch = async (target,init={})=>{
    const path=new URL(target,location.origin).pathname;
    const method=init.method||"GET";
    if(method==="POST"&&path==="/api/servers"){
      const {name,kind}=JSON.parse(init.body);
      if(!name?.trim())return reply({error:"Введите имя сервера"},400);
      const n={tag:crypto.randomUUID(),installId:state.library.next++,name:name.trim(),type:kind,origin:"installed",allowed:true,score:1,server:"localhost",modes:[]};
      state.library.records.push(n);persist();
      return reply({server:{name:n.name},command:"Локальный пример установки · "+n.name});
    }
    const managed=path.match(/^\/api\/servers\/(\d+)(?:\/(enable|disable|token|route))?$/);
    if(managed&&["POST","DELETE"].includes(method)){
      const n=state.library.records.find(r=>r.origin==="installed"&&(r.installId||1)===Number(managed[1]));
      if(!n)return reply({error:"Сервер не найден"},404);
      if(managed[2]==="route")n.route=JSON.parse(init.body).mode;
      if(managed[2]==="token")return reply({command:"Тестовый токен · "+crypto.randomUUID()});
      if(["enable","disable"].includes(managed[2]))n.allowed=managed[2]==="enable";
      if(method==="DELETE"){
        state.library.records=state.library.records.filter(r=>r!==n);
        for(const g of [...state.collections,...state.channels,...state.library.feeds])g.tags=g.tags.filter(tag=>tag!==n.tag);
        for(const b of state.bundles??=structuredClone(catalog.bundles)){
          b.servers=b.servers.filter(id=>id!==Number(managed[1]));
          b.order=b.order.filter(t=>t!=="s:"+managed[1]);
        }
      }
      persist();return reply({ok:"Сохранено в примере"});
    }
    if(["POST","PUT","DELETE"].includes(method)&&/^\/api\/bundles(?:\/\d+)?$/.test(path)){
      const list=state.bundles??=structuredClone(catalog.bundles);
      const id=method==="POST"?Math.max(0,...list.map(b=>b.id))+1:Number(path.split("/").pop());
      const old=list.find(b=>b.id===id);
      if(method!=="POST"&&!old)return reply({error:"Группа не найдена"},404);
      const standard=old&&state.defaultSubs.includes(groupKey(old));
      if(method==="DELETE"){
        if(standard||old.builtin)return reply({error:"Эту группу нельзя удалить"},400);
        state.bundles=list.filter(b=>b.id!==id);
      }
      else {
        const {makeDefault,...draft}=JSON.parse(init.body);
        const value={...draft,id,builtin:!!old?.builtin};
        if(old)value.slug=old.slug;
        if(value.channelId!==""&&value.channelId!=="assigned"&&!state.channels.some(c=>c.id===value.channelId))return reply({error:"Выберите доступный канал"},400);
        value.main=!!value.channelId;
        delete value.types;
        if(!value.enabled&&(makeDefault||standard))return reply({error:"Сначала назначьте другую стандартную группу"},400);
        if(!value.name?.trim()||!value.slug?.trim()||list.some(b=>b.id!==id&&b.slug===value.slug))return reply({error:"Проверьте название и уникальность адреса"},400);
        const index=list.findIndex(b=>b.id===id);
        if(index<0)list.push(value);else list[index]=value;
        if(makeDefault)values.user_default_subs=state.defaultSubs=[groupKey(value)];
      }
      persist();return reply(deliveryCatalog());
    }
    if(method==="POST"&&/^\/api\/users\/[^/]+\/channel$/.test(path)){
      const person=people.find(u=>u.name===decodeURIComponent(path.split("/")[3]));
      const {channel}=JSON.parse(init.body);
      if(!person||!state.channels.some(c=>c.id===channel)) return reply({error:"Канал или пользователь не найден"},404);
      person.channel=channel;
      state.assignments[person.name]=channel;
      persist();
      return reply({ok:"Канал изменён"});
    }
    if(method==="GET"){
      if(fakeData[path]) return reply(fakeData[path]());
      if(/^\/api\/users\/[^/]+\/stats$/.test(path)){
        return reply({name:decodeURIComponent(path.split("/")[3]),online:false,sessions:[],days:[],hours:[],servers:[],busiest_hour:-1});
      }
      if(path==="/api/qr") return new Response(
        '<svg xmlns="http://www.w3.org/2000/svg" width="160" height="160"><rect width="160" height="160" fill="white"/><text x="12" y="82">Тестовый QR</text></svg>',
        {headers:{"Content-Type":"image/svg+xml"}});
      return reply({error:"Данных для этого запроса в локальном примере нет"},404);
    }
    if(method==="PUT"&&path==="/api/settings"){
      const updates=JSON.parse(init.body);
      if("user_default_subs" in updates){
        if(!Array.isArray(updates.user_default_subs)||updates.user_default_subs.some(k=>!state.bundles.some(b=>b.enabled&&groupKey(b)===k)))return reply({error:"Выберите доступную группу"},400);
        state.defaultSubs=updates.user_default_subs;persist();
      }
      Object.entries(updates).forEach(([key,value])=>{ values[key]=value; overridden.add(key); });
      return reply(settings());
    }
    if(method==="DELETE"&&path.startsWith("/api/settings/")){
      const key=decodeURIComponent(path.split("/").pop());
      values[key]=defaults[key];
      overridden.delete(key);
      return reply({ok:"Настройка сброшена в примере"});
    }
    if(method==="POST"&&path==="/api/pin"){
      const data=JSON.parse(init.body);
      const mode=modes.find(item=>item.mode===(data.mode||""));
      if(mode){
        const node=nodes.find(item=>item.tag===data.node);
        mode.policy=node?(data.policy||"pin"):"";
        mode.bound_node=node?.name||"";
        mode.bound_tag=node?.tag||"";
        if(node){ mode.node=node.name; mode.tag=node.tag; }
      }
      return reply({ok:"Выход сохранён в локальном примере"});
    }
    if(method==="POST"&&["/api/refresh","/api/recheck","/api/site/cert/check"].includes(path)){
      return reply({ok:"Действие выполнено в локальном примере"});
    }
    return reply({error:"Форма на месте, но это действие в примере не подключено"},501);
  };
}
