"use strict";

const { readFileSync, writeFileSync } = require("node:fs");
const { join } = require("node:path");
const root = join(__dirname, "..");
const read = file => readFileSync(join(root, file), "utf8").replace(/\r\n/g, "\n");
let html = read("src/ui.html");

function replace(old, updated) {
  if (!html.includes(old)) throw new Error("Missing panel anchor: " + old);
  html = html.replace(old, updated);
}

function section(start, end, updated) {
  const first = html.indexOf(start);
  const last = html.indexOf(end, first + start.length);
  if (first < 0 || last < 0) throw new Error("Missing panel section: " + start);
  html = html.slice(0, first) + updated + html.slice(last);
}

replace("<title>Панель VPN</title>", '<title>Панель VPN · пример меню</title>\n<link rel="stylesheet" href="/style.css">');
replace("<small>панель</small>", "<small>пример меню</small>");
replace('<div class="foot"><span id="state"', '<div class="foot"><small class="muted" style="flex-basis:100%">Локально · тестовые данные</small><span id="state"');
replace('<script>\n"use strict";', '<script src="/app.js"></script>\n<script>\n"use strict";');
section("const NAV=[", "function hashOf()", ["navigation.js","routes.js","library.js","overview.js"].map(f=>read("panel-preview/"+f)).join("\n")+"\n");
replace('TITLES[TAB]||TAB', 'previewPageTitle()');
replace('NAV.some(g=>g.items.some(i=>i[0]===p[0]))', 'NAV.some(g=>g.items.some(i=>i.tab===p[0]))');
replace('const p=location.hash.slice(1).split("/");', 'const p=(location.hash.slice(1)||"overview").split("/");');
replace('TAB=p[0]; if(p[1]) SUB[TAB]=p[1];', 'TAB=p[0]; if(p[1]) SUB[TAB]=p[1]; else delete SUB[TAB];');
replace('t==="overview"||t==="nodes"||t==="channel"', 't==="overview"||POOL_TABS.has(t)');
replace('t==="settings"||t==="channel"||t==="nodes"', 't==="settings"||POOL_TABS.has(t)');
replace('if (t==="channel"){ USERS=', 'if (t==="channel"||t==="channel-admin"){ USERS=');
replace('return h("div",{},subNav(SSUB,sub,subGo),({groups:sGroups,links:sLinks,sources:sSources,net:vNet})[sub]());', 'return ({groups:sGroups,links:sLinks,sources:sSources,net:vNet})[sub]();');
replace('return h("div",{},subNav(SITESUB,sub,id=>{ SUB.site=id; setHash(true); load(); }),({main:siteMain,pages:pagesCard,forum:vForum})[sub]());', 'return ({main:siteMain,pages:pagesCard,forum:vForum})[sub]();');
section('    subNav(USUB.map', '    ({people:uPeople', '');
section('    sec("Подписки провайдеров"', '    sec("Переключение узлов"', '');
replace('function vSettingsMain(){', 'function vSettingsMain(channelOnly=false){');
replace('const sec=(title,helpKeys,body,saveFn)=>h("div",', 'const sec=(title,helpKeys,body,saveFn)=>channelOnly!==helpKeys.some(k=>k==="spread_mode"||k==="stable_mode")?null:h("div",');
replace('    h("div",{class:"hint"},"Остальное — на вкладке «Все параметры». Канал пользователей настраивается на своей вкладке."));',
  '    channelOnly?null:h("div",{class:"hint"},"Остальные параметры доступны на вкладке «Все параметры»."));');
replace('    outboundControls(s,false),', '');
replace('const s=DATA.snapshot; let rows=(s.nodes||[]).slice();', 'const s=DATA.snapshot; let rows=(s.nodes||[]).filter(n=>n.origin==="subscription");');
replace('VIEWS.nodes=function(){', 'VIEWS.nodes=function(){\n  const showRules=TAB==="pool-rules";');
replace('    DATA.role==="panel"?null:h("div",{class:"card"},h("h2",{},"Исключения из пула"),', '    showRules?h("div",{class:"card"},h("h2",{},"Исключения из пула"),');
replace('        setTimeout(load,1000);\n      })),\n    h("div",{class:"row",style:"margin-bottom:12px"},', '        setTimeout(load,1000);\n      })):null,\n    showRules?null:h("div",{class:"row",style:"margin-bottom:12px"},');
replace('    nodeTable(rows,{pools:true}));', '    showRules?null:nodeTable(rows,{pools:true}));');
section('  const saveSrcs=async(list,msg)=>', '  const siteCh=h("select"', '');
section('  const srcRows=srcs.map(', '  return h("div",{},\n    h("div",{class:"hint",style:"max-width:900px"}', '');
section('    h("div",{class:"card"},h("h2",{},"Серверы канала"),', '    h("div",{class:"card"},h("h2",{},"Куда попадают новые люди")', '');
replace('Канал любого человека можно изменить в его карточке (вкладка «Сводка»).', 'Канал конкретного человека можно изменить в его карточке.');
replace('Пока список серверов ниже пуст, люди канала используют узлы админов. Добавьте подписку или серверы — и у канала появится собственный пул.', 'Люди канала используют пул админов. Добавьте источник для канала пользователей в разделе «Пул балансировщика».');
replace('Админский канал (вкладка «Узлы админов») от него не зависит.', 'Канал админов настраивается отдельно.');
replace('if (TOKEN) { api("GET","/api/overview").then(start).catch(()=>logout(false)); } else { logout(false); }',
  'previewViews();\nTOKEN="local-demo";\nstart();');
replace('item.sub||undefined','item.tab==="channel"?"":item.sub||undefined');
section('    h("div",{class:"row",style:"margin-bottom:14px"},\n      quick("Пользователи →"', '    overviewLinks(),', '');
replace('USERS.length+" ("+nUsr+" польз. · "+nAdm+" админов)"','USERS.length');
section('    h("div",{class:"card"},h("h2",{},"Канал пользователей"),','    netTrafficCard(),','    channelDirectory(false),\n');
section('    h("div",{class:"sec"},h("h3",{style:"color:var(--adm)"},"Администратор")),','      card("Узлов всего",','    h("div",{class:"grid admzone",id:"admgrid"},\n');
replace('[["all","все каналы"],["users","канал пользователей"],["admin","канал админов"]]','[["all","все каналы"],...channelPairs()]');
replace('[["users","пользователей (свой пул узлов)"],["admin","админов (общий пул)"]]','channelPairs()');
replace('[["users","пользователей"],["admin","админов"]].map(([v,t])=>h("option",{value:v},t))','channelPairs().map(([v,t])=>h("option",{value:v,selected:v===previewChannels.state.defaultId},t))');
replace('if(ch.value==="admin") await api("POST","/api/users/"+encodeURIComponent(nm)+"/channel",{channel:"admin"})','await api("POST","/api/users/"+encodeURIComponent(nm)+"/channel",{channel:ch.value})');
replace('u.channel==="admin"?h("span",{class:"tag adm"},"админ"):null','h("span",{class:"tag"},channelName(u.channel))');
replace('u.channel==="admin"?h("span",{class:"tag adm"},"канал админов"):h("span",{class:"tag usr"},"канал пользователей")','h("span",{class:"tag"},channelName(u.channel))');
section('function poolChip(n){','function outboundControls','function poolChip(n){ return h("span",{class:"tag"},channelList().filter(c=>c.tags.includes(n.tag)).map(c=>c.name).join(", ")||"—"); }\n');
replace('function outboundControls(snap, users){','function outboundControls(snap, users, channel){');
replace('n.allowed && (users ?', 'n.allowed && (channel || (users ?');
replace(' : n.pool!=="users"))',' : n.pool!=="users")))');
replace('      act("/api/pin",{mode:mode.value,policy:policy.value,node:policy.value?node.value:""});',
  '      if(channel){channel.bindings[mode.value]={policy:policy.value,node:policy.value?node.value:""};previewChannels.persist();render();return;}\n      act("/api/pin",{mode:mode.value,policy:policy.value,node:policy.value?node.value:""});');
section('  if (nodePool==="admin")','  const exclusions=', '  if(nodePool!=="all") rows=rows.filter(n=>channelList().some(c=>c.id===nodePool&&c.tags.includes(n.tag)));\n');
replace('[["all","оба пула"],["admin","пул админов"],["users","пул пользователей"]]','[["all","все каналы"],...channelPairs()]');
replace('Правила действуют на оба канала','Правила действуют на все каналы');
replace('if (t==="servers"){ [CAT','if(t==="library"&&SUB.library==="installed") NET=await api("GET","/api/servers");\n    if (t==="servers"){ [CAT');
replace('Object.keys(SET.help).sort()', 'Object.keys(SET.help).filter(k=>!["subscriptions","users_subscriptions"].includes(k)).sort()');
replace('return ({groups:sGroups,links:sLinks,sources:sSources,net:vNet})[sub]();','return sGroups();');
replace('channelList().filter(c=>c.tags.includes(n.tag))','channelList().filter(c=>effectiveTags(c).has(n.tag))');
replace('function go(tab,sub,arg){','function go(tab,sub,arg){ if(["categories","pool-subs","pool-manual"].includes(tab)){sub=({categories:"groups","pool-subs":"feeds","pool-manual":"list"})[tab];tab="library";}');
replace('filter(n=>n.origin==="subscription");','slice();');
replace('c.id===nodePool&&c.tags.includes(n.tag)','c.id===nodePool&&effectiveTags(c).has(n.tag)');
replace('серверов ещё нет: добавьте их во вкладках «Серверы по ссылке» и «Внешние подписки»','Сначала добавьте серверы или категории в каталог');
section('    sec("Балансировщик «по трафику»"', '    sec("Название"', '');
section('  const stableOn=h(', '  const spreadOn=h(', '');
html=html.replace(/^  const spreadOn=.*\n/m,'').replaceAll("3 балансировщика","5 балансировщиков");
section('VIEWS.channel=function(){','// ---------------------------------------------------------------- servers:', 'VIEWS.channel=channelView;\n');
replace('return h("div",{},subNav(SETSUB,sub,id=>{ SUB.settings=id; setHash(true); render(); }),sub==="all"?setAll():vSettingsMain());','return sub==="all"?setAll():vSettingsMain();');
replace('h("button",{class:"b s",onclick:()=>{ CON.src="user"; CON.user=u.name; CON.after=0; CON.epoch=0; CON.lines=[]; go("console"); }},"Диагностика: ошибки подключений")','userDiagnostics(u.name)');
replace('h("button",{class:"b s",onclick:()=>{ CON.src="user"; CON.user=u.name; CON.after=0; CON.epoch=0; CON.lines=[]; TAB="console"; load(); }},"Диагностика")','userDiagnostics(u.name)');
replace('style:"padding-right:10px;cursor:pointer",onclick:()=>go("users","people",u.name)','style:"padding-right:10px"');
section('      h("div",{class:"urow",style:"cursor:default;border-left-color:var(--line2)"}','      bs.map(b=>','');
replace('b.main?h("span",{class:"tag usr"},"5 балансировщиков"):null','CAT.default_subs.includes(b.builtin?"balancers":"b:"+b.slug)?h("span",{class:"tag usr"},"Стандартная"):null');
replace('"/sub/…/b/"+b.slug','deliveryChannelName(b.channelId)');
replace('const key="b:"+slug;', 'const key=CAT.bundles.find(b=>b.slug===slug)?.builtin?"balancers":"b:"+slug;');
replace('sort:b.sort||0,main:!!b.main','sort:b.sort||0,channelId:b.channelId||"",makeDefault:false,main:!!b.main');
replace('sort:d.sort,main:d.main','sort:d.sort,channelId:d.channelId,makeDefault:d.makeDefault,main:d.main');
replace('if(k==="main") return {label:"Основной сервер",sub:"5 балансировщиков"}','if(k==="main") return {label:"Балансировщик",sub:deliveryChannelName(d.channelId)}');
replace('if(k==="main") d.main=false;', 'if(k==="main"){d.main=false;d.channelId="";}');
section('  const en=h("input",{type:"checkbox",checked:d.enabled','  return h("div",{class:"detail"},','');
section('      h("div",{class:"row"},h("label",{class:"row",style:"gap:6px"},en,"группа включена")','      h("div",{class:"sec"},h("h3",{},"В группе','      deliveryControls(d,cur),\n');
replace('if(ok&&isNew){ const nb=', 'if(ok){USERS=await api("GET","/api/users"); const nb=');
replace('isNew?null:h("button",{class:"b d",onclick:async()=>{ if(!confirm("Удалить группу','isNew||cur.builtin||CAT.default_subs.includes("b:"+cur.slug)?null:h("button",{class:"b d",onclick:async()=>{ if(!confirm("Удалить группу');
replace('По умолчанию доступна только группа «Основная: 5 балансировщиков».','Группы по умолчанию выдаются пользователям без персонального назначения.');
section('let overviewLinkUser="";','VIEWS.overview=function(){','');
replace('    overviewLinks(),','    overviewTelemetry(),\n    DATA.public_url?h("div",{class:"card row"},h("b",{},"Личный кабинет"),h("a",{class:"mono grow",href:DATA.public_url,target:"_blank",rel:"noopener"},DATA.public_url),copyBtn(DATA.public_url)):null,');
replace('["links","Ссылки"]','["links","Ссылки подписки"]');
replace('linkRow({title:"Всё, что доступно человеку",link:u.subscription})','personalLinkRow({title:"Личная подписка",link:u.subscription})');
replace('(u.subs||[]).map(l=>linkRow({title:l.title,link:l.link}))','(u.subs||[]).map(personalLinkRow)');
replace('(u.modes||[]).map(l=>linkRow({title:l.title,link:l.link}))','(u.modes||[]).map(personalLinkRow)');
writeFileSync(join(__dirname, "dist/index.html"), html);
process.stdout.write("Preview rebuilt from src/ui.html\n");
