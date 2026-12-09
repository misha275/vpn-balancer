const menuPage=(tab,title,sub="")=>({tab,title,sub});
const NAV=[
  {g:"Сервис",items:[menuPage("overview","Обзор"),menuPage("users","Пользователи","people")]},
  {g:"Серверы",items:[menuPage("library","Все серверы","list"),menuPage("library","Подписки","feeds"),menuPage("library","Категории серверов","groups"),menuPage("library","Установка и обслуживание","installed")]},
  {g:"Маршруты",items:[menuPage("routes","Все маршруты","list"),menuPage("routes","Схемы маршрутов","maps")]},
  {g:"Каналы балансировщика",adm:true,items:[menuPage("channel","Все каналы")]},
  {g:"Пул балансировщика",adm:true,items:[menuPage("nodes","Проверки узлов"),menuPage("pool-rules","Исключения из пула")]},
  {g:"Серверы для выдачи",items:[menuPage("servers","Группы для выдачи","groups")]},
  {g:"Оплата",items:[menuPage("users","Тарифы","plans"),menuPage("users","Платежи","payments"),menuPage("users","Промокоды","promos"),menuPage("users","Рефералы","ref"),menuPage("users","Бот и оплата","bot")]},
  {g:"Сайт для пользователей",items:[menuPage("site","Настройки сайта","main"),menuPage("site","Инструкции","pages"),menuPage("site","Форум","forum")]},
  {g:"Система",adm:true,items:[menuPage("settings","Общие настройки","main"),menuPage("settings","Все параметры","all"),menuPage("clients","Подключения клиентов"),menuPage("server","Состояние сервера"),menuPage("wg","WireGuard"),menuPage("term","Терминал"),menuPage("console","Журнал событий"),menuPage("backup","Резервные копии")]}
];
const POOL_TABS=new Set(["nodes","channel","channel-admin","pool-subs","pool-manual","pool-rules"]);
const PANEL_HIDE=["server","clients","nodes","wg","channel","channel-admin","pool-subs","pool-manual","pool-rules"];
const menuDefaults={users:"people", servers:"groups", site:"main",library:"list",routes:"list",settings:"main"};
const menuOpened=new Map([["Серверы",true],["Маршруты",true],["Сервис",true],["Каналы балансировщика",true],["Пул балансировщика",true]]);
function isMenuPage({tab,sub}){
  return tab===TAB && (!sub || (SUB[tab]||menuDefaults[tab])===sub);
}
function renderNav(){
  const nav=$("#nav");
  nav.replaceChildren(...NAV.flatMap(({g,adm,items})=>{
    const visible=items.filter(({tab})=>!(DATA?.role==="panel"&&PANEL_HIDE.includes(tab)));
    if(!visible.length) return [];
    const active=visible.some(isMenuPage);
    const group=h("details",{class:"ng"+(adm?" adm":""),open:active||menuOpened.get(g)},
      h("summary",{class:"lbl"},g),
      visible.map(item=>h("button",{class:isMenuPage(item)?"on":"","aria-current":isMenuPage(item)?"page":null,
        onclick:()=>go(item.tab,item.sub||undefined,item.tab==="users"?null:undefined)},item.title)));
    group.ontoggle=()=>{ if(group.isConnected) menuOpened.set(g,group.open); };
    return [group];
  }));
  $("#app").classList.toggle("admzone",NAV.some(g=>g.adm&&g.items.some(isMenuPage)));
}
function previewPageTitle(){
  if(TAB==="channel"&&selectedChannel()) return selectedChannel().name;
  return NAV.flatMap(group=>group.items).find(isMenuPage)?.title||TAB;
}

function previewViews(){
  for(const tab of ["routes","library"]){ POOL_TABS.add(tab); PANEL_HIDE.push(tab); }
  VIEWS.library=libraryPage;
  VIEWS.routes=routesPage;
  VIEWS.categories=categoriesPage;
  VIEWS["pool-rules"]=VIEWS.nodes;
  VIEWS.channel=channelView;
}

const channelList=()=>previewChannels.state.channels;
const selectedChannel=()=>channelList().find(c=>c.id===SUB.channel);
const channelPairs=()=>channelList().map(c=>[c.id,c.name]);
const channelName=id=>channelList().find(c=>c.id===id)?.name||"—";
const channelMembers=c=>USERS.filter(u=>u.channel===c.id);
const channelButton=(label,fn)=>h("button",{class:"b s",onclick:fn},label);
function deliveryChannelName(id){
  return id==="assigned"?"Канал пользователя":id?channelName(id):"Только серверы";
}
function deliveryControls(d,group){
  const key=group.builtin?"balancers":"b:"+group.slug;
  const standard=!!group.id&&CAT.default_subs.includes(key);
  const enabled=h("input",{type:"checkbox",checked:d.enabled,onchange:e=>d.enabled=e.target.checked});
  const defaultChoice=h("input",{type:"checkbox",checked:standard||d.makeDefault,disabled:standard,onchange:e=>d.makeDefault=e.target.checked});
  return h("div",{},h("div",{class:"row"},
    h("label",{class:"route-choice"},enabled,"Группа включена"),
    h("label",{class:"route-choice"},defaultChoice,"Выдавать по умолчанию")),
    h("label",{},"Канал балансировщика для выдачи",h("select",{"aria-label":"Канал балансировщика для выдачи",onchange:e=>{
      d.channelId=e.target.value;d.main=!!d.channelId;render();
    }},[["","Без балансировщика"],["assigned","По назначению в карточке пользователя"],...channelPairs()].map(([id,title])=>
      h("option",{value:id,selected:d.channelId===id},title)))),
    d.main?h("p",{class:"hint"},"Пользователи группы получают все пять типов: "+previewChannels.types.map(([,title])=>title).join(", ")+"."):null);
}
function userDiagnostics(name){
  const output=h("pre",{class:"mono","aria-live":"polite"});
  const details=h("details",{},h("summary",{},"Ошибки подключений"),output);
  details.ontoggle=async()=>{
    if(!details.open)return;
    output.textContent="Загрузка…";
    try{
      const {lines}=await api("GET","/api/logs?src=user&user="+encodeURIComponent(name)+"&after=0&limit=1000");
      output.textContent=lines.map(l=>l.text).join("\n")||"Ошибок нет";
    }catch(e){output.textContent=e.message;}
  };
  return details;
}
function channelDirectory(editable=true){
  return h("div",{class:"card tw"},h("h2",{},"Каналы балансировщика"),h("table",{},
    h("tr",{},["Канал","Узлы","Пользователи"].map(t=>h("th",{},t))),
    channelList().map(c=>h("tr",{},h("td",{},editable?channelButton(c.name,()=>go("channel",c.id)):c.name,
      c.id===previewChannels.state.defaultId?h("span",{class:"tag"},"Для новых пользователей"):null),
      h("td",{},effectiveTags(c).size),h("td",{},channelMembers(c).length)))));
}
function channelView(){
  const c=selectedChannel();
  const name=h("input",{"aria-label":"Название канала",placeholder:"Название канала",value:c?.name||""});
  const applyName=()=>{
    const value=name.value.trim();
    if(!value||channelList().some(other=>other!==c&&other.name.toLowerCase()===value.toLowerCase()))
      return toast("Введите уникальное название канала",true);
    if(!c) return go("channel",previewChannels.create(value).id);
    c.name=value;
    previewChannels.persist();
    render();
  };
  if(!c){
    const defaultSelect=h("select",{"aria-label":"Канал для новых пользователей"},channelList().map(item=>
      h("option",{value:item.id,selected:item.id===previewChannels.state.defaultId},item.name)));
    return h("div",{},channelDirectory(),h("div",{class:"card"},h("h2",{},"Новый канал"),
      h("div",{class:"row"},name,channelButton("Создать канал",applyName))),
      h("div",{class:"card"},h("h2",{},"Канал при регистрации"),
      h("div",{class:"row"},defaultSelect,channelButton("Сохранить",()=>{
        previewChannels.state.defaultId=defaultSelect.value; previewChannels.persist(); render();
      }))));
  }
  const {nodes:all,groups}=previewChannels.inventory(), pool=all.filter(n=>effectiveTags(c).has(n.tag));
  const groupChecks=groups.map(g=>h("input",{type:"checkbox",checked:(c.groupIds||[]).includes(g.id)}));
  const choices=all.map(n=>h("input",{type:"checkbox",checked:c.tags.includes(n.tag),value:n.tag,disabled:!n.allowed}));
  const modes=previewChannels.types.map(([mode,title])=>{
    const binding=c.bindings[mode]||{}, target=pool.find(n=>n.tag===binding.node);
    return {mode,title,policy:binding.policy,bound_tag:binding.node,bound_node:target?.name};
  });
  const candidates=USERS.filter(u=>u.channel!==c.id);
  const person=h("select",{"aria-label":"Пользователь"},candidates.map(u=>h("option",{value:u.name},u.nick)));
  return h("div",{},
    h("div",{class:"card"},h("h2",{},"Название канала"),h("div",{class:"row"},name,channelButton("Сохранить название",applyName))),
    h("div",{class:"card"},h("h2",{},"Выходные узлы"),
      h("h3",{},"Категории"),groups.map((g,i)=>h("label",{class:"route-choice"},groupChecks[i],g.name)),
      h("h3",{},"Отдельные серверы"),
      all.map((n,i)=>h("label",{class:"row"},choices[i],n.name,n.allowed?"":"· исключён из пула")),
      channelButton("Сохранить узлы",()=>{
        c.tags=choices.filter(input=>input.checked).map(input=>input.value);
        c.groupIds=groups.filter((_,i)=>groupChecks[i].checked).map(g=>g.id);
        previewChannels.persist(); render();
      })),
    outboundControls({nodes:pool,modes},false,c),
    h("div",{class:"card"},h("h2",{},"Пользователи канала"),
      channelMembers(c).map(u=>h("span",{class:"tag"},u.nick)),
      channelMembers(c).length?null:h("div",{class:"hint"},"Пока никого"),
      candidates.length?h("div",{class:"row"},person,channelButton("Назначить канал",async()=>{
        try{await api("POST","/api/users/"+encodeURIComponent(person.value)+"/channel",{channel:c.id});await load();}catch(e){toast(e.message,true);}
      })):null));
}
