function categoriesPage(){
  const {nodes,groups}=previewChannels.inventory();
  const own=previewChannels.state.collections;
  const editor=h("div",{});
  function edit(group){
    const name=h("input",{"aria-label":"Название категории",placeholder:"Например, европейские выходы",value:group?.name||""});
    const choices=nodes.map(n=>h("input",{type:"checkbox",checked:group?.tags.includes(n.tag)}));
    editor.replaceChildren(h("div",{class:"card"},h("h2",{},group?"Изменить категорию":"Новая категория"),name,
      nodes.map((n,i)=>h("label",{class:"route-choice"},choices[i],n.name,h("small",{},n.origin==="manual"?"Вручную":"Из подписки"))),
      channelButton("Сохранить категорию",()=>{
        const title=name.value.trim();
        if(!title||groups.some(g=>g.id!==group?.id&&g.name.toLowerCase()===title.toLowerCase())) return toast("Введите уникальное название",true);
        const tags=nodes.filter((_,i)=>choices[i].checked).map(n=>n.tag);
        if(group) Object.assign(group,{name:title,tags});
        else own.push({id:crypto.randomUUID(),kind:"Своя категория",name:title,tags});
        previewChannels.persist(); render();
      }),channelButton("Отмена",()=>editor.replaceChildren())));
    name.focus();
  }
  function groupCard(g){
    const members=nodes.filter(n=>g.tags.includes(n.tag));
    return h("details",{class:"card"},h("summary",{},h("b",{},g.name)," · "+members.length),
      members.length?nodeTable(members,{pools:true}):h("p",{class:"hint"},"В этой категории пока нет серверов."),
      own.includes(g)?channelButton("Изменить состав",()=>edit(g)):null);
  }
  return h("div",{},channelButton("+ Своя категория",()=>edit(null)),editor,
    ["Подписка","Добавлены вручную","Своя категория"].map((kind,i)=>h("section",{},
      h("h2",{},["По подпискам","Добавлены вручную","Свои категории"][i]),
      groups.filter(g=>g.kind===kind).map(groupCard),
      kind==="Своя категория"&&!own.length?h("p",{class:"hint"},"Здесь можно объединить серверы из разных источников для одного маршрута."):null)));
}

function routeOptions(){
  const {nodes,groups}=previewChannels.inventory();
  return [...groups.map(g=>({id:"group:"+g.id,name:g.name,kind:"Категория",nodes:nodes.filter(n=>g.tags.includes(n.tag)&&n.allowed)})),
    ...nodes.map(n=>({id:"node:"+n.tag,name:n.name,kind:"Сервер",nodes:n.allowed?[n]:[]}))];
}
function routeDiagram(steps,options){
  const stop=(kind,title,detail,missing=false)=>h("div",{class:"route-stop"+(missing?" unavailable":"")},
    h("small",{},kind),h("b",{},title),detail?h("small",{},detail):null);
  const stops=[stop("Вход","Клиент"),...steps.map(id=>{
    const item=options.find(o=>o.id===id);
    if(!item) return stop("Переход","Источник удалён","Выберите замену",true);
    return stop(item.kind,item.name,item.kind==="Категория"?
      (item.nodes.length?"Один из: "+item.nodes.map(n=>n.name).join(", "):"Нет доступных серверов"):
      (item.nodes.length?item.nodes[0].server:"Исключён из пула"),!item.nodes.length);
  }),stop("Выход","Интернет")];
  return h("div",{class:"route-flow","aria-label":"Схема маршрута"},stops.flatMap((s,i)=>i?[h("span",{class:"route-arrow","aria-hidden":"true"},"→"),s]:[s]));
}
function routesPage(){
  const routes=previewChannels.state.routes, options=routeOptions();
  const draftHost=h("div",{});
  function edit(route){
    const steps=route?[...route.steps]:[];
    const name=h("input",{"aria-label":"Название маршрута",placeholder:"Название маршрута",value:route?.name||""});
    const body=h("div",{}), scheme=h("div",{});
    function picker(selected){
      const select=h("select",{"aria-label":"Сервер или категория"},h("option",{value:""},"Выберите переход"),
        ["Категория","Сервер"].map(kind=>h("optgroup",{label:kind==="Сервер"?"Серверы":"Категории"},options.filter(o=>o.kind===kind)
          .map(o=>h("option",{value:o.id,disabled:!o.nodes.length},o.name+(!o.nodes.length?" · недоступно":""))))));
      select.value=selected||""; return select;
    }
    function draw(){
      const add=picker("");
      body.replaceChildren(...steps.map((id,i)=>{
        const input=picker(id);
        input.onchange=()=>{steps[i]=input.value;draw();};
        const move=(label,offset)=>h("button",{class:"b s",disabled:!steps[i+offset],"aria-label":label,onclick:()=>{
          [steps[i],steps[i+offset]]=[steps[i+offset],steps[i]]; draw();
        }},offset<0?"↑":"↓");
        return h("div",{class:"row route-step"},h("b",{},String(i+1)),input,move("Раньше",-1),move("Позже",1),
          channelButton("Убрать",()=>{steps.splice(i,1);draw();}));
      }),h("div",{class:"row route-step"},add,channelButton("Добавить переход",()=>{
        if(!add.value) return toast("Выберите сервер или категорию",true);
        steps.push(add.value); draw();
      })));
      scheme.replaceChildren(routeDiagram(steps,options));
    }
    draw();
    draftHost.replaceChildren(h("div",{class:"card"},h("h2",{},route?"Изменить маршрут":"Новый маршрут"),name,
      h("p",{class:"hint"},"Каждый переход — отдельный сервер или один доступный сервер из категории."),body,scheme,
      channelButton("Сохранить маршрут",()=>{
        const title=name.value.trim();
        if(!title||routes.some(r=>r!==route&&r.name.toLowerCase()===title.toLowerCase())) return toast("Введите уникальное название",true);
        if(!steps.length||steps.some(id=>!options.find(o=>o.id===id)?.nodes.length)) return toast("Для каждого перехода нужен доступный сервер",true);
        if(route) Object.assign(route,{name:title,steps}); else routes.push({id:crypto.randomUUID(),name:title,steps});
        previewChannels.persist();render();
      }),channelButton("Отмена",()=>draftHost.replaceChildren())));
    name.focus();
  }
  const tab=SUB.routes||"list";
  const actions=route=>h("div",{class:"row"},channelButton("Изменить",()=>edit(route)),channelButton("Удалить",()=>{
        if(!confirm("Удалить маршрут «"+route.name+"»?")) return;
        routes.splice(routes.indexOf(route),1);previewChannels.persist();render();
      }));
  const chain=r=>r.steps.map(id=>options.find(o=>o.id===id)?.name||"Источник удалён").join(" → ");
  if(tab==="maps")return h("div",{},draftHost,routes.length?routes.map(r=>h("div",{class:"card"},h("h2",{},r.name),routeDiagram(r.steps,options),actions(r))):channelButton("+ Создать маршрут",()=>edit(null)));
  return h("div",{},draftHost,catalogList({records:routes,headers:["Маршрут","Переходы",""],searchText:r=>r.name+" "+chain(r),
    placeholder:"Поиск по маршруту или переходу",addLabel:"+ Создать маршрут",onAdd:()=>edit(null),
    cells:r=>[h("b",{},r.name),chain(r),actions(r)]}));
}
