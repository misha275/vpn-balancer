function catalogList({headers,records,searchText,cells,placeholder,addLabel,onAdd,filters=[]}){
  const rows=h("tbody",{});
  const query=h("input",{type:"search",class:"grow","aria-label":placeholder,placeholder,oninput:draw});
  const filter=h("select",{"aria-label":"Категория",onchange:draw},h("option",{value:""},"Все категории"),
    filters.map(g=>h("option",{value:g.id},g.name)));
  function draw(){
    const term=query.value.trim().toLowerCase(), group=filters.find(g=>g.id===filter.value);
    const shown=records.filter(r=>searchText(r).toLowerCase().includes(term)&&(!group||group.tags.includes(r.tag)));
    rows.replaceChildren(...shown.map(r=>h("tr",{},cells(r).map(cell=>h("td",{},cell)))),
      ...(shown.length?[]:[h("tr",{},h("td",{colspan:headers.length,class:"hint"},"Записей не найдено"))]));
  }
  draw();
  return h("div",{class:"card"},h("div",{class:"row catalog-tools"},query,filters.length?filter:null,h("button",{class:"b",onclick:onAdd},addLabel)),
    h("div",{class:"tw"},h("table",{},h("thead",{},h("tr",{},headers.map(s=>h("th",{},s)))),rows)));
}
function libraryPage(){
  const lib=previewChannels.state.library;
  const tab=SUB.library||"list", host=h("div",{});
  if(tab==="groups") return categoriesPage();
  if(tab==="installed") return vNet();
  const feedTab=tab==="feeds";
  function edit(record){
    const title=h("input",{value:record?.name||"","aria-label":"Название",placeholder:"Название"});
    const linkInput=feedTab||!record||!!record.url;
    const address=h("input",{value:(linkInput?record?.url:record?.server)||"","aria-label":"Адрес",placeholder:feedTab?"https://provider.example/sub/…":linkInput?"vless://…":"Адрес сервера"});
    const custom=previewChannels.state.collections;
    const sample=feedTab?h("textarea",{"aria-label":"Узлы из подписки",placeholder:"vless://… или trojan://… — по одной ссылке на строку"}):null;
    const checks=custom.map(g=>h("input",{type:"checkbox",checked:record&&g.tags.includes(record.tag)}));
    const automatic=record&&!feedTab?previewChannels.inventory().groups.filter(g=>!custom.includes(g)&&g.tags.includes(record.tag)):[];
    function submit(){
      const name=title.value.trim(), value=address.value.trim();
      if(!name||!value) return toast("Введите название и адрес",true);
      let parsed;
      if(linkInput){
        try{parsed=new URL(value);}catch{return toast("Проверьте ссылку",true);}
        if(feedTab?!["https:","http:"].includes(parsed.protocol):!["vless:","vmess:","ss:","trojan:","hysteria2:","hy2:","tuic:","socks:","socks5:"].includes(parsed.protocol))return toast("Проверьте тип ссылки",true);
        if((feedTab?lib.feeds:lib.records).some(r=>r!==record&&r.url===value)) return toast("Эта ссылка уже есть в каталоге",true);
      }
      if(feedTab){
        const imports=[];
        for(const entry of lines(sample.value)){
          try{
            const u=new URL(entry);
            if(!["vless:","vmess:","ss:","trojan:","hysteria2:","hy2:","tuic:","socks:","socks5:"].includes(u.protocol)) throw Error();
            imports.push([entry,u]);
          }catch{return toast("Проверьте ссылки серверов подписки",true);}
        }
        const feed=record||{id:crypto.randomUUID(),tags:[]};
        Object.assign(feed,{name,url:value});
        for(const [entry,u] of imports){
          let n=lib.records.find(r=>r.url===entry);
          if(!n){
            let label=u.hash.slice(1); try{label=decodeURIComponent(label);}catch{}
            n={tag:crypto.randomUUID(),url:entry,name:label||u.hostname,server:u.hostname,type:u.protocol.slice(0,-1),origin:"subscription",allowed:true,score:1,modes:[]};
            lib.records.push(n);
          }
          if(!feed.tags.includes(n.tag))feed.tags.push(n.tag);
        }
        if(!record) lib.feeds.push(feed);
      }else{
        const n=record||{tag:crypto.randomUUID(),origin:"manual",score:1,allowed:true,modes:[]};
        Object.assign(n,{name,server:parsed?.hostname||value});
        if(parsed) Object.assign(n,{url:value,type:parsed.protocol.slice(0,-1)});
        if(!record) lib.records.push(n);
        custom.forEach((g,i)=>{g.tags=g.tags.filter(tag=>tag!==n.tag);if(checks[i].checked)g.tags.push(n.tag);});
      }
      previewChannels.persist();render();
    }
    host.replaceChildren(h("div",{class:"card"},h("h2",{},feedTab?"Подписка":"Карточка сервера"),
      h("label",{},"Название",title),h("label",{},linkInput?"Ссылка":"Адрес сервера",address),
      feedTab?h("div",{},h("p",{class:"hint"},"У подписки своя категория. Чтобы проверить импорт локально, вставьте ссылки серверов из подписки."),sample):h("div",{},
        h("h3",{},"Категории сервера"),automatic.map(g=>h("span",{class:"tag"},g.name)),
        custom.map((g,i)=>h("label",{class:"route-choice"},checks[i],g.name)),
        !custom.length?h("p",{class:"hint"},"Свои категории можно создать в левом меню «Серверы → Категории серверов»."):null),
      channelButton("Сохранить",submit),channelButton("Отмена",()=>host.replaceChildren())));
    title.focus();
  }
  const groups=previewChannels.inventory().groups;
  return h("div",{},host,catalogList({
    headers:feedTab?["Подписка","Серверы",""]:["Сервер","Категории",""], records:feedTab?lib.feeds:lib.records,
    searchText:r=>r.name+" "+(feedTab?maskSrc(r.url):r.server),placeholder:feedTab?"Поиск подписки":"Поиск по названию или адресу",
    filters:feedTab?[]:groups,addLabel:feedTab?"+ Добавить подписку":"+ Добавить сервер",onAdd:()=>edit(null),
    cells:r=>[h("div",{},h("b",{},r.name),h("div",{class:"muted"},feedTab?maskSrc(r.url):r.server)),
      feedTab?r.tags.length:h("div",{},groups.filter(g=>g.tags.includes(r.tag)).map(g=>h("span",{class:"tag"},g.name))),
      channelButton("Изменить",()=>edit(r))]
  }));
}

function effectiveTags(channel){
  const groups=previewChannels.inventory().groups.filter(g=>(channel.groupIds||[]).includes(g.id));
  return new Set([...channel.tags,...groups.flatMap(g=>g.tags)]);
}
