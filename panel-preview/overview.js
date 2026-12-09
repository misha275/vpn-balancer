// Illustrative minute samples for the isolated preview.
const overviewMetrics=[
  {id:"cpu",name:"Процессор",unit:"%",host:34,service:11},
  {id:"memory",name:"Оперативная память",unit:"ГиБ",host:6.4,service:1.6},
  {id:"disk",name:"Место на диске",unit:"ГиБ",host:83,service:9},
  {id:"read",name:"Чтение с диска",unit:"МиБ/с",host:23,service:6},
  {id:"write",name:"Запись на диск",unit:"МиБ/с",host:12,service:4},
  {id:"rx",name:"Входящий трафик",unit:"Мбит/с",host:148,service:89},
  {id:"tx",name:"Исходящий трафик",unit:"Мбит/с",host:126,service:74},
  {id:"incoming",name:"Принятые HTTP-запросы",unit:"запр/с",host:62,service:43},
  {id:"outgoing",name:"Отправленные HTTP-запросы",unit:"запр/с",host:27,service:15}
];
function sampleOverviewMetric(metric,index,lastMinute){
  return Array.from({length:61},(_,i)=>{
    const minute=lastMinute-60+i, phase=minute*.23+index;
    const amplitude=metric.id==="disk"?.006:metric.id==="memory"?.06:.32;
    const host=metric.host*(1+amplitude*(.55*Math.sin(phase)+.45*Math.cos(phase*.4)));
    const service=metric.service*(1+amplitude*(.6*Math.sin(phase-.5)+.4*Math.cos(phase*.7)));
    return {t:minute*60,host,service};
  });
}
function overviewTelemetry(){
  const minute=Math.floor(Date.now()/60000);
  const tiles=overviewMetrics.map((metric,index)=>{
    const points=sampleOverviewMetric(metric,index,minute);
    const fmt=v=>v.toLocaleString("ru-RU",{maximumFractionDigits:1})+" "+metric.unit;
    const last=points[points.length-1];
    const series=[{key:"host",label:"Сервер целиком",color:"#7aa7ff"},
      {key:"service",label:"VPN-сервис",color:"#efad72"}];
    const tile=chart(metric.name,points,series,{fmt,max:metric.id==="cpu"?100:undefined});
    tile.querySelectorAll(".legend > span").forEach((label,i)=>{
      label.append(" ",h("b",{},fmt(last[series[i].key])));
    });
    return tile;
  });
  return h("section",{},h("div",{class:"sec"},h("h3",{},"Нагрузка сервера и VPN-сервиса")),
    h("p",{class:"hint"},"Демонстрационные данные за последний час. Рядом с легендой — значения за последнюю минуту."),
    h("div",{class:"overview-load"},tiles));
}
function personalLinkRow(item){
  return h("div",{class:"lnk personal-link"},h("span",{class:"t"},item.title),h("code",{class:"mono"},item.link),
    copyBtn(item.link),h("button",{class:"b s",onclick:()=>showQR(item.title,item.link)},"QR"));
}
