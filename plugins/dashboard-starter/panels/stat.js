/* SPDX-License-Identifier: Apache-2.0 */
BM.register({name:"stat",optionsSchema:{type:"object",properties:{show:{type:"string"},format:{enum:["number","bytes","duration","percent","time","text"]}},additionalProperties:false},sources:["box","app"],render(body,data,panel,ctx){
  let value=data;if(panel.show)for(const key of panel.show.split("."))value=value?.[key];
  if(value!==null&&typeof value==="object"){
    body.append(ctx.node("p",BM.panelStrings.statField,"bm-small bm-stat__message"));return;
  }
  if(value!==undefined&&value!==null){switch(panel.format){
    case "number":value=new Intl.NumberFormat().format(value);break;
    case "bytes":{const scale=Math.min(4,Math.max(0,Math.floor(Math.log2(Math.max(1,Number(value)))/10)));value=`${(Number(value)/1024**scale).toFixed(scale?1:0)} ${["B","KiB","MiB","GiB","TiB"][scale]}`;break;}
    case "duration":value=`${new Intl.NumberFormat().format(value)} s`;break;
    case "percent":value=`${new Intl.NumberFormat().format(value)}%`;break;
    case "time":{const time=new Date(value);if(Number.isNaN(time.valueOf()))throw new Error("Invalid time value. Fix the source or panel format.");value=time.toLocaleString();break;}
  }}body.append(ctx.protectedText("strong",value ?? "No value","bm-stat__value"));
}});
