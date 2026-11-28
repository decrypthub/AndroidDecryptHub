/** Pure model: ascending stable IDs, additive batches, fixed DOM window, additive history. */
export interface TimelineEntry {id:string|number;order:number;[key:string]:unknown}
export class LogTimeline<T extends TimelineEntry>{
 private byId=new Map<T['id'],T>();items:T[]=[];
 merge(incoming:T[]){const fresh:T[]=[];let changed=false;for(const item of incoming){const old=this.byId.get(item.id);if(!old){this.byId.set(item.id,item);fresh.push(item);}else if(Object.keys(item).some(k=>old[k]!==item[k])){this.byId.set(item.id,{...old,...item});changed=true;}}if(changed)this.items=this.items.map(r=>this.byId.get(r.id)!);if(fresh.length){fresh.sort((a,b)=>a.order-b.order||String(a.id).localeCompare(String(b.id)));if(!this.items.length)this.items=fresh;else if(fresh[0].order>this.items.at(-1)!.order)this.items=[...this.items,...fresh];else if(fresh.at(-1)!.order<this.items[0].order)this.items=[...fresh,...this.items];else{const out:T[]=[];let a=0,b=0;while(a<this.items.length&&b<fresh.length)out.push(this.items[a].order<=fresh[b].order?this.items[a++]:fresh[b++]);this.items=[...out,...this.items.slice(a),...fresh.slice(b)];}}return fresh.length;}
 clear(){this.byId.clear();this.items=[];}
 remove(id:T['id']){this.byId.delete(id);this.items=this.items.filter(r=>r.id!==id);}
}
export function clampScrollTop(total:number,scrollTop:number,height:number,rowHeight:number){
 const count=Number.isFinite(total)?Math.max(0,Math.floor(total)):0,size=Number.isFinite(rowHeight)?Math.max(1,rowHeight):1,viewport=Number.isFinite(height)?Math.max(1,height):1;
 return Math.min(Math.max(0,count*size-viewport),Number.isFinite(scrollTop)?Math.max(0,scrollTop):0);
}
export function virtualWindow(total:number,scrollTop:number,height:number,rowHeight:number,overscan=8){
 const count=Number.isFinite(total)?Math.max(0,Math.floor(total)):0,size=Number.isFinite(rowHeight)?Math.max(1,rowHeight):1,viewport=Number.isFinite(height)?Math.max(1,height):1,pad=Number.isFinite(overscan)?Math.max(0,Math.floor(overscan)):0;
 const offset=clampScrollTop(count,scrollTop,viewport,size),start=Math.max(0,Math.floor(offset/size)-pad),end=Math.min(count,Math.ceil((offset+viewport)/size)+pad);
 return{start,end,top:start*size,bottom:Math.max(0,(count-end)*size)};
}
