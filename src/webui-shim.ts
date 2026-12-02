/**
 * 注入 WebUI 页面的数据面 E2EE 垫片（WebCrypto）。
 *
 * - 从 `#gt=<webuiId>.<key>` 读取密钥，写入 sessionStorage 后用 replaceState 移除片段；
 * - 无密钥或 crypto.subtle 不可用时完全不 patch，回退明文；
 * - fetch：加密请求体并附加 x-gt-webui/x-gt-enc，解密带 x-gt-enc 的响应；
 * - WebSocket：URL 追加 gt_webui/gt_enc，消息按 `type|iv|ct|tag` 加解密；
 * - 所有异常都在垫片内部吞掉，避免影响页面；XHR/EventSource/sendBeacon 保持明文。
 */
export const WEBUI_E2EE_SHIM_JS = `(function(){
if(window.__gtWebuiE2ee)return;
window.__gtWebuiE2ee=1;
try{
var subtle=window.crypto&&window.crypto.subtle;
if(!subtle)return;
var ALPH='ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
function b64u(s){
if(typeof s!=='string'||s.length%4===1)return null;
var out=[],i=0;
function val(c){return ALPH.indexOf(c)}
while(i+4<=s.length){
var a=val(s.charAt(i)),b=val(s.charAt(i+1)),c=val(s.charAt(i+2)),d=val(s.charAt(i+3));
if(a<0||b<0||c<0||d<0)return null;
out.push((a<<2)|(b>>4),((b&15)<<4)|(c>>2),((c&3)<<6)|d);
i+=4;
}
var r=s.length-i;
if(r===2){
var a2=val(s.charAt(i)),b2=val(s.charAt(i+1));
if(a2<0||b2<0||(b2&15)!==0)return null;
out.push((a2<<2)|(b2>>4));
}else if(r===3){
var a3=val(s.charAt(i)),b3=val(s.charAt(i+1)),c3=val(s.charAt(i+2));
if(a3<0||b3<0||c3<0||(c3&3)!==0)return null;
out.push((a3<<2)|(b3>>4),((b3&15)<<4)|(c3>>2));
}
return new Uint8Array(out);
}
var PREFIX='gt-webui-key:';
var webuiId=null,keyBytes=null,keyB64=null;
try{
var hash=String(location.hash||'');
var at=hash.indexOf('gt=');
if(at>=0){
var spec=hash.slice(at+3).split('&')[0];
var dot=spec.indexOf('.');
if(dot>0){
var idBytes=b64u(spec.slice(0,dot));
var kb=b64u(spec.slice(dot+1));
if(idBytes&&idBytes.length===16&&kb&&kb.length===32){
webuiId=spec.slice(0,dot);keyBytes=kb;keyB64=spec.slice(dot+1);
}
}
}
}catch(e){}
var store=null;
try{store=window.sessionStorage}catch(e){}
if((!webuiId||!keyBytes)&&store){
try{
for(var si=0;si<store.length;si++){
var sk=store.key(si);
if(!sk||sk.indexOf(PREFIX)!==0)continue;
var saved=b64u(store.getItem(sk));
if(saved&&saved.length===32){webuiId=sk.slice(PREFIX.length);keyBytes=saved;keyB64=store.getItem(sk);break}
}
}catch(e){}
}
if(!webuiId||!keyBytes)return;
if(store){
try{
for(var ci=store.length-1;ci>=0;ci--){
var ck=store.key(ci);
if(ck&&ck.indexOf(PREFIX)===0&&ck!==PREFIX+webuiId)store.removeItem(ck);
}
store.setItem(PREFIX+webuiId,keyB64);
}catch(e){}
}
try{history.replaceState(null,'',location.pathname+location.search)}catch(e){}
var keyPromise=subtle.importKey('raw',keyBytes,{name:'AES-GCM'},false,['encrypt','decrypt']);
var encoder=new TextEncoder();
var decoder=new TextDecoder();
function encryptBytes(bytes){
return keyPromise.then(function(k){
var iv=window.crypto.getRandomValues(new Uint8Array(12));
return subtle.encrypt({name:'AES-GCM',iv:iv,tagLength:128},k,bytes).then(function(ct){
var out=new Uint8Array(12+ct.byteLength);
out.set(iv,0);out.set(new Uint8Array(ct),12);
return out;
});
});
}
function decryptBytes(bytes){
if(!bytes||bytes.length<28)return Promise.reject(new Error('short'));
var iv=bytes.subarray(0,12),ct=bytes.subarray(12);
return keyPromise.then(function(k){
return subtle.decrypt({name:'AES-GCM',iv:iv,tagLength:128},k,ct);
}).then(function(pt){return new Uint8Array(pt)});
}
function sameOrigin(url){
try{return new URL(String(url),location.href).origin===location.origin}catch(e){return false}
}
function urlOf(input){
if(typeof input==='string')return input;
try{
if(input&&typeof input.url==='string')return input.url;
if(input&&typeof input.href==='string')return input.href;
}catch(e){}
return '';
}
function bodyBytes(body){
if(typeof body==='string')return encoder.encode(body);
if(body instanceof ArrayBuffer)return new Uint8Array(body);
if(body&&body.buffer instanceof ArrayBuffer)return new Uint8Array(body.buffer,body.byteOffset||0,body.byteLength);
if(typeof URLSearchParams!=='undefined'&&body instanceof URLSearchParams)return encoder.encode(body.toString());
return null;
}
function headersOf(input,init){
try{
if(init&&init.headers)return new Headers(init.headers);
if(typeof Request==='function'&&input instanceof Request)return new Headers(input.headers);
return new Headers();
}catch(e){return null}
}
function requestHasBody(input,init){
if(init&&init.body!==undefined&&init.body!==null)return true;
try{
if(typeof Request==='function'&&input instanceof Request)return input.body!==null&&input.body!==undefined;
}catch(e){}
return false;
}
function copyInit(init){
var out={};
if(init)for(var key in init){if(Object.prototype.hasOwnProperty.call(init,key))out[key]=init[key]}
return out;
}
function decodeResponse(res){
try{
if(!res||typeof res!=='object')return res;
var headers=res.headers;
if(!headers||typeof headers.get!=='function'||!headers.get('x-gt-enc'))return res;
if(res.status===204||res.status===304||res.body===null)return res;
return res.clone().arrayBuffer().then(function(buffer){
return decryptBytes(new Uint8Array(buffer)).then(function(plain){
var next;
try{next=new Headers(headers)}catch(e){next=new Headers()}
var drop=['x-gt-enc','content-length','content-encoding','content-md5','digest','transfer-encoding'];
for(var i=0;i<drop.length;i++){try{next.delete(drop[i])}catch(e){}}
try{return new Response(plain,{status:res.status,statusText:res.statusText,headers:next})}catch(e){return res}
},function(){return res});
},function(){return res});
}catch(e){return res}
}
if(typeof window.fetch==='function'){
var originalFetch=window.fetch;
window.fetch=function(input,init){
try{
var url=urlOf(input);
if(!url||!sameOrigin(url))return originalFetch.call(window,input,init);
var hasBody=requestHasBody(input,init);
var plain=hasBody?bodyBytes(init&&init.body):null;
if(hasBody&&!plain)return originalFetch.call(window,input,init);
var headers=headersOf(input,init);
if(!headers)return originalFetch.call(window,input,init);
headers.set('x-gt-webui',webuiId);
headers.set('x-gt-enc','1');
if(!hasBody){
var initOnly=copyInit(init);
initOnly.headers=headers;
return originalFetch.call(window,input,initOnly).then(decodeResponse);
}
return encryptBytes(plain).then(function(sealed){
var next=copyInit(init);
next.headers=headers;
next.body=sealed;
return originalFetch.call(window,input,next);
},function(){
return originalFetch.call(window,input,init);
}).then(decodeResponse);
}catch(e){
return originalFetch.call(window,input,init);
}
};
}
var NativeWS=window.WebSocket;
if(typeof NativeWS==='function'){
var nativeAdd=NativeWS.prototype.addEventListener;
var nativeRemove=NativeWS.prototype.removeEventListener;
function decorate(socket){
try{socket.binaryType='arraybuffer'}catch(e){}
var send=socket.send;
var sendQueue=Promise.resolve();
var recvQueue=Promise.resolve();
var listeners=[];
var onmessage=null;
socket.send=function(data){
try{
var type=-1,bytes=null;
if(typeof data==='string'){type=0;bytes=encoder.encode(data)}
else if(data instanceof ArrayBuffer){type=1;bytes=new Uint8Array(data)}
else if(data&&data.buffer instanceof ArrayBuffer){type=1;bytes=new Uint8Array(data.buffer,data.byteOffset||0,data.byteLength)}
if(type<0||!bytes){sendQueue=sendQueue.then(function(){try{send.call(socket,data)}catch(e){}});return}
sendQueue=sendQueue.then(function(){
return encryptBytes(bytes).then(function(sealed){
var out=new Uint8Array(1+sealed.byteLength);
out[0]=type;out.set(sealed,1);
try{send.call(socket,out.buffer)}catch(e){}
},function(){
try{send.call(socket,data)}catch(e){}
});
});
}catch(e){
try{send.call(socket,data)}catch(err){}
}
};
function deliver(type,bytes){
var payload=type===0?decoder.decode(bytes):bytes.buffer.slice(bytes.byteOffset,bytes.byteOffset+bytes.byteLength);
var event;
try{event=new MessageEvent('message',{data:payload})}catch(e){event={type:'message',data:payload}}
if(onmessage){try{onmessage.call(socket,event)}catch(e){}}
var copy=listeners.slice();
for(var i=0;i<copy.length;i++){
var entry=copy[i];
if(entry.once){
var index=listeners.indexOf(entry);
if(index>=0)listeners.splice(index,1);
}
try{entry.fn.call(socket,event)}catch(e){}
}
}
function receive(event){
try{
var data=event.data,pending;
if(data instanceof ArrayBuffer)pending=Promise.resolve(new Uint8Array(data));
else if(data&&data.buffer instanceof ArrayBuffer)pending=Promise.resolve(new Uint8Array(data.buffer,data.byteOffset||0,data.byteLength));
else if(data&&typeof data.arrayBuffer==='function')pending=data.arrayBuffer().then(function(buffer){return new Uint8Array(buffer)});
else return;
recvQueue=recvQueue.then(function(){
return pending.then(function(bytes){
if(!bytes||bytes.length<29)throw new Error('short');
var type=bytes[0];
if(type!==0&&type!==1)throw new Error('type');
return decryptBytes(bytes.subarray(1)).then(function(plain){deliver(type,plain)});
});
}).catch(function(){});
}catch(e){}
}
try{nativeAdd.call(socket,'message',receive)}catch(e){}
try{
Object.defineProperty(socket,'onmessage',{
configurable:true,
get:function(){return onmessage},
set:function(fn){onmessage=typeof fn==='function'?fn:null}
});
}catch(e){}
socket.addEventListener=function(type,fn,options){
if(type==='message'&&typeof fn==='function'){
listeners.push({fn:fn,once:!!(options&&options.once)});
return;
}
return nativeAdd.call(this,type,fn,options);
};
socket.removeEventListener=function(type,fn,options){
if(type==='message'){
for(var i=0;i<listeners.length;i++){
if(listeners[i].fn===fn){listeners.splice(i,1);break}
}
return;
}
return nativeRemove.call(this,type,fn,options);
};
}
function Wrapped(url,protocols){
var target=url;
try{
var parsed=new URL(String(url),location.href);
var pageHost=location.host||new URL(location.href).host;
if(parsed.host!==pageHost)return protocols===undefined?new NativeWS(target):new NativeWS(target,protocols);
parsed.searchParams.set('gt_webui',webuiId);
parsed.searchParams.set('gt_enc','1');
target=parsed.href;
}catch(e){}
var socket=protocols===undefined?new NativeWS(target):new NativeWS(target,protocols);
try{decorate(socket)}catch(e){}
return socket;
}
Wrapped.prototype=NativeWS.prototype;
try{
Wrapped.CONNECTING=NativeWS.CONNECTING;
Wrapped.OPEN=NativeWS.OPEN;
Wrapped.CLOSING=NativeWS.CLOSING;
Wrapped.CLOSED=NativeWS.CLOSED;
}catch(e){}
window.WebSocket=Wrapped;
}
}catch(e){}
})();`
