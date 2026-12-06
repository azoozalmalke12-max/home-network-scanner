(function(root){
"use strict";
const risks={23:["CRITICAL","Telnet: disable plaintext remote login where possible."],21:["HIGH","FTP: prefer encrypted file transfer."],3389:["HIGH","RDP: restrict remote access and use strong authentication."],5900:["HIGH","VNC: restrict remote access."],445:["MEDIUM","SMB: restrict file sharing and keep systems patched."],139:["MEDIUM","NetBIOS: disable legacy sharing if not needed."],1900:["MEDIUM","UPnP: review whether this service is necessary."],80:["LOW","HTTP: prefer HTTPS for sensitive information."],22:["LOW","SSH: use strong authentication and restrict access."]};
const sample=[
{ip:"192.0.2.1",mac:"02:00:00:00:00:01",hostname:"demo-router",vendor:"Demo router",ports:[{port:80,service:"http"},{port:443,service:"https"}]},
{ip:"192.0.2.10",mac:"02:00:00:00:00:10",hostname:"demo-laptop",vendor:"Demo computer",ports:[{port:22,service:"ssh"}]},
{ip:"192.0.2.20",mac:"02:00:00:00:00:20",hostname:"demo-phone",vendor:"Demo mobile",ports:[]}
];
const newcomer={ip:"192.0.2.30",mac:"02:00:00:00:00:30",hostname:"demo-iot",vendor:"Demo IoT",ports:[{port:23,service:"telnet"}]};
function normalize(input){
 if(!Array.isArray(input)||input.length>1000)throw Error("Expected a JSON array of up to 1,000 devices.");
 const macs=new Set();
 return input.map(d=>{
 if(!d||typeof d.ip!=="string"||!/^\d{1,3}(\.\d{1,3}){3}$/.test(d.ip)||d.ip.split(".").some(n=>Number(n)>255)||typeof d.mac!=="string"||!/^([0-9a-f]{2}:){5}[0-9a-f]{2}$/i.test(d.mac)||!Array.isArray(d.ports)||d.ports.length>65535)throw Error("Invalid device or ports in report.");
 const mac=d.mac.toLowerCase();if(macs.has(mac))throw Error("Duplicate MAC address.");macs.add(mac);
 const seen=new Set();const ports=d.ports.filter(p=>p&&(!p.state||p.state==="open")).map(p=>{if(!Number.isInteger(p.port)||p.port<1||p.port>65535||seen.has(p.port))throw Error("Invalid or duplicate port.");seen.add(p.port);return {port:p.port,service:String(p.service||"unknown").slice(0,80)};});
 return {ip:d.ip,mac,hostname:String(d.hostname||"Unknown").slice(0,160),vendor:String(d.vendor||"Unknown").slice(0,160),status:d.status==="NEW"?"NEW":d.status==="known"?"known":"unclassified",ports};
 });
}
function analyze(input,baseline=null){return normalize(input).map(d=>({...d,status:baseline===null?d.status:baseline.size===0||baseline.has(d.mac)?"known":"NEW",risks:d.ports.filter(p=>Object.hasOwn(risks,p.port)).map(p=>({port:p.port,severity:risks[p.port][0],reason:risks[p.port][1]}))}));}
function summarize(devices){return {total:devices.length,newCount:devices.filter(d=>d.status==="NEW").length,known:devices.filter(d=>d.status==="known").length,riskCount:devices.reduce((n,d)=>n+d.risks.length,0)}}
const api={sample,newcomer,analyze,summarize};if(typeof module!=="undefined"&&module.exports){module.exports=api;return}root.ScannerDemo=api;
})(globalThis);