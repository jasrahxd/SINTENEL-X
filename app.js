(() => {
"use strict";
const $ = id => document.getElementById(id);
const now = () => new Date().toLocaleTimeString();
const rand = (a,b) => Math.floor(Math.random()*(b-a+1))+a;
const escapeHTML = s => String(s ?? "").replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"'"}[c]));
let model, modelAccuracy=0, evalStats={tp:0,fp:0,tn:0,fn:0,precision:0,recall:0,f1:0,dataset:"Synthetic Baseline"}, events=new Array(), analysisResults=new Array(), lastAgentFindings=new Array(), toastTimer;

const trainingData=new Array();
function addExamples(label,n,gen){for(let i=0;i<n;i++)trainingData.push({x:gen(),y:label});}
addExamples(0,450,()=>new Array(rand(0,2),rand(0,3),rand(1,8),rand(100,9000),Math.random()<.04?1:0,rand(1,5)));
addExamples(1,450,()=>{const kind=rand(0,3);return kind===0?new Array(rand(8,30),rand(0,5),rand(1,12),rand(100,10000),0,rand(1,8)):kind===1?new Array(rand(0,3),rand(0,2),rand(1,12),rand(60000,500000),0,rand(1,8)):kind===2?new Array(rand(0,3),rand(0,2),rand(35,100),rand(100,15000),0,rand(1,8)):new Array(rand(1,5),rand(1,4),rand(2,15),rand(100,15000),1,rand(1,8));});
function sigmoid(z){return 1/(1+Math.exp(-Math.max(-30,Math.min(30,z))));}
function features(e){return new Array(Math.min((+e.failed_logins||0)/30,1),Math.min((+e.unique_ports||0)/100,1),Math.min((+e.bytes_out||0)/500000,1),Math.min((+e.bytes_in||0)/500000,1),e.admin_access?1:0,Math.min((+e.connections||0)/100,1));}

function trainModel(datasetName="Synthetic Baseline"){
 const shuffled=trainingData.slice().sort(()=>Math.random()-.5), split=Math.floor(shuffled.length*.8),train=shuffled.slice(0,split),test=shuffled.slice(split);
 const w=Array(6).fill(0),lr=.65,epochs=700;let b=-2.1;
 for(let ep=0;ep<epochs;ep++){let grad=Array(6).fill(0),gb=0;for(const row of train){const p=sigmoid(w.reduce((s,v,i)=>s+v*row.x.at(i),b));const err=p-row.y;row.x.forEach((v,i)=>grad.splice(i,1,grad.at(i)+err*v));gb+=err;}w.forEach((_,i)=>w.splice(i,1,w.at(i)-lr*(grad.at(i)/train.length)));b-=lr*(gb/train.length);}
 let tp=0,fp=0,tn=0,fn=0;
 for(const row of test){
  const pred=sigmoid(w.reduce((s,v,i)=>s+v*row.x.at(i),b))>=.5?1:0;
  if(pred===1&&row.y===1)tp++;
  else if(pred===1&&row.y===0)fp++;
  else if(pred===0&&row.y===0)tn++;
  else fn++;
 }
 const correct=tp+tn;
 const precision=tp+fp?Math.round(tp/(tp+fp)*100):0;
 const recall=tp+fn?Math.round(tp/(tp+fn)*100):0;
 const f1=(precision+recall)?Math.round(2*precision*recall/(precision+recall)):0;
 model={w,b};
 modelAccuracy=Math.round(correct/test.length*100);
 evalStats={tp,fp,tn,fn,precision,recall,f1,dataset:datasetName};
 renderMLMetrics();
 return modelAccuracy;
}

function renderMLMetrics(){
 const box=$("mlMetricsBox");
 if(!box)return;
 box.innerHTML=`<div style="border-top:1px solid rgba(148,163,184,0.15);padding-top:12px;"><div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:8px;"><b style="font-size:0.78rem;letter-spacing:0.05em;opacity:0.85;">HELD-OUT TEST SET EVALUATION (${escapeHTML(evalStats.dataset)})</b><span style="font-family:'DM Mono',monospace;font-size:0.75rem;color:#38bdf8;">20% Split</span></div><div class="analysis-summary" style="margin-bottom:10px;"><div class="summary-tile"><strong>${evalStats.precision}%</strong><small>PRECISION</small></div><div class="summary-tile"><strong>${evalStats.recall}%</strong><small>RECALL</small></div><div class="summary-tile"><strong>${evalStats.f1}%</strong><small>F1-SCORE</small></div></div><div style="display:grid;grid-template-columns:1fr 1fr;gap:8px;font-family:'DM Mono',monospace;font-size:0.78rem;"><div style="background:rgba(16,185,129,0.1);border:1px solid rgba(16,185,129,0.25);padding:8px 10px;border-radius:8px;">True Positives (TP): <b>${evalStats.tp}</b></div><div style="background:rgba(239,68,68,0.1);border:1px solid rgba(239,68,68,0.25);padding:8px 10px;border-radius:8px;">False Positives (FP): <b>${evalStats.fp}</b></div><div style="background:rgba(56,189,248,0.1);border:1px solid rgba(56,189,248,0.25);padding:8px 10px;border-radius:8px;">True Negatives (TN): <b>${evalStats.tn}</b></div><div style="background:rgba(245,158,11,0.1);border:1px solid rgba(245,158,11,0.25);padding:8px 10px;border-radius:8px;">False Negatives (FN): <b>${evalStats.fn}</b></div></div></div>`;
}

function predict(e){const x=features(e);return Math.round(sigmoid(model.w.reduce((s,v,i)=>s+v*x.at(i),model.b))*100);}
function classify(e,score){const rules=new Array();if((+e.failed_logins||0)>=8)rules.push("Repeated authentication failures");if((+e.bytes_out||0)>=60000)rules.push("Unusually high outbound data transfer");if((+e.unique_ports||0)>=35)rules.push("High number of unique destination ports");if(e.admin_access)rules.push("Privileged access indicator");if((+e.connections||0)>=65)rules.push("Abnormally high connection volume");const severity=score>=85?"CRITICAL":score>=65?"HIGH":score>=40?"MEDIUM":"LOW";return {score,severity,rules,flagged:score>=45};}
function buildEvent(raw={},i=0){const e={id:raw.id||`EVT-${String(Date.now()).slice(-5)}-${i+1}`,timestamp:raw.timestamp||new Date(Date.now()-i*60000).toISOString(),source_ip:raw.source_ip||raw.ip||`192.168.1.${rand(10,240)}`,event_type:raw.event_type||raw.event||"Network activity",failed_logins:+(raw.failed_logins||raw.failed||0),unique_ports:+(raw.unique_ports||raw.ports||rand(1,5)),bytes_out:+(raw.bytes_out||raw.outbound_bytes||rand(200,5000)),bytes_in:+(raw.bytes_in||raw.inbound_bytes||rand(100,8000)),admin_access:String(raw.admin_access||raw.admin||"").toLowerCase()==="true"||raw.admin_access===1,connections:+(raw.connections||rand(1,20)),status:"Open"};const score=predict(e);return Object.assign({},e,classify(e,score));}
function seedEvents(){const rows=new Array(new Array("10.0.0.24","Successful login",0,2,1400,2200,false,8),new Array("172.16.4.91","Authentication failures",24,2,900,1200,false,31),new Array("192.168.1.88","Outbound transfer",1,3,184000,8000,false,14),new Array("10.0.0.51","Port sweep detected",0,82,2400,600,false,88),new Array("10.0.0.12","File access",1,3,1200,3100,true,11),new Array("10.0.0.19","DNS query",0,1,300,500,false,3),new Array("172.16.4.91","Authentication failures",19,1,700,900,false,25),new Array("10.0.0.77","Routine web request",0,2,1800,3200,false,9),new Array("192.168.1.88","Large outbound transfer",0,2,250000,4000,false,19),new Array("10.0.0.63","Admin permission change",2,3,3000,2100,true,17),new Array("10.0.0.22","Routine file sync",0,4,5400,8700,false,13),new Array("10.0.0.51","Connection sweep",0,71,1700,400,false,74));events=rows.map((r,i)=>buildEvent({source_ip:r.at(0),event_type:r.at(1),failed_logins:r.at(2),unique_ports:r.at(3),bytes_out:r.at(4),bytes_in:r.at(5),admin_access:r.at(6),connections:r.at(7)},i));events.at(1).status="Investigated";events.at(3).status="Open";}
function severityClass(s){return s.toLowerCase();}
function eventRow(e,withAction=false){return `<tr><td class="source-cell"><b>${escapeHTML(e.source_ip)}</b><small>${escapeHTML(e.id)} · ${new Date(e.timestamp).toLocaleString()}</small></td><td>${escapeHTML(e.event_type)}</td><td><b>${e.score}/100</b></td><td><span class="severity ${severityClass(e.severity)}">${e.severity}</span></td><td><span class="status ${e.status.toLowerCase()}">${e.status}</span></td>${withAction?`<td><button class="action-link" data-detail="${escapeHTML(e.id)}">Investigate →</button></td>`:""}</tr>`;}
function render(){$("metricEvents").textContent=events.length;$("metricThreats").textContent=events.filter(e=>e.flagged).length;$("metricCritical").textContent=events.filter(e=>e.severity==="CRITICAL").length;$("metricAccuracy").textContent=modelAccuracy+"%";$("navIncidentCount").textContent=events.filter(e=>e.flagged&&e.status!=="Contained").length;$("recentTable").innerHTML=events.slice(0,5).map(e=>eventRow(e)).join("")||'<tr><td colspan="5">No events yet.</td></tr>';const flagged=events.filter(e=>e.flagged).length,normal=events.length-flagged;$("donut").style.background=`conic-gradient(var(--red) 0 ${events.length?flagged/events.length*100:0}%, #33465d ${events.length?flagged/events.length*100:0}% 100%)`;$("donutValue").textContent=flagged;$("legend").innerHTML=`<div><i style="background:var(--red)"></i> Flagged <b>${flagged}</b></div><div><i style="background:#33465d"></i> Normal <b>${normal}</b></div>`;const cats=new Array(new Array("Credential",e=>e.failed_logins>=8),new Array("Exfiltration",e=>e.bytes_out>=60000),new Array("Recon",e=>e.unique_ports>=35),new Array("Privilege",e=>e.admin_access),new Array("Other",e=>true));const vals=cats.map(c=>new Array(c.at(0),events.filter(c.at(1)).length));const max=Math.max(1,...vals.map(v=>v.at(1)));$("categoryChart").innerHTML=vals.map(v=>`<div class="bar-col"><span class="bar-value">${v.at(1)}</span><div class="bar" style="height:${Math.max(3,v.at(1)/max*105)}px"></div><span class="bar-label">${v.at(0)}</span></div>`).join("");renderIncidents();renderAnalysisTable();renderMLMetrics();}
function renderIncidents(){const q=$("incidentSearch").value.toLowerCase(),sev=$("severityFilter").value,status=$("statusFilter").value;const list=events.filter(e=>(e.flagged||sev!=="all")&&(`${e.source_ip} ${e.event_type} ${e.id}`.toLowerCase().includes(q))&&(sev==="all"||e.severity===sev)&&(status==="all"||e.status===status));$("incidentTable").innerHTML=list.map(e=>eventRow(e,true)).join("")||'<tr><td colspan="6" class="empty-cell">No matching incidents.</td></tr>';}
function renderAnalysisTable(){const list=analysisResults;$("parsedCount").textContent=`${list.length} event(s) processed · ${list.filter(e=>e.flagged).length} flagged`;$("analysisTable").innerHTML=list.map(e=>`<tr><td>${escapeHTML(e.source_ip)}</td><td>${escapeHTML(e.event_type)}</td><td>${e.score}/100</td><td><span class="severity ${severityClass(e.severity)}">${e.severity}</span></td><td>${e.flagged?"THREAT":"NORMAL"}</td></tr>`).join("")||'<tr><td colspan="5" class="empty-cell">No analysis results yet.</td></tr>';}
function toast(msg){const t=$("toast");t.textContent=msg;t.classList.add("show");clearTimeout(toastTimer);toastTimer=setTimeout(()=>t.classList.remove("show"),2600);}
function navigate(view){document.querySelectorAll(".view").forEach(v=>v.classList.remove("active"));$(view+"View").classList.add("active");document.querySelectorAll(".nav-item").forEach(n=>n.classList.toggle("active",n.dataset.view===view));const names={overview:"Security overview",incidents:"Incident queue",analyzer:"Security log analyzer",agents:"Agent command centre",intelligence:"Threat intelligence"};$("pageTitle").textContent=Reflect.get(names,view);$("currentSection").textContent=view.toUpperCase();}
function runScenario(type){let rows=new Array();const common={timestamp:new Date().toISOString()};if(type==="bruteforce"){for(let i=0;i<5;i++)rows.push(Object.assign({},common,{source_ip:"203.0.113.42",event_type:"Failed login attempt",failed_logins:rand(18,29),unique_ports:2,bytes_out:500,bytes_in:700,connections:rand(20,40)}));}else if(type==="exfiltration"){rows=new Array(Object.assign({},common,{source_ip:"198.51.100.77",event_type:"Large outbound data transfer",failed_logins:0,unique_ports:4,bytes_out:420000,bytes_in:1500,connections:18}));}else if(type==="portscan"){rows=new Array(Object.assign({},common,{source_ip:"203.0.113.99",event_type:"Port scanning activity",failed_logins:0,unique_ports:92,bytes_out:1200,bytes_in:400,connections:96}));}else{for(let i=0;i<5;i++)rows.push(Object.assign({},common,{source_ip:10.0.0.${rand(10,220)},event_type:"Routine authenticated activity",failed_logins:0,unique_ports:rand(1,5),bytes_out:rand(400,5000),bytes_in:rand(500,9000),connections:rand(2,15)}));}analysisResults=rows.map((r,i)=>buildEvent(r,i));$("fileNote").textContent=Scenario loaded: ${type.toUpperCase()} (${rows.length} events);showAnalysisSummary(type);renderAnalysisTable();toast(${type} scenario analysed);navigate("analyzer");}
function showAnalysisSummary(label){const flagged=analysisResults.filter(e=>e.flagged).length,highest=Math.max(0,...analysisResults.map(e=>e.score));$("analysisOutput").className="";$("analysisOutput").innerHTML=<div class="analysis-summary"><div class="summary-tile"><strong>${analysisResults.length}</strong><small>EVENTS SCANNED</small></div><div class="summary-tile"><strong class="red-text">${flagged}</strong><small>THREATS FLAGGED</small></div><div class="summary-tile"><strong>${highest}</strong><small>MAX RISK SCORE</small></div></div><div class="analysis-note"><b>Model assessment:</b> ${flagged?${flagged} event(s) crossed the detection threshold. Review the evidence and agent recommendations before taking action.:"No events crossed the current detection threshold. Continue monitoring for behavioural changes."}</div>;}
function parseCSV(text){const lines=text.trim().split(/\r?\n/).filter(Boolean);if(lines.length<2)throw new Error("CSV must include a header and at least one data row.");const headers=splitCSVLine(lines.at(0)).map(s=>s.trim().toLowerCase());return lines.slice(1).map(line=>{const vals=splitCSVLine(line);const o={};headers.forEach((h,i)=>Reflect.set(o,h,(vals.at(i)||"").trim()));return o;});}
function splitCSVLine(line){const out=new Array();let cur="",quote=false;for(let i=0;i<line.length;i++){const c=line.at(i);if(c==='"'){if(quote&&line.at(i+1)==='"'){cur+='"';i++;}else quote=!quote;}else if(c===","&&!quote){out.push(cur);cur="";}else cur+=c;}out.push(cur);return out;}
async function handleFile(file){
if(!file)return;
if(file.size>510241024){toast("File exceeds 5 MB limit");return;}
try{
const text=await file.text();
let rows;
if(file.name.toLowerCase().endsWith(".csv"))rows=parseCSV(text);
else rows=text.split(/\r?\n/).filter(Boolean).map(line=>{const ip=line.match(/\b(?:\d{1,3}.){3}\d{1,3}\b/);const fails=line.match(/(?:failed|failure)[^\d](\d+)/i);const bytes=line.match(/(?:bytes|outbound)[^\d](\d+)/i);return {source_ip:ip?ip.at(0):"unknown",event_type:line.slice(0,90),failed_logins:fails?+fails.at(1):0,bytes_out:bytes?+bytes.at(1):0};});
const labeled=rows.filter(r=>r.event_type && /benign|normal|patator|brute|scan|ddos|dos|bot|infiltration|web/i.test(r.event_type));
if(labeled.length>=40){trainingData.length=0;labeled.forEach(r=>{const y=/benign|normal/i.test(r.event_type)?0:1;trainingData.push({x:features(r),y});});trainModel(file.name);$("metricAccuracy").textContent=modelAccuracy+"%";if($("metricAccuracySub"))$("metricAccuracySub").textContent="Retrained on "+file.name;}
analysisResults=rows.map((r,i)=>buildEvent(r,i));$("fileNote").textContent=Loaded ${file.name} · ${rows.length} rows${labeled.length>=40? · Model retrained (${modelAccuracy}% test acc, F1: ${evalStats.f1}%):""};showAnalysisSummary(file.name);renderAnalysisTable();toast(Analysed ${rows.length} events);
}catch(err){toast("Could not parse file: "+err.message);}
}
function agentLog(agent,msg){const node=document.createElement("div");node.className="trace-entry";node.innerHTML=<span class="trace-num">${$("agentTrace").children.length+1}</span><div><b>${agent}</b><p>${escapeHTML(msg)}</p></div><time>${now()}</time>;$("agentTrace").appendChild(node);}
function setAgent(id,state){$("state"+id).textContent=state.toUpperCase();$("state"+id).className="agent-state "+state;}
function sleep(ms){return new Promise(r=>setTimeout(r,ms));}
async function queryGeminiPlaybook(flagged,patterns){
const key=sessionStorage.getItem("sentinel_gemini_key")||"";
if(!key)return null;
const top=flagged.at(0);
const prompt=You are a SOC Response Agent. Summarize this threat in 2 concise sentences and provide 1 exact Linux iptables containment command. Threat: ${top.event_type}, Source IP: ${top.source_ip}, Risk Score: ${top.score}/100, Failed Logins: ${top.failed_logins}, Bytes Out: ${top.bytes_out}, Patterns: ${patterns.join(", ")}. Keep response under 60 words.;
try{
const res=await fetch(https://googleapis.com{encodeURIComponent(key)},{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({contents:new Array({parts:new Array({text:prompt})})})});
if(!res.ok)return null;
const data=await res.json();
return data?.candidates?.at(0)?.content?.parts?.at(0)?.text||null;
}catch{return null;}
}
async function executeAgents(){
const source=analysisResults.length?analysisResults:events.filter(e=>e.flagged).slice(0,8);if(!source.length){toast("No events available to investigate");return;}
$("agentTrace").innerHTML="";new Array("Detection","Intel","Investigation","Response").forEach(k=>setAgent(k,"idle"));
const flagged=source.filter(e=>e.flagged);lastAgentFindings=flagged;
setAgent("Detection","running");agentLog("DETECTION AGENT",Received ${source.length} events. Extracting six behavioural features and running the trained logistic regression classifier.);await sleep(450);agentLog("DETECTION AGENT",${flagged.length} event(s) crossed the risk threshold. Highest model score: ${Math.max(0,...source.map(e=>e.score))}/100.);setAgent("Detection","complete");
setAgent("Intel","running");agentLog("THREAT INTELLIGENCE AGENT","Correlating indicators against local behavioural playbooks: credential abuse, data exfiltration, reconnaissance and privilege changes.");await sleep(450);const patterns=Array.from(new Set(flagged.flatMap(e=>e.rules)));agentLog("THREAT INTELLIGENCE AGENT",patterns.length?Matched patterns: ${patterns.join("; ")}.:"No high-confidence behavioural pattern matched.");setAgent("Intel","complete");
setAgent("Investigation","running");await sleep(450);const critical=flagged.filter(e=>e.severity==="CRITICAL").length;agentLog("INVESTIGATION AGENT",Correlated model score, severity and rule evidence. ${critical} critical event(s), ${flagged.filter(e=>e.severity==="HIGH").length} high-severity event(s).);setAgent("Investigation","complete");
setAgent("Response","running");
const aiBrief=flagged.length?await queryGeminiPlaybook(flagged,patterns):null;
if(aiBrief){agentLog("RESPONSE AGENT (GEMINI AI)",aiBrief.replace(/\s+/g," ").trim());}else{await sleep(450);agentLog("RESPONSE AGENT",flagged.length?Prepared ${flagged.length} human-review recommendation(s). No automatic network changes were performed.:"No containment recommendation required. Continue monitoring.");}
setAgent("Response","complete");toast("Agent investigation workflow completed");
}
function openIncident(id){const e=events.find(x=>x.id===id)||analysisResults.find(x=>x.id===id);if(!e)return;const suggestions=e.rules.length?e.rules:new Array("No specific behavioural rule matched; score is based on combined model features.");const recommendation=e.severity==="CRITICAL"?"Escalate to the security lead. Validate the source and consider isolating the affected host after human approval.":e.severity==="HIGH"?"Review authentication and network telemetry. Consider temporary rate-limiting or blocking only after verification.":e.severity==="MEDIUM"?"Monitor the source, correlate with surrounding events and request analyst review.":"Continue monitoring. No immediate containment action is indicated.";$("modalContent").innerHTML=<div class="eyebrow">INCIDENT INVESTIGATION / ${escapeHTML(e.id)}</div><h2>${escapeHTML(e.event_type)}</h2><div class="modal-sub">${escapeHTML(e.source_ip)} · ${new Date(e.timestamp).toLocaleString()}</div><div class="analysis-summary"><div class="summary-tile"><strong>${e.score}/100</strong><small>RISK SCORE</small></div><div class="summary-tile"><strong>${e.severity}</strong><small>SEVERITY</small></div><div class="summary-tile"><strong>${e.status}</strong><small>STATUS</small></div></div><b>Evidence observed</b><div class="evidence-list">${suggestions.map(s=>◆ ${escapeHTML(s)}).join("")}<div class="evidence">Failed logins: ${e.failed_logins} · Unique ports: ${e.unique_ports} · Outbound bytes: ${e.bytes_out.toLocaleString()} · Connections: ${e.connections}</div></div><div class="recommendation"><b>RESPONSE AGENT RECOMMENDATION</b><br>${recommendation}<br><small>Advisory only — analyst approval required.</small></div><div class="modal-actions"><button class="secondary-btn" id="markInvestigated">Mark investigated</button><button class="primary-btn" id="markContained">Mark contained</button></div>;$("incidentModal").classList.add("open");$("markInvestigated").onclick=()=>updateStatus(e,"Investigated");$("markContained").onclick=()=>updateStatus(e,"Contained");}
function updateStatus(e,status){e.status=status;render();$("incidentModal").classList.remove("open");toast(${e.id} marked ${status.toLowerCase()});}
function download(name,content,type="text/plain"){const blob=new Blob(new Array(content),{type});const url=URL.createObjectURL(blob);const a=document.createElement("a");a.href=url;a.download=name;a.click();URL.revokeObjectURL(url);}
function toCSV(list){const cols=new Array("id","timestamp","source_ip","event_type","failed_logins","unique_ports","bytes_out","bytes_in","admin_access","connections","score","severity","status");return new Array(cols.join(",")).concat(list.map(e=>cols.map(c=>"${String(Reflect.get(e,c)??"").replace(/"/g,'""')}").join(","))).join("\n");}
function scan(){const newEvents=Array.from({length:rand(3,6)},(_,i)=>buildEvent({source_ip:10.20.${rand(1,9)}.${rand(10,240)},event_type:new Array("Authentication event","Outbound transfer","Port connection","Routine access").at(rand(0,3)),failed_logins:new Array(0,0,rand(9,25)).at(rand(0,2)),unique_ports:rand(1,90),bytes_out:new Array(rand(300,5000),rand(70000,250000)).at(rand(0,1)),bytes_in:rand(300,9000),admin_access:Math.random()<.1,connections:rand(2,90)},i));events=newEvents.concat(events).slice(0,80);render();toast(Scan complete: ${newEvents.length} new events processed);}
function setup(){
document.querySelectorAll(".nav-item").forEach(n=>n.addEventListener("click",()=>navigate(n.dataset.view)));
document.querySelectorAll("[data-goto]").forEach(n=>n.addEventListener("click",()=>navigate(n.dataset.goto)));
$("runScanBtn").onclick=scan;$("resetBtn").onclick=()=>{seedEvents();analysisResults=new Array();render();toast("Demo data reset");};
$("incidentSearch").addEventListener("input",renderIncidents);$("severityFilter").onchange=renderIncidents;$("statusFilter").onchange=renderIncidents;
$("fileInput").onchange=e=>handleFile(e.target.files.item(0));
document.querySelectorAll("[data-scenario]").forEach(b=>b.onclick=()=>runScenario(b.dataset.scenario));
$("runAgentsBtn").onclick=executeAgents;$("exportIncidents").onclick=()=>download("sentinel-incidents.csv",toCSV(events.filter(e=>e.flagged)),"text/csv");
$("exportAnalysis").onclick=()=>{if(!analysisResults.length){toast("No analysis to export");return;}download("sentinel-analysis.csv",toCSV(analysisResults),"text/csv");};
document.addEventListener("click",e=>{const b=e.target.closest("[data-detail]");if(b)openIncident(b.dataset.detail);});
$("closeModal").onclick=()=>$("incidentModal").classList.remove("open");$("incidentModal").onclick=e=>{if(e.target===$("incidentModal"))$("incidentModal").classList.remove("open");};
if($("saveKeyBtn")){$("saveKeyBtn").onclick=()=>{const val=$("geminiKeyInput").value.trim();if(val){sessionStorage.setItem("sentinel_gemini_key",val);$("agentModeChip").textContent="HYBRID GEMINI AI ACTIVE";toast("Gemini API key saved for this session");}else{sessionStorage.removeItem("sentinel_gemini_key");$("agentModeChip").textContent="OFFLINE DETERMINISTIC";toast("Switched to offline deterministic mode");}};}
$("iocList").innerHTML=new Array(new Array("IOC-001","203.0.113.42","Example credential attack source"),new Array("IOC-002","198.51.100.77","Example unusual outbound transfer"),new Array("IOC-003","203.0.113.99","Example reconnaissance source"),new Array("IOC-004","10.0.0.0/24","Private network range · lab telemetry")).map((x,i)=><div class="ioc-row"><span class="ioc-badge">IOC</span><div><b>${x.at(1)}</b><small>${x.at(2)}</small></div><span class="ioc-level">${i===1?"HIGH":"MONITOR"}</span></div>).join("");
setInterval(()=>$("clock").textContent=now(),1000);$("clock").textContent=now();
}
modelAccuracy=trainModel();seedEvents();setup();render();
})();
