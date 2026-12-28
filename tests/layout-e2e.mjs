import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { transformSync as esbuildTransformSync } from "esbuild";

import { APP_SCOPE_DATA_SOURCES } from "../src/domain/effective-access-explorer.mjs";
import { MANUAL_SCREENSHOT_MARKERS, locateApplicationRuntime, minifyApplicationRuntime } from "../scripts/build.mjs";

const here=path.dirname(fileURLToPath(import.meta.url));
const projectRoot=path.resolve(here,"..");
const artifactRoot=process.env.DEFENDER_ARTIFACT_ROOT
  ? path.resolve(process.env.DEFENDER_ARTIFACT_ROOT)
  : projectRoot;
const htmlPath=path.resolve(artifactRoot,"index.html");
const artifactHtml=fs.readFileSync(htmlPath,"utf8");
const offlineArtifactHtml=fs.readFileSync(path.resolve(artifactRoot,"dist","defender-xdr-rbac-studio.html"),"utf8");
const presentationTemplate=fs.readFileSync(path.resolve(projectRoot,"src","presentation","index.template.html"),"utf8");
const buildSource=fs.readFileSync(path.resolve(projectRoot,"scripts","build.mjs"),"utf8");
const manualGuideSource=fs.readFileSync(path.resolve(projectRoot,"src","application","manual-guide.mjs"),"utf8");
const contextualHelpSource=fs.readFileSync(path.resolve(projectRoot,"src","application","contextual-help.mjs"),"utf8");

function presentationStylesheet(document,label){
  const opening="  <style>",closing="  </style>",headEnd=document.indexOf("</head>");
  const start=document.indexOf(opening),end=document.indexOf(closing,start+opening.length);
  assert.ok(headEnd>=0&&start>=0&&end>start&&end<headEnd,`${label} must contain one top-level presentation stylesheet`);
  assert.equal(document.indexOf(opening,end+closing.length),-1,`${label} must not contain a second presentation stylesheet`);
  return {start:start+opening.length,end,source:document.slice(start+opening.length,end)};
}

const templateStylesheet=presentationStylesheet(presentationTemplate,"presentation template");
const hostedStylesheet=presentationStylesheet(artifactHtml,"hosted artifact");
const offlineStylesheet=presentationStylesheet(offlineArtifactHtml,"offline artifact");
const expectedMinifiedStylesheet=esbuildTransformSync(templateStylesheet.source,{
  loader:"css",minifyWhitespace:true,legalComments:"none",charset:"utf8",logLevel:"silent"
}).code.trim();
assert.equal(hostedStylesheet.source,expectedMinifiedStylesheet,"hosted artifact stylesheet must equal the deterministic minified template stylesheet");
assert.equal(offlineStylesheet.source,expectedMinifiedStylesheet,"offline artifact stylesheet must equal the deterministic minified template stylesheet");

// The application runtime ships minified. The build minifies the template
// script while it still carries the manual screenshot markers and substitutes
// the WebP data URLs afterwards; this contract replays exactly that order and
// demands byte equality in both release artifacts.
const templateRuntime=locateApplicationRuntime(presentationTemplate,"presentation template");
const hostedRuntime=locateApplicationRuntime(artifactHtml,"hosted artifact");
const offlineRuntime=locateApplicationRuntime(offlineArtifactHtml,"offline artifact");
assert.ok(hostedRuntime.start>hostedStylesheet.end,"the application runtime must follow the presentation stylesheet");
const manualScreenshotDataUrls=Object.fromEntries(Object.entries(MANUAL_SCREENSHOT_MARKERS).map(([marker,fileName])=>{
  const image=fs.readFileSync(path.resolve(projectRoot,"src","presentation","manual-screenshots",fileName));
  return [marker,`data:image/webp;base64,${image.toString("base64")}`];
}));
const substituteManualScreenshots=script=>Object.entries(manualScreenshotDataUrls).reduce((text,[marker,dataUrl])=>{
  assert.equal(text.split(marker).length-1,1,`the application runtime must reference the manual screenshot marker ${marker} exactly once`);
  return text.split(marker).join(dataUrl);
},script);
const minifiedTemplateRuntime=await minifyApplicationRuntime(templateRuntime.source);
const expectedMinifiedRuntime=substituteManualScreenshots(minifiedTemplateRuntime);
assert.equal(hostedRuntime.source,expectedMinifiedRuntime,"hosted artifact application runtime must equal the deterministic minified template runtime");
assert.equal(offlineRuntime.source,expectedMinifiedRuntime,"offline artifact application runtime must equal the deterministic minified template runtime");
// Compared before the screenshots are embedded: the images are data, not code.
assert.ok(Buffer.byteLength(minifiedTemplateRuntime,"utf8")<Buffer.byteLength(templateRuntime.source,"utf8"),"the shipped application runtime must be smaller than its readable source");
const readableRuntime=substituteManualScreenshots(templateRuntime.source);

// CSS layout and script contracts stay readable against the template source.
// Exact equality above proves that the hosted/offline release artifacts
// contain the deterministic minified forms; all markup assertions still
// inspect the generated artifact around them.
const html=`${artifactHtml.slice(0,hostedStylesheet.start)}${templateStylesheet.source}${artifactHtml.slice(hostedStylesheet.end,hostedRuntime.start)}${readableRuntime}${artifactHtml.slice(hostedRuntime.end)}`;
const offlineHtml=`${offlineArtifactHtml.slice(0,offlineRuntime.start)}${readableRuntime}${offlineArtifactHtml.slice(offlineRuntime.end)}`;
// Guard rail against accidental bloat in the portable single file, not a
// product promise. Raised from 2,000,000 to 2,100,000 on 2026-07-25 for the
// snapshot to project mapper and restored to 2,000,000 on 2026-09-11 once the
// application runtime shipped minified. Raised to 2,800,000 on 2026-12-06
// because the four manual screenshots are now captured at double pixel density
// (2560 x 1440) so they stay sharp on high-resolution displays; every later
// increase needs the same explicit justification.
assert.ok(Buffer.byteLength(artifactHtml,"utf8")<2_800_000,"the hosted single-file artifact must remain below 2,800,000 bytes");
assert.match(html,/connect-src 'self'/,"hosted build must allow only its own read-only BFF origin");
assert.doesNotMatch(html,/connect-src 'none'/,"hosted build must not retain the intersecting offline network ban");
assert.match(offlineHtml,/connect-src 'none'/,"offline build must remain a hard no-network artifact");
assert.doesNotMatch(offlineHtml,/connect-src 'self'/,"offline build must not gain same-origin network capability");
const manualImagePayloads=[...html.matchAll(/(?:overview|access|matrix|io):"data:image\/webp;base64,([A-Za-z0-9+/=]+)"/gu)].map(match=>match[1]);
assert.equal(manualImagePayloads.length,4,"the manual must embed all four product views as WebP data URLs");
const offlineManualImagePayloads=[...offlineHtml.matchAll(/(?:overview|access|matrix|io):"data:image\/webp;base64,([A-Za-z0-9+/=]+)"/gu)].map(match=>match[1]);
assert.equal(offlineManualImagePayloads.length,4,"the offline artifact must embed all four manual product views as WebP data URLs");
for(let index=0;index<manualImagePayloads.length;index+=1)assert.equal(offlineManualImagePayloads[index],manualImagePayloads[index],"manual image "+(index+1)+" must be identical in hosted and offline artifacts");
for(const [index,payload] of manualImagePayloads.entries()){
  const image=Buffer.from(payload,"base64");
  assert.ok(image.length>=20*1024,`manual image ${index+1} must contain a substantial product view`);
  assert.equal(image.subarray(0,4).toString("ascii"),"RIFF",`manual image ${index+1} must contain a RIFF container`);
  assert.equal(image.subarray(8,12).toString("ascii"),"WEBP",`manual image ${index+1} must contain real WebP data`);
  assert.doesNotMatch(image.toString("utf8"),/Manual view is generated during the build/u,`manual image ${index+1} must not be a generated placeholder`);
}
assert.ok(manualImagePayloads.reduce((sum,payload)=>sum+Buffer.from(payload,"base64").length,0)<=1536*1024,"high-resolution manual WebP images must stay within the 1.5 MiB aggregate budget");
assert.doesNotMatch(html,/Manual view is generated during the build/u,"generated application must not contain manual placeholders");
assert.doesNotMatch(buildSource,/Manual view is generated during the build/u,"the build must fail instead of carrying a manual placeholder fallback");
assert.match(buildSource,/Required manual screenshot is missing:/u,"the build needs an explicit missing-manual-image failure");
assert.match(html,/const MANUAL_SCREENSHOT_SOURCES=Object\.freeze\(\{[\s\S]*?overview:"data:image\/webp;base64,[A-Za-z0-9+/=]+"[\s\S]*?access:"data:image\/webp;base64,[A-Za-z0-9+/=]+"[\s\S]*?matrix:"data:image\/webp;base64,[A-Za-z0-9+/=]+"[\s\S]*?io:"data:image\/webp;base64,[A-Za-z0-9+/=]+"[\s\S]*?\}\);/,"the manual must expose exactly the four validated screenshot sources through its data-driven source map");
assert.match(html,/const screenshot=screenshotSource\?`<figure class="manual-shot"><img src="\$\{screenshotSource\}" alt="\$\{esc\(section\.screenshotAlt\)\}" width="1280" height="720"/,"manual chapters must render validated WebP sources with descriptive alternative text and intrinsic dimensions");
assert.equal([...html.matchAll(/^\s+\* [a-z][A-Za-z.]+ · https:\/\/learn\.microsoft\.com\/en-us\/defender-xdr\/custom-permissions-details$/gmu)].length,35,"all 35 permission entries need a traceable Microsoft Learn source comment");
assert.equal([...html.matchAll(/^\s+\* (?:endpoint|vulnerability|office|identity|cloudApps|cloud|exposure|threatIntelligence|sentinel) · https:\/\/learn\.microsoft\.com\/en-us\/defender-xdr\/manage-rbac$/gmu)].length,9,"all nine workload entries need a traceable Microsoft Learn source comment");
assert.doesNotMatch(html,/id:"ai\.(?:scan\.run|results\.upload|results)"[^\n]*preview:true/u,"AI code scanning permissions must not carry an undocumented preview flag");
assert.match(html,/id:"cloudApps"[^\n]*activation:"preview"[^\n]*current Microsoft Learn support matrix still explicitly marks[^\n]*preview/u,"MDCA must follow the current support matrix while documenting the release-note discrepancy");
assert.match(html,/const PERMISSION_CATALOG_DATE = "2026-12-27";/u,"the audited catalog date must match the documented source review");
assert.match(html,/Permission catalog from Microsoft Learn, as of \$\{formatCatalogDate\(PERMISSION_CATALOG_DATE\)\}/u,"the hint must name the date of the built-in catalog, not the one an older project was created with");
assert.match(html,/"entra-security-operator":\{[\s\S]*?"auth\.core":grantLevels\(\["endpoint","vulnerability","identity"\],"read-manage"\),\s+"auth\.detection":grantLevels\(\["endpoint","vulnerability","identity"\],"manage"\)/u,"Microsoft excludes Defender for Office 365 from the security settings of the Security Operator");
for(const permissionId of ["sec.automation.rules","sec.playbooks","sec.integrations","sec.actions.query","sec.actions.soft","sec.actions.hard","sec.approve.soft","sec.approve.hard"]){
  assert.match(html,new RegExp(`\\{ id:"${permissionId.replaceAll(".","\\.")}", group:"Security operations", subgroup:"Security data"`,"u"),`automation and action permission missing from the catalog: ${permissionId}`);
}
assert.match(html,/id:"threatIntelligence", name:"Microsoft Threat Intelligence"[^\n]*activation:"unknown"/u,"Microsoft Threat Intelligence must be cataloged without an invented activation state");
assert.match(html,/id:"entra-soc-identity-responder", displayName:"Entra SOC Identity Responder", templateId:"58f930cc-fcf4-4152-852c-1d7dbf502139"/u,"the Entra SOC Identity Responder mapping must carry the documented template ID");
assert.match(html,/globalThis\.DefenderRbacRuntime\.mapAssignmentAppScopes\(rawAppScopeIds,appScopeResolver,allDataSourceIds\)/u,"import and access view must resolve application scopes with the same module");
assert.deepEqual(APP_SCOPE_DATA_SOURCES,{Mde:["endpoint","vulnerability"],Mdo:["office"],Mdi:["identity"],Mda:["cloudApps"],Mdc:["cloud"],SecureScoreExternal:["exposure"]},"no application scope token may be invented for data sources without tenant evidence");
// Facts in the interface are separated by commas, sentences or spacing, never by
// a middle dot. Only the source comments of the catalog use it.
for(const [name,text] of [["index.html",html],["manual",manualGuideSource],["contextual help",contextualHelpSource]]){
  const dots=text.split("\n").filter(line=>/·|&middot;|&#183;|\\u00b7/iu.test(line)&&!/^\s+\* .+ · https:\/\/learn\.microsoft\.com\//u.test(line)).map(line=>line.slice(Math.max(0,line.search(/·|&middot;|&#183;|\\u00b7/iu)-60)).slice(0,120));
  assert.deepEqual(dots,[],`${name} must not separate text with middle dots`);
}
assert.doesNotMatch(html,/historyStack|futureStack/u,"the obsolete duplicate history stacks must remain removed");
assert.doesNotMatch(html,/assessment\.diagnostics\.some\(item=>item\.phase==="parse"\)/u,"the rejected-import path must not retain its redundant parse branch");
assert.match(html,/meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; img-src data:; script-src 'none'; base-uri 'none'; form-action 'none'"/u,"generated HTML reports need a defense-in-depth CSP");
assert.match(html,/id="undoLimit"[^>]*>Undo 0\/40/u,"the undo history limit must be visible in edit mode");
assert.match(html,/\$\{state\.audit\.length\}\/150 events/u,"the audit retention limit must be visible");
const manualSectionIds=[...manualGuideSource.matchAll(/id: "(manual-[a-z-]+)"/gu)].map(match=>match[1]);
assert.deepEqual(manualSectionIds,["manual-orientation","manual-access","manual-matrix","manual-scopes","manual-entra","manual-plan","manual-graph","manual-data","manual-assurance","manual-audit","manual-edit","manual-terms"],"the manual must retain its twelve task-oriented chapters in a stable order");
const contextualManualTargets=[...contextualHelpSource.matchAll(/manualTarget: "(manual-[a-z-]+)"/gu)].map(match=>match[1]);
assert.ok(contextualManualTargets.length>=11,"every complex contextual help topic must offer a manual destination");
for(const target of contextualManualTargets)assert.ok(manualSectionIds.includes(target),`contextual help target ${target} must resolve to one of the twelve manual chapters`);
const start=html.indexOf("  function stripInvalidXmlChars(value)");
const end=html.indexOf("  function downloadCsvTemplate()",start);
assert.ok(start>=0&&end>start,"draw.io helper block not found");

const source=html.slice(start,end);
const api=new Function(`${source}\nreturn {prepareDrawioGraph,prepareDrawioPages,buildDrawioLayout,validateDrawioLayout,buildDrawioDocument,drawioNodeHtml};`)();

function screenshotFixture(deviceScopeCount=7) {
  const nodes=[
    {id:"role",type:"role",label:"SOC Tier 2 Responder",meta:"6 function permissions"},
    {id:"assignment",type:"assignment",label:"Tier 2 · Response",meta:"2 assignment targets · 4 sources"},
    {id:"principal-1",type:"principal",label:"SG-XDR-SOC-Tier2",meta:"7 members"},
    {id:"principal-2",type:"principal",label:"SG-XDR-Tier0-Responders",meta:"4 members"},
    {id:"endpoint",type:"source",label:"Endpoint",meta:"device-group"},
    {id:"vulnerability",type:"source",label:"Vulnerability",meta:"device-group"},
    {id:"identity",type:"source",label:"Identity",meta:"domain-ou"},
    {id:"cloud",type:"source",label:"Cloud",meta:"azure-resource"}
  ];
  const edges=[
    {from:"role",to:"assignment"},
    {from:"assignment",to:"principal-1"},{from:"assignment",to:"principal-2"},
    {from:"assignment",to:"endpoint"},{from:"assignment",to:"vulnerability"},{from:"assignment",to:"identity"},{from:"assignment",to:"cloud"}
  ];
  for(let index=0;index<deviceScopeCount;index++){
    const id=`device-${index}`;
    nodes.push({id,type:"scope",label:index===0?"Tier 0 Systems":`Device Group ${index}`,meta:`${index*137+42} devices · rank ${index+1}`});
    edges.push({from:"endpoint",to:id},{from:"vulnerability",to:id});
  }
  nodes.push({id:"identity-scope",type:"scope",label:"corp.contoso.com/SOC",meta:"Domain / OU Scope"});
  nodes.push({id:"cloud-scope",type:"scope",label:"/subscriptions/production/resourceGroups/security/providers/Microsoft.Security/very-long-scope",meta:"Azure Resource Scope"});
  edges.push({from:"identity",to:"identity-scope"},{from:"cloud",to:"cloud-scope"});
  return {nodes,edges};
}

function largeFixture(scopeCount) {
  const nodes=[
    {id:"role",type:"role",label:"SOC Responder",meta:"Custom Role"},
    {id:"assignment",type:"assignment",label:"Global assignment",meta:"2 sources"},
    {id:"endpoint",type:"source",label:"Endpoint",meta:"device-group"},
    {id:"vulnerability",type:"source",label:"Vulnerability",meta:"device-group"}
  ];
  const edges=[{from:"role",to:"assignment"},{from:"assignment",to:"endpoint"},{from:"assignment",to:"vulnerability"}];
  for(let index=0;index<scopeCount;index++){
    const id=`scope-${index}`;
    nodes.push({id,type:"scope",label:`Production device group ${String(index+1).padStart(4,"0")}`,meta:`${index+1} devices · rank ${index+1}`});
    edges.push({from:"endpoint",to:id},{from:"vulnerability",to:id});
  }
  return {nodes,edges};
}

function assertDocumentIntegrity(document) {
  assert.doesNotMatch(document.xml,/\b(?:NaN|undefined)\b/);
  assert.doesNotMatch(document.xml,/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f\ufffe\uffff]/);
  const diagrams=[...document.xml.matchAll(/<diagram\b[^>]*>([\s\S]*?)<\/diagram>/g)];
  assert.equal(diagrams.length,document.pageCount,"page count differs from diagram count");
  diagrams.forEach((diagram,index)=>{
    const body=diagram[1];
    const ids=[...body.matchAll(/<mxCell id="([^"]+)"/g)].map(match=>match[1]);
    assert.equal(new Set(ids).size,ids.length,`duplicate cell id on page ${index+1}`);
    const idSet=new Set(ids);
    for(const match of body.matchAll(/\b(?:source|target)="([^"]+)"/g))assert.ok(idSet.has(match[1]),`dangling ${match[1]} on page ${index+1}`);
    const edgeIndex=body.indexOf('<mxCell id="e0"');
    const nodeIndex=body.indexOf('<mxCell id="n0"');
    if(edgeIndex>=0&&nodeIndex>=0)assert.ok(edgeIndex<nodeIndex,"edges must be below nodes in z-order");
    for(const match of body.matchAll(/<mxGeometry\b[^>]*\bx="(-?[0-9.]+)"[^>]*\by="(-?[0-9.]+)"/g)){
      assert.ok(Number(match[1])>=0&&Number(match[2])>=0,`negative geometry on page ${index+1}`);
    }
  });
  if(fs.existsSync("/usr/bin/xmllint")){
    const parsed=spawnSync("/usr/bin/xmllint",["--noout","-"],{input:document.xml,encoding:"utf8",maxBuffer:16*1024*1024});
    assert.equal(parsed.status,0,parsed.stderr||"draw.io XML is not well-formed");
  }
}

const fixture=screenshotFixture();
const prepared=api.prepareDrawioGraph(fixture);
const sharedHub=prepared.nodes.find(node=>node.type==="scopeHub"&&node.meta.includes("Endpoint + Vulnerability"));
assert.ok(sharedHub,"shared Endpoint/Vulnerability hub missing");
assert.equal(prepared.edges.filter(edge=>edge.to===sharedHub.id).length,2,"shared hub needs one incoming edge per source");
assert.equal(prepared.edges.filter(edge=>edge.from===sharedHub.id).length,7,"shared scope fan-out must be deduplicated");
assert.equal(prepared.edges.filter(edge=>prepared.nodes.find(node=>node.id===edge.from)?.type==="source"&&prepared.nodes.find(node=>node.id===edge.to)?.type==="scope").length,0,"direct source-to-scope edges must be replaced");

for(const page of api.prepareDrawioPages(fixture)){
  const layout=api.buildDrawioLayout(page);
  assert.deepEqual(api.validateDrawioLayout(layout),[],`layout collision on ${page.name}`);
}
const fixtureLayout=api.buildDrawioLayout(api.prepareDrawioGraph(fixture));
assert.equal(createHash("sha256").update(JSON.stringify(fixtureLayout)).digest("hex"),"d4ad39e5f831c84fa0111541e8b56f518df83a0eb78ae42ecf5215768cf7e61a","optimized draw.io layout must preserve every original coordinate and edge route");
const sharedFanout=fixtureLayout.edges.filter(edge=>edge.from===sharedHub.id);
assert.equal(new Set(sharedFanout.map(edge=>edge.exitY.toFixed(4))).size,1,"large fan-outs need one shared source port");
assert.equal(new Set(sharedFanout.map(edge=>edge.points[0].x.toFixed(2))).size,1,"large fan-outs need one shared bus lane");
const fixtureDocument=api.buildDrawioDocument({model:fixture});
assert.equal(fixtureDocument.pageCount,1);
assertDocumentIntegrity(fixtureDocument);

const multiRoleFixture={nodes:[
  {id:"role-a",type:"role",label:"SOC Analyst",meta:"4 functions"},{id:"assignment-a",type:"assignment",label:"EU Analysis",meta:"1 assignment target"},{id:"principal-a",type:"principal",label:"SG-SOC-Analyst",meta:"8 members"},
  {id:"role-b",type:"role",label:"SOC Responder",meta:"6 functions"},{id:"assignment-b",type:"assignment",label:"EU Response",meta:"1 assignment target"},{id:"principal-b",type:"principal",label:"SG-SOC-Responder",meta:"5 members"},
  {id:"shared-source",type:"source",label:"Microsoft Defender for Endpoint",meta:"2 roles"},{id:"shared-scope",type:"scope",label:"EU Workstations",meta:"2 roles"}
],edges:[{from:"role-a",to:"assignment-a"},{from:"assignment-a",to:"principal-a"},{from:"assignment-a",to:"shared-source"},{from:"role-b",to:"assignment-b"},{from:"assignment-b",to:"principal-b"},{from:"assignment-b",to:"shared-source"},{from:"shared-source",to:"shared-scope"}]};
const multiRoleDocument=api.buildDrawioDocument({model:multiRoleFixture});
assert.equal(multiRoleDocument.pageCount,3,"multi-role exports need one clean index plus one isolated page per role");
assert.match(multiRoleDocument.xml,/name="Role index"/);
assert.match(multiRoleDocument.xml,/name="1\. SOC Analyst"/);
assert.match(multiRoleDocument.xml,/name="2\. SOC Responder"/);
assertDocumentIntegrity(multiRoleDocument);

// Shared data sources: edges list their assignments, and a role page follows only its own.
const pageOf=(document,name)=>[...document.xml.matchAll(/<diagram\b[^>]*name="([^"]+)"[^>]*>([\s\S]*?)<\/diagram>/g)].find(match=>match[1]===name)?.[2]||"";
const labelsOf=page=>[...page.matchAll(/fullLabel="([^"]*)"/g)].map(match=>match[1]);
const linksOf=page=>{const names=new Map([...page.matchAll(/<mxCell id="(n\d+)"[^>]*fullLabel="([^"]*)"/g)].map(match=>[match[1],match[2]]));return [...page.matchAll(/source="(n\d+)" target="(n\d+)"/g)].map(match=>`${names.get(match[1])} > ${names.get(match[2])}`).sort();};
const own=(from,to,...ids)=>({from,to,assignments:ids.map(id=>({id}))});
const sharedSourceFixture={nodes:[
  {id:"role-a",type:"role",label:"Role A"},{id:"a1",type:"assignment",label:"Tier 0 team"},{id:"a2",type:"assignment",label:"Workstation team"},
  {id:"role-b",type:"role",label:"Role B"},{id:"b1",type:"assignment",label:"Server team"},
  {id:"endpoint",type:"source",label:"Endpoint"},
  {id:"tier0",type:"scope",label:"Tier 0"},{id:"workstations",type:"scope",label:"Workstations"},{id:"servers",type:"scope",label:"Servers"}
],edges:[own("role-a","a1","a1"),own("role-a","a2","a2"),own("role-b","b1","b1"),own("a1","endpoint","a1"),own("a2","endpoint","a2"),own("b1","endpoint","b1"),own("endpoint","tier0","a1"),own("endpoint","workstations","a2"),own("endpoint","servers","b1")]};
const sharedSourceDocument=api.buildDrawioDocument({model:sharedSourceFixture});
assertDocumentIntegrity(sharedSourceDocument);
assert.deepEqual(labelsOf(pageOf(sharedSourceDocument,"1. Role A")).filter(label=>["Tier 0","Workstations","Servers"].includes(label)),["Tier 0","Workstations"],"a role page must not contain scopes of another role");
assert.deepEqual(labelsOf(pageOf(sharedSourceDocument,"2. Role B")).filter(label=>["Tier 0","Workstations","Servers"].includes(label)),["Servers"]);
assert.deepEqual(linksOf(pageOf(sharedSourceDocument,"1. Role A")).filter(link=>link.startsWith("Scopes of ")),["Scopes of Tier 0 team > Tier 0","Scopes of Workstation team > Workstations"],"different scopes behind one data source must name their assignment in the drawing");

// Crossing lines are normal and no layout finding may cost the user the file.
const crossingFixture={nodes:[{id:"r",type:"role",label:"Role"},...["a1","a2","a3"].map(id=>({id,type:"assignment",label:id})),...["s1","s2","s3"].map(id=>({id,type:"source",label:id}))],edges:["a1","a2","a3"].flatMap(id=>[own("r",id,id),...["s1","s2","s3"].map(source=>own(id,source,id))])};
const crossingDocument=api.buildDrawioDocument({model:crossingFixture});
assert.equal(crossingDocument.pageCount,1);
assert.deepEqual(crossingDocument.layoutFindings,[],"crossing lines are not a finding");
assertDocumentIntegrity(crossingDocument);

// A line that passes behind an object is a real finding. The user still gets the
// file, and the message says what to correct in it.
const drawioExport=(model,findings=null)=>{
  const downloads=[],messages=[];
  new Function("currentGraphContext","downloadBlob","toast","audit","persist","graphExportStem","dateStamp","diagnosticMessageLabel",`${source}\n${findings?`validateDrawioLayout=()=>${JSON.stringify(findings)};\n`:""}exportDrawio();`)(
    ()=>({model,roles:[{name:"Role"}]}),(content,name)=>downloads.push({content,name}),(...message)=>messages.push(message),()=>{},()=>{},()=>"role",()=>"2026-12-28",(error,fallback)=>error?.message||fallback
  );
  return {downloads,messages};
};
const behindFixture={nodes:[{id:"r",type:"role",label:"Role"},...["a1","a2","a3"].map(id=>({id,type:"assignment",label:id})),{id:"s",type:"source",label:"Source"}],edges:[...["a1","a2","a3"].map(id=>own("r",id,id)),own("r","s","a2")]};
assert.ok(api.buildDrawioDocument({model:behindFixture}).layoutFindings.some(finding=>/edge crosses a\d/u.test(finding)),"the fixture needs a line behind an object");
for(const [label,model,findings,detail] of [["line behind an object",behindFixture,null,/edge crosses a\d/u],["overlapping objects",crossingFixture,["a/b: node overlap"],/Overview: a\/b: node overlap/u]]){
  const {downloads,messages}=drawioExport(model,findings);
  assert.equal(downloads.length,1,`${label}: the file must be created`);
  assertDocumentIntegrity({xml:downloads[0].content,pageCount:1});
  assert.equal(messages.length,1);
  const [title,copy,type,options]=messages[0];
  assert.deepEqual([title,type],["draw.io file created","warning"]);
  assert.match(copy,/^defender-rbac-graph-role-2026-12-28\.drawio\. The content is complete, but some objects or lines overlap\. Move them in draw\.io\.$/u);
  assert.match(options.detail,detail);
}
assert.deepEqual(drawioExport(crossingFixture).messages,[["draw.io file created","defender-rbac-graph-role-2026-12-28.drawio","success"]],"a clean drawing needs no mention");
const overlapping={nodes:["a","b"].map(id=>({id,type:"role",label:id,x:10,y:10,w:50,h:50,layer:0})),edges:[],columns:[],pageWidth:100,pageHeight:100};
assert.deepEqual(api.validateDrawioLayout(overlapping),["a/b: node overlap"],"overlapping objects stay a finding");
assert.throws(()=>api.buildDrawioDocument({model:{nodes:[{id:"same",type:"role",label:"Twice"},{id:"same",type:"assignment",label:"Twice"}],edges:[]}}),/The page “Overview” would not be readable in draw\.io, so no file was created/u,"only a structurally invalid page stops the export");

const longText="scope/"+"unbroken-token_".repeat(48)+"<&\"\u0001\ufffe\uffff\ud800";
const longFixture=screenshotFixture(2);
longFixture.nodes.find(node=>node.id==="device-0").label=longText;
const longDocument=api.buildDrawioDocument({model:longFixture});
assert.ok(api.drawioNodeHtml(longFixture.nodes.find(node=>node.id==="device-0")).includes("<wbr>"),"long tokens need safe break opportunities");
assertDocumentIntegrity(longDocument);
assert.match(longDocument.xml,/fullLabel="[^"]+unbroken-token_[^"]*&lt;&amp;&quot;"/,"truncated labels need their full original as a draw.io property");

const wideLayout=api.buildDrawioLayout({nodes:[{id:"wide",type:"role",label:"W".repeat(320),meta:""}],edges:[]});
assert.ok(wideLayout.nodes[0].h>=330,"wide glyphs need conservative node height instead of clipping");
const cyrillicLayout=api.buildDrawioLayout({nodes:[{id:"cyrillic",type:"role",label:"Ж".repeat(320),meta:""}],edges:[]});
assert.ok(cyrillicLayout.nodes[0].h>=340,"wide Cyrillic glyphs need conservative node height instead of clipping");
const whitespaceLabel="alpha\nbeta\tgamma\rdelta";
const whitespaceDocument=api.buildDrawioDocument({model:{nodes:[{id:"whitespace",type:"role",label:whitespaceLabel,meta:"line one\nline two"}],edges:[]}});
assert.match(whitespaceDocument.xml,/fullLabel="alpha&#10;beta&#9;gamma&#13;delta"/,"draw.io properties must preserve label whitespace through XML attribute normalization");
assert.match(whitespaceDocument.xml,/fullMeta="line one&#10;line two"/,"draw.io properties must preserve metadata line breaks");
assertDocumentIntegrity(whitespaceDocument);
if(fs.existsSync("/usr/bin/xmllint")){
  const parsedLabel=spawnSync("/usr/bin/xmllint",["--xpath","string(//mxCell[@fullLabel]/@fullLabel)","-"],{input:whitespaceDocument.xml,encoding:"utf8"});
  assert.equal(parsedLabel.status,0,parsedLabel.stderr||"fullLabel XPath failed");
  assert.equal(parsedLabel.stdout.endsWith("\n")?parsedLabel.stdout.slice(0,-1):parsedLabel.stdout,whitespaceLabel,"fullLabel must round-trip tabs and line breaks");
}

const largeDocument=api.buildDrawioDocument({model:largeFixture(2000)});
assert.equal(createHash("sha256").update(largeDocument.xml.replace(/modified="[^"]*"/u,'modified=""')).digest("hex"),"a8343f3ba63752ad7e65f3ab01fb1976acfde75e2e298afcb7ceef5afc15178c","all 37 pages of the 2000-scope export must remain byte-identical apart from their timestamp");
assert.equal(largeDocument.pageCount,1+Math.ceil(2000/56),"large scope sets must be paginated");
assertDocumentIntegrity(largeDocument);
const scopeDetails=[...largeDocument.xml.matchAll(/<diagram\b[^>]*name="Scopes [^"]+"[^>]*>([\s\S]*?)<\/diagram>/g)];
assert.ok(scopeDetails.length>0,"draw.io detail pages must use the visible canonical term Scopes");
for(const detail of scopeDetails){
  assert.match(detail[1],/fullLabel="SOC Responder"/,"scope detail pages must retain role context");
  assert.match(detail[1],/fullLabel="Global assignment"/,"scope detail pages must retain assignment context");
}

assert.match(html,/\.permission-row\s*\{\s*grid-template-columns:\s*minmax\(0,\s*1fr\)\s+minmax\(118px,\s*132px\)/);
assert.match(html,/@media \(max-width: 520px\)[\s\S]*?\.permission-row\s*\{\s*grid-template-columns:\s*minmax\(0,\s*1fr\)/);
assert.match(html,/renderRoleDrawerBody\(\{preserveScroll:false\}\)/);
assert.match(html,/\.drawer-head, \.drawer-foot, \.modal-head, \.modal-foot \{ flex: 0 0 auto;/);
assert.match(html,/\.graph-controls \{ display: grid; grid-template-columns: minmax\(220px,.72fr\) minmax\(280px,1.45fr\) auto;/,"graph filters need bounded responsive columns");
assert.match(html,/@media \(max-width: 760px\)[\s\S]*?\.graph-controls \{ grid-template-columns: minmax\(0,1fr\); \}/,"graph filters must stack on narrow screens");
assert.match(html,/\.principal-edit-row > \* \{ min-width: 0; \}/,"principal editor children need shrink protection");
assert.match(html,/@media \(max-width: 520px\)[\s\S]*?\.workload-edit-row, \.principal-edit-row, \.catalog-edit-fields, \.catalog-edit-row \{ grid-template-columns: minmax\(0,1fr\)/,"settings editors must stack on narrow screens");
assert.match(html,/\.drawer-body, \.modal-body \{[\s\S]*?min-width: 0;[\s\S]*?min-height: 0;[\s\S]*?overscroll-behavior: contain;/,"detail surfaces need bounded scrolling");
assert.match(html,/@media \(max-width: 760px\)[\s\S]*?\.topbar-actions \.secondary-action \{ display: none; \}[\s\S]*?#quickSaveBtn span \{ display: none; \}[\s\S]*?#quickSaveBtn \{ width: 40px; padding: 0; \}[\s\S]*?#editModeBtn \{ padding: 0 10px; \}/,"mobile header actions must collapse before the 320px viewport");
assert.match(html,/@media \(max-width: 760px\)[\s\S]*?\.topbar \.edit-session-actions \{ display: none !important; \}[\s\S]*?html\[data-editing="true"\] #quickSaveBtn \{ display: none; \}[\s\S]*?\.mobile-draft-bar:not\(\[hidden\]\)[\s\S]*?\.mobile-draft-actions \.btn \{ width: 100%; min-width: 0;/,"active edit-session controls must move into a bounded mobile action bar below 760px");
assert.match(html,/@media \(max-width: 430px\)[\s\S]*?\.topbar-context \{ display: flex; flex: 1 1 auto; min-width: 0; overflow: hidden; \}[\s\S]*?\.tenant-pill \{ width: auto; max-width: 100%; height: 40px;[\s\S]*?#themeBtn, #quickSaveBtn \{ display: none; \}[\s\S]*?\.nav-list \{ gap: 2px; \}[\s\S]*?\.nav-btn, \.mobile-nav-more-trigger \{ min-width: 0; padding-inline: 2px; \}/,"320px header and navigation must remain accessible without overflow");
assert.match(html,/id="contextBadge" data-context="demo" aria-live="polite">DEMO<\/span>/,"the application context needs an always-present textual status badge");
const appContextDescriptorSource=html.match(/function appContextDescriptor\(\)\s*\{[\s\S]*?\n  \}/)?.[0];
assert.ok(appContextDescriptorSource,"the application context descriptor must exist");
assert.ok(appContextDescriptorSource.includes('kind:"recovery",label:"DATA RECOVERY: RAW DATA ONLY"'),"application context recovery needs an unambiguous fail-closed label");
for(const [kind,label] of [["scenario","SCENARIO"],["live","DIRECT RETRIEVAL (READ ONLY)"],["file","FILE DATA STATE"],["demo","DEMO"],["local","LOCAL MODEL"]]){
  assert.ok(appContextDescriptorSource.includes(`${kind}:"${label}"`),`application context ${kind} needs the unambiguous label ${label}`);
}
assert.match(html,/const appContext=appContextDescriptor\(\),contextBadge=\$\("#contextBadge"\);[\s\S]*?contextBadge\.textContent=appContext\.label;contextBadge\.dataset\.context=appContext\.kind;/,"context changes must update both visible text and semantic styling state");
assert.match(html,/id="mobileDraftBar"[^>]*hidden[\s\S]*?id="mobileDraftTitle"[^>]*>Draft: 0 changes<[\s\S]*?id="mobileUndoBtn"[\s\S]*?id="mobileDiscardEditBtn"[\s\S]*?id="mobileSaveEditBtn"/,"mobile editing needs a dedicated status and action surface");
assert.match(html,/mobileDraftBar\.hidden=recoveryGateActive\|\|!editModeActive\(\)[\s\S]*?mobileDraftTitle"\)\.textContent=`Draft: \$\{draftActionCount\}[\s\S]*?mobileUndoBtn"\)\.disabled=recoveryGateActive\|\|[\s\S]*?mobileSaveEditBtn"\)\.disabled=recoveryGateActive\|\|!editModeDirty\(\)/,"the mobile draft bar must follow the active edit session and remain hidden during recovery");
assert.match(html,/mobileUndoBtn"\)\.addEventListener\("click",undo\)[\s\S]*?mobileDiscardEditBtn"\)\.addEventListener\("click",discardEditMode\)[\s\S]*?mobileSaveEditBtn"\)\.addEventListener\("click",saveEditMode\)/,"mobile draft actions must reuse the established edit-session functions");
assert.equal((html.match(/class="nav-mobile-label"/g)||[]).length,10,"every mobile navigation target needs a compact visible label");
assert.equal((html.match(/data-nav-area="(?:overview|review|inventory|plan|evidence|data|help)"/g)||[]).length,7,"desktop navigation needs seven recognizable information areas");
assert.equal((html.match(/<button[^>]*data-mobile-primary="true"/g)||[]).length,4,"mobile navigation needs exactly four persistent primary destinations");
assert.match(html,/data-mobile-primary="true"[^>]*[\s\S]*?class="nav-mobile-label">Overview<[\s\S]*?data-mobile-primary="true"[^>]*[\s\S]*?class="nav-mobile-label">Review<[\s\S]*?data-mobile-primary="true"[^>]*[\s\S]*?class="nav-mobile-label">Inventory<[\s\S]*?data-mobile-primary="true"[^>]*[\s\S]*?class="nav-mobile-label">Plan</,"mobile primary destinations must reflect the task-oriented information architecture");
assert.match(html,/id="mobileNavMoreBtn"[^>]*aria-haspopup="menu"[^>]*aria-expanded="false"[^>]*aria-controls="mobileNavMoreMenu"[\s\S]*?>[\s\S]*?<span>More<\/span>[\s\S]*?id="mobileNavMoreMenu" role="menu"[\s\S]*?data-nav-target="audit"[\s\S]*?data-nav-target="io"[\s\S]*?data-nav-target="manual"/,"mobile navigation needs a keyboard-addressable More menu for evidence, data settings, and help");
assert.match(html,/@media \(max-width: 760px\)[\s\S]*?\.nav-list \{ display: grid; grid-template-columns: repeat\(5,minmax\(0,1fr\)\);[\s\S]*?\.nav-area \.nav-btn:not\(\[data-mobile-primary="true"\]\) \{ display: none; \}[\s\S]*?\.mobile-nav-more \{ display: block;/,"mobile navigation must render four fixed goals plus More without horizontal scrolling");
assert.match(html,/\.detail-row > span \{ min-width: 0; overflow-wrap: anywhere; \}[\s\S]*?\.detail-row > span:last-child \{ max-width: 68%; \}/,"detail rows need wrapping bounds");
assert.match(html,/\.card-head \{[^}]*flex-wrap: wrap; min-width: 0; \}[\s\S]*?\.card-head > div:first-child \{ flex: 1 1 220px; min-width: 0; \}/,"card headers need bounded wrapping");
assert.match(html,/\.overview-workspace \{ display: grid; grid-template-columns: minmax\(0,1\.[0-9]+fr\) minmax\([0-9]+px,\.[0-9]+fr\);[^}]*align-items: start; \}/,"overview must use a bounded operational workspace instead of equal dashboard cards");
assert.match(html,/@media \(max-width: 1240px\)[\s\S]*?\.overview-workspace \{ grid-template-columns: minmax\(0,1fr\); \}[\s\S]*?\.overview-context \{ display: grid; grid-template-columns: repeat\(2,minmax\(0,1fr\)\); \}/,"overview workspace and context must reflow at compact desktop widths");
assert.match(html,/\.overview-metrics \{ display: grid; grid-template-columns: repeat\(3,minmax\(0,1fr\)\);[\s\S]*?@media \(max-width: 560px\)[\s\S]*?\.overview-metrics \{ grid-template-columns: minmax\(0,1fr\);[^}]*\}/,"overview metric rail must reflow from three columns to one column");
assert.match(html,/const orderedRisks=\[\.\.\.risks\]\.sort\([\s\S]*?b\.severity==="high"/,"overview must prioritize high-severity findings before medium findings");
assert.match(html,/\.audit-grid \{[^}]*align-items: start; \}/,"audit side rail must not stretch to the timeline height");
assert.match(html,/\.snapshot-top \{ display: grid; grid-template-columns: minmax\(0,1fr\);[\s\S]*?\.snapshot-actions \{ display: flex; flex-wrap: wrap;[\s\S]*?\.snapshot-actions \.btn \{ max-width: 100%/,"snapshot content and actions must reflow inside the 340px rail");
assert.match(html,/@media \(max-width: 520px\)[\s\S]*?\.timeline-item \{ grid-template-columns: 34px minmax\(0,1fr\); \}[\s\S]*?\.timeline-time \{ grid-column: 2; white-space: normal; \}/,"mobile timeline metadata must wrap below its content");
assert.match(html,/\.import-summary \{ grid-template-columns: repeat\(3,minmax\(0,1fr\)\);[\s\S]*?@media \(max-width: 520px\)[\s\S]*?\.import-summary \{ grid-template-columns: minmax\(0,1fr\); \}/,"import review cards need a responsive grid without inline column styles");
assert.doesNotMatch(html,/class="stats" style="grid-template-columns:repeat\(3,1fr\)/,"import summary must not override responsive CSS inline");

const inlineScripts=[...html.matchAll(/<script(?:\s([^>]*))?>([\s\S]*?)<\/script>/g)].map(match=>({attributes:match[1]||"",source:match[2]}));
assert.deepEqual(inlineScripts.map(script=>script.attributes),['id="startupGuard"','id="sharedRuntime"','id="appRuntime"'],"SPA must contain exactly the startup guard, the bundled shared runtime and the self-contained presentation runtime in this order");
const [startupGuard,sharedRuntimeScript]=inlineScripts;
assert.doesNotMatch(sharedRuntimeScript.source,/\bnew\s+Function\b|\bFunction\s*\(/,"the CSP-compatible shared runtime must not compile code dynamically in the browser");
for(const script of inlineScripts)new Function(script.source);
// The startup guard is the only code that runs when a browser cannot parse the
// ES2022 runtimes, so it must stay ES5 and build its notice from text nodes.
assert.doesNotMatch(startupGuard.source,/\b(?:const|let|class)\b|=>|`|\?\.|\?\?/,"the startup guard must remain ES5 so legacy browsers can still show it");
assert.doesNotMatch(startupGuard.source,/innerHTML|outerHTML|insertAdjacentHTML|document\.write/,"the startup guard must not use HTML sinks");
assert.match(startupGuard.source,/window\.addEventListener\("error"/,"the startup guard must observe uncaught errors");
assert.match(startupGuard.source,/window\.addEventListener\("unhandledrejection"/,"the startup guard must observe unhandled rejections");
assert.match(startupGuard.source,/window\.DefenderRbacStartupGuard=guard/,"the application runtime must be able to hand over to the guard");
assert.match(html,/DefenderRbacStartupGuard\?\.markBooted\(\);bindUnexpectedErrorReporting\(\);/,"the application must mark the boot complete and take over runtime error reporting");

assert.doesNotMatch(html,/text-transform\s*:\s*uppercase/i,"UI must not force caps lock");
const officialDataSourceNames=[
  "Microsoft Defender for Endpoint",
  "Microsoft Defender Vulnerability Management",
  "Microsoft Defender for Office 365",
  "Microsoft Defender for Identity",
  "Microsoft Defender for Cloud Apps",
  "Microsoft Defender for Cloud",
  "Microsoft Security Exposure Management",
  "Microsoft Threat Intelligence",
  "Microsoft Sentinel"
];
const dataSourceCatalog=html.slice(html.indexOf("  const dataSources = ["),html.indexOf("  const entraRoleCatalog = ["));
for(const name of officialDataSourceNames){
  assert.match(dataSourceCatalog,new RegExp(`name:"${name}", short:"${name}"`),`official data-source name missing: ${name}`);
}
assert.match(html,/settingKey:"matrixWorkloads"[\s\S]*?options:visibleDataSources\(\)\.map\(source=>\(\{value:source\.id,label:source\.name/ ,"multi-select data-source filter must display official product names");
assert.doesNotMatch(dataSourceCatalog,/short:"(?:Endpoint|Vulnerability|Office 365|Identity|Cloud Apps|Cloud|Exposure|Sentinel)"/,"generic data-source labels must not be used as product names");
assert.match(html,/\.select \{ min-width: 160px; width: auto; max-width: 100%; \}/,"long official product names must not overflow their toolbar");
const exportFormats=["zip","json","csv","xlsx","md","html","pdf","svg","png","drawio"];
for(const format of exportFormats){
  assert.match(html,new RegExp(`\\[data-format="${format}"\\] \\{ --format-fg: var\\(--format-${format}-fg\\); --format-bg: var\\(--format-${format}-bg\\); \\}`),`format palette mapping missing: ${format}`);
  assert.match(html,new RegExp(`format:"${format}"`),`export catalog entry missing: ${format}`);
}
const darkVariables=(html.match(/:root\s*\{([\s\S]*?)\n\s*\}/)||[])[1]||"";
const lightVariables=(html.match(/html\[data-theme="light"\]\s*\{([\s\S]*?)\n\s*\}/)||[])[1]||"";
const cssHex=(block,name)=>{const value=block.match(new RegExp(`--${name}:\\s*(#[0-9a-f]{6})`,`i`))?.[1];assert.ok(value,`CSS colour missing: ${name}`);return value;};
const relativeLuminance=hex=>{const channels=hex.slice(1).match(/../g).map(value=>parseInt(value,16)/255).map(value=>value<=.04045?value/12.92:((value+.055)/1.055)**2.4);return .2126*channels[0]+.7152*channels[1]+.0722*channels[2];};
const contrast=(a,b)=>{const values=[relativeLuminance(a),relativeLuminance(b)].sort((x,y)=>y-x);return (values[0]+.05)/(values[1]+.05);};
for(const [theme,block] of [["dark",darkVariables],["light",lightVariables]]){
  const pairs=exportFormats.map(format=>[cssHex(block,`format-${format}-fg`),cssHex(block,`format-${format}-bg`)]);
  assert.equal(new Set(pairs.map(pair=>pair.join("/"))).size,exportFormats.length,`${theme} export colours must remain distinct`);
  pairs.forEach((pair,index)=>assert.ok(contrast(...pair)>=4.5,`${theme} ${exportFormats[index]} format marker must meet WCAG AA`));
  assert.ok(contrast(cssHex(block,"text-3"),cssHex(block,"bg"))>=4.5,`${theme} overview metadata must meet WCAG AA on the canvas`);
}
assert.match(html,/\.export-grid \{ display: grid; grid-template-columns: repeat\(auto-fit,minmax\(min\(100%,250px\),1fr\)\); gap: 10px; max-inline-size: none; \}/,"export formats need a full-width auto-fitting grid");
assert.match(html,/\.export-btn \{[^}]*width: 100%; min-width: 0; min-height: 68px;[\s\S]*?grid-template-columns: max-content minmax\(0,1fr\)/,"export tiles need bounded intrinsic sizing");
assert.match(html,/\.export-content \{ min-width: 0; display: grid; gap: 3px;[\s\S]*?\.export-name, \.export-copy \{ display: block; min-width: 0;[\s\S]*?overflow-wrap: break-word; hyphens: manual;/,"export title and description must use controlled wrapping");
assert.match(html,/class="export-btn" data-format="\$\{item\.format\}"[\s\S]*?class="export-content"/,"export tiles must use stable format identities and a bounded content wrapper");
assert.doesNotMatch(html,/@media \(max-width: (?:1150|760|430)px\)[\s\S]*?\.export-grid \{ grid-template-columns:/,"export auto-fit must not be overridden by fixed breakpoint columns");
assert.match(html,/class="btn format-action" data-format="csv" data-action="export-csv"[\s\S]*?data-format="svg" data-action="export-svg"[\s\S]*?data-format="drawio" data-action="export-drawio"/,"format identity must remain consistent across export entry points");
assert.match(html,/class="textarea compact" data-workload-note[\s\S]*?id="assignmentDeviceScopeFieldset"[\s\S]*?id="assignmentCustomDeviceScope"[\s\S]*?id="assignmentCloudScopes"[\s\S]*?class="textarea compact" id="deviceGroupDescription"/,"long editable values need bounded scope controls and compact multiline fields");
assert.equal((html.match(/class="nav-btn[^\"]*"[^>]*data-tooltip=/g)||[]).length,10,"every navigation item needs an accessible full label and tooltip");
assert.match(html,/const APP_VIEWS = \["overview","matrix","access","plan","graph","scopes","entra","io","audit","manual"\]/,"the canonical router must expose the dedicated change-plan route");
assert.match(html,/const NAV_AREA_BY_VIEW = Object\.freeze\(\{overview:"overview",access:"review",matrix:"inventory",scopes:"inventory",entra:"inventory",plan:"plan",graph:"plan",audit:"evidence",io:"data",manual:"help"\}\)/,"all leaf routes need a stable information-area mapping");
assert.match(html,/data-view="plan" data-mobile-primary="true"[^>]*aria-label="Change plan – Plan"[\s\S]*?data-view="graph" aria-label="Relationship graph – Plan"/,"the mobile Plan destination must open the change plan while the graph remains a secondary desktop route");
assert.match(html,/id="mobileNavMoreMenu" role="menu"[\s\S]*?data-nav-target="graph"[\s\S]*?data-nav-target="audit"/,"the secondary graph must remain reachable from the mobile More menu");
assert.doesNotMatch(html,/\.nav-area-title::before/,"navigation area headings must not use decorative leading dots");
assert.doesNotMatch(html,/\u2014/u,"visible application copy must not use em dashes");
assert.match(html,/activation state of the workspaces/u,"the work-context editor needs a clear activation label");
assert.match(html,/function renderManualSection\(section\)[\s\S]*?data-manual-section[\s\S]*?function renderManual\(\)[\s\S]*?DefenderRbacRuntime\?\.manualGuideSections[\s\S]*?<h1 class="view-title" id="manualTitle">User manual<\/h1>[\s\S]*?id="manualSearch"/,"the offline application must render the shared twelve-chapter manual with search and embedded screenshots");
assert.match(html,/id="infoPopoverManualLink"[\s\S]*?Learn more in the user manual/,"contextual help must offer a direct, descriptive manual link");
assert.match(html,/const CONTEXT_HELP_PLACEMENTS=Object\.freeze\(\{[\s\S]*?effective-access[\s\S]*?change-plan[\s\S]*?migration-plan[\s\S]*?device-scopes[\s\S]*?entra-additive[\s\S]*?read-only-source[\s\S]*?community-rules[\s\S]*?local-evidence[\s\S]*?signed-evidence[\s\S]*?\}\);[\s\S]*?function hydrateContextualHelp\(container\)/,"all complex primary workspaces must receive contextual information buttons");
assert.match(html,/const activeNavArea=NAV_AREA_BY_VIEW\[state\.settings\.activeView\][\s\S]*?aria-current","page"[\s\S]*?aria-current","location"[\s\S]*?\[data-nav-target\]/,"navigation rendering must distinguish the exact page from its active parent area");
const changePlanStart=html.indexOf("  function renderChangePlan()");
const changePlanEnd=html.indexOf("\n  function renderGraph()",changePlanStart);
assert.ok(changePlanStart>=0&&changePlanEnd>changePlanStart,"the real browser change-plan workspace must exist before the graph renderer");
const changePlanMarkup=html.slice(changePlanStart,changePlanEnd);
assert.match(changePlanMarkup,/if\(!editModeActive\(\)\)[\s\S]*?No local change draft open yet[\s\S]*?data-action="focus-change-plan-entry"/,"outside a draft the plan must show an honest empty state with an explicit entry point");
assert.match(changePlanMarkup,/currentScenarioDiff\(\)/,"the workspace must derive its diff and blast radius from the shared scenario domain");
assert.match(html,/function currentScenarioDiff\(\)[\s\S]*?scenarioDiffRenderScope\?\.get\(state\)[\s\S]*?DefenderRbacRuntime\.buildScenarioDiff\(\{baseline:editSession\.baseline,scenario:state\}\)/,"the scenario diff must come from the shared domain and be computed once per render pass");
assert.match(changePlanMarkup,/data-plan-action-add[\s\S]*?data-plan-affected-principals[\s\S]*?data-plan-affected-device-groups/,"the plan must expose action counts and the full relationship blast-radius summary");
assert.match(changePlanMarkup,/id:"trust",label:"Data trust"[\s\S]*?id:"diff",label:"Reproducible comparison"[\s\S]*?id:"findings",label:"Review decisions"[\s\S]*?id:"evidence",label:"Evidence and signature handover"/,"data trust, deterministic comparison, review decisions and evidence transfer must remain explicit separate conditions");
assert.match(changePlanMarkup,/Conservative restore plan \(trial run\)[\s\S]*?Export unsigned evidence bundle[\s\S]*?No changes in the tenant/,"the plan must include conservative recovery steps and an unsigned evidence transfer before the apply boundary");
assert.match(changePlanMarkup,/const applyBoundaryButton=[\s\S]*?<button type="button" class="btn" id="\$\{buttonId\}" disabled aria-disabled="true" aria-describedby="\$\{copyId\}">/,"tenant apply must be a permanently disabled button");
assert.doesNotMatch(changePlanMarkup,/id="\$\{buttonId\}"[^>]*(?:data-action|onclick)=/,"tenant apply must not have an action key or inline handler");
assert.match(html,/const renderers = \{overview:renderOverview, matrix:renderMatrix, access:renderEffectiveAccess, plan:renderChangePlan, graph:renderGraph/,"the canonical plan route must render the gated change-plan workspace");
assert.match(html,/\.change-plan-grid \{[^}]*grid-template-columns: minmax\(0,1\.72fr\) minmax\(300px,\.78fr\)[\s\S]*?@media \(max-width: 1240px\)[\s\S]*?\.change-plan-grid \{ grid-template-columns: minmax\(0,1fr\); \}/,"the change plan must collapse its main and gate rails before narrow layouts");
assert.match(html,/@media \(max-width: 560px\)[\s\S]*?\.change-plan-stats, \.change-plan-blast \{ grid-template-columns: minmax\(0,1fr\); \}/,"change-plan metrics must remain bounded at 320px");
const dataExchangeMarkup=html.slice(html.indexOf("  function renderIO()"),html.indexOf("\n  function renderManualSection",html.indexOf("  function renderIO()")));
assert.match(dataExchangeMarkup,/<h1 class="view-title">Data import and output<\/h1>/,"the data workspace needs a clear primary title");
assert.match(dataExchangeMarkup,/Community policy packs/,"community rules need a descriptive heading");
assert.match(dataExchangeMarkup,/Show details on read-only access/,"the read-only connector needs a descriptive entry point");
assert.match(dataExchangeMarkup,/id="tenantImportCloudProfile"[\s\S]*?This selection is solely an assessment assumption[\s\S]*?neither a Microsoft Graph endpoint nor an access token/,"file imports need an explicit support-profile selector that cannot be mistaken for endpoint or token configuration");
assert.match(html,/attachTenantCapabilityPreflight\(result,assessment,"file-snapshot",selectedImportCloudProfile\)[\s\S]*?attachTenantCapabilityPreflight\(result,assessment,"connected-node","global"\)/,"file snapshots must use the selected cloud profile while the global-only connected BFF stays explicit");
assert.match(html,/DefenderRbacRuntime\?\.tenantSupportMatrix\?\.clouds[\s\S]*?tenantImportCloudProfiles\.find\(item=>item\.id===candidate\)/,"the cloud selector must be sourced and validated against the embedded support matrix");
for(const label of ["Tenant changes","Custom Defender application scopes","Device scope rules"])assert.ok(dataExchangeMarkup.includes(label),"capability boundary "+label+" needs a descriptive label");
assert.doesNotMatch(dataExchangeMarkup,/Import & Export|Community Policy Packs|Read-only contract|Tenant write/,"the data workspace must not expose legacy mixed or title-case labels");
const auditMarkup=html.slice(html.indexOf("  function renderAudit()"),html.indexOf("\n  function principalIsReferenced",html.indexOf("  function renderAudit()")));
assert.match(auditMarkup,/<h1 class="view-title">Versions and audit log<\/h1>[\s\S]*?<h2 class="card-title">Evidence bundle<\/h2>/,"the audit workspace needs clear headings");
assert.match(auditMarkup,/[Ss]igned review completion[\s\S]*?[Ss]igned evidence document[\s\S]*?[Pp]ublic (?:Ed25519 )?key/,"signed evidence verification needs descriptive file and action language");
for(const label of ["review decisions","next review","safe revision comparison"])assert.ok(auditMarkup.includes(label),"audit copy must explain "+label);
assert.match(auditMarkup,/DefenderRbacRuntime\.auditEventPresentation\(event\)[\s\S]*?timeline-title[\s\S]*?presented\.title[\s\S]*?timeline-copy[\s\S]*?presented\.detail/,"known legacy audit phrases must be translated only for display");
assert.doesNotMatch(auditMarkup,/Versions & Audit|Finding Reviews|Evidence review set|Trust dimensions|Review completion|Multi-tab CAS/,"the audit workspace must not retain legacy mixed or title-case labels");
const findingDecisionMarkup=html.slice(html.indexOf("  function openFindingReviewModal"),html.indexOf("\n  function safeSpreadsheet",html.indexOf("  function openFindingReviewModal")));
for(const label of ["Reviewer identity ID","ID of the responsible person or group","Display name of the responsible person or group","Evidence note","Next review no later than"])assert.ok(findingDecisionMarkup.includes(label),"finding decisions need the descriptive label "+label);
assert.match(findingDecisionMarkup,/title:"Decide on finding"[\s\S]*?confirmLabel:"Save review record"/,"finding decisions need a clear title and save action");
assert.match(findingDecisionMarkup,/commit\("Review decision confirmed"/,"the local audit event must name the completed review decision clearly");
assert.doesNotMatch(findingDecisionMarkup,/title:"Finding Review"|>Actor ID<|>Owner ID<|>Owner display name<|>Re-Review by</,"the decision dialog must not retain legacy mixed or title-case labels");
assert.match(html,/function setMobileNavMore\([\s\S]*?aria-expanded[\s\S]*?mobileNavMoreBtn[\s\S]*?\["ArrowDown","ArrowUp"\][\s\S]*?event\.key==="Escape"/,"the mobile More menu must expose state and keyboard navigation");
assert.match(html,/function setMobileNavMore\(open,\{focusItem=open===true\?"first":null[\s\S]*?requestAnimationFrame[\s\S]*?items\[0\][\s\S]*?mobileNavMoreBtn[\s\S]*?setMobileNavMore\(false,\{restoreFocus:true\}\)/,"opening the mobile More menu must focus its first item and Escape must restore focus");
assert.doesNotMatch(html,/id="(?:undo|redo|quickSave)DisabledHelp"/,"header actions explain themselves; separate help buttons would clutter the tab order (UX-27)");
assert.match(html,/function syncAriaDisabledAction\([\s\S]*?action\.disabled=false[\s\S]*?aria-disabled[\s\S]*?aria-describedby[\s\S]*?dataset\.disabledReason/,"unavailable header actions must stay focusable and keyboard-addressable explanations");
assert.match(html,/#undoBtn"\)\.addEventListener\("click",whenActionAvailable\(undo\)\)[\s\S]*?#redoBtn"\)\.addEventListener\("click",whenActionAvailable\(redo\)\)[\s\S]*?#quickSaveBtn"\)\.addEventListener\("click",whenActionAvailable\(promptSnapshot\)\)/,"aria-disabled header actions must never run their handler");
assert.match(html,/const sourcePresenceBadge[\s\S]*?data-info-kind="source-presence"[\s\S]*?Source status:[\s\S]*?const sourcePresenceNotice/,"retained source-presence status needs an operable detailed explanation instead of a tooltip-only span");
assert.match(html,/const mobileRoleCards=[\s\S]*?class="badge [^`]*?mobile-grant-detail"[\s\S]*?data-grant-action="detail"[\s\S]*?Open detailed permission evidence/,"mobile role cards need operable permission-evidence details");
assert.doesNotMatch(html,/\.nav-btn\.active\s*\{[^}]*box-shadow\s*:\s*inset/is,"selected navigation must not use a left rail");
assert.match(html,/\.nav-btn\.active\s*\{[^}]*background:\s*var\(--interaction-soft\)[^}]*box-shadow:\s*none/is,"selected navigation needs one uniform blue state");
assert.match(html,/\.grant-btn\.read-manage\s*\{[^}]*background:\s*var\(--interaction-soft\)/is,"R+M needs the uniform blue treatment");
assert.doesNotMatch(html,/\.grant-btn\.read-manage\s*\{[^}]*gradient/is,"R+M must not use a two-colour gradient");
assert.match(html,/\.grant-btn\.inherited\s*\{[^}]*box-shadow:\s*none;\s*border-style:\s*dashed/is,"inherited grants need a non-colour-only marker without a second inner border");

assert.match(html,/function beginEditMode\(afterEnable=null\)/,"explicit edit-mode entry missing");
assert.match(html,/function commit\([\s\S]*?if \(!editModeActive\(\)\)/,"mutations must be guarded centrally");
assert.match(html,/function cycleGrant\([\s\S]*?if \(!editModeActive\(\)\)/,"matrix grants must be guarded defensively");
assert.match(html,/id="editModeBtn"[\s\S]*?id="discardEditBtn"[\s\S]*?id="saveEditBtn"/,"global edit/save/discard controls missing");
assert.match(html,/id="quickSaveBtn" aria-label="Save version"[\s\S]*?<span>Save version<\/span>/,"the global save-point action needs task-oriented version wording");
assert.match(html,/function renderAudit\(\)[\s\S]*?<h1 class="view-title">Versions and audit log<\/h1>[\s\S]*?data-action="save-snapshot"[^>]*>[\s\S]*?Save version[\s\S]*?<h2 class="card-title">Versions<\/h2>/,"the audit workspace must present snapshots as understandable local versions");
assert.doesNotMatch(html,/>Create snapshot<|<h2 class="card-title">Snapshots<\/h2>|title:"Create snapshot"/,"internal snapshot terminology must not leak into primary version-saving UI");
assert.match(html,/id="tenantSettingsBtn"[\s\S]*?function openProjectSettingsModal/,'tenant/work context editor missing');
assert.match(html,/data-edit-assignment[\s\S]*?openAssignmentModal\(assignmentId=null,\{reviewOnly=false\}=\{\}\)/,"existing assignments must be editable");
assert.match(html,/let roleDraftBaseline = null;[\s\S]*?function closeRoleDrawer\(options=\{\}\)[\s\S]*?canonicalizeEditableState\(roleDraftBaseline\)[\s\S]*?Discard role changes\?/,"closing a changed role editor must require explicit discard confirmation");
assert.match(html,/closeRoleDrawer\(\{force:true\}\)[\s\S]*?function deleteRoleDraft/,"successful role saves must bypass only the local discard prompt");
assert.match(html,/if \(!rows\.length\) return `[\s\S]*?No roles available[\s\S]*?data-nav="io">Open data import/,"empty graph needs actionable create and import paths");
assert.match(html,/function buildCombinedGraphModel\(roles\)[\s\S]*?function buildGraphSearchIndex\(model\)[\s\S]*?const graphRoleIntersections = globalThis\.DefenderRbacRuntime\.graphRoleIntersections/,"multi-role graph needs aggregation, a full index and shared-runtime intersections");
assert.match(html,/data-graph-role-option[\s\S]*?data-graph-apply-roles[\s\S]*?id="graphSearch"[\s\S]*?data-graph-search-result/,"graph needs multi-select and indexed object navigation");
assert.match(html,/const graphRelations = globalThis\.DefenderRbacRuntime\.graphRelations[\s\S]*?Backward[\s\S]*?Forward/,"graph detail needs shared-runtime bidirectional traversal");
assert.doesNotMatch(html,/function graphRelations\(|function graphRoleIntersections\(/,"tested graph domain logic must not be reimplemented in the presentation template");
const graphPermissionStart=html.indexOf("  function combinedGraphNodeKey");
const graphPermissionEnd=html.indexOf("\n  function ruleText",graphPermissionStart);
assert.ok(graphPermissionStart>=0&&graphPermissionEnd>graphPermissionStart,"graph permission drill-down helper block missing");
const graphPermissionMarkup=html.slice(graphPermissionStart,graphPermissionEnd);
assert.match(graphPermissionMarkup,/function combinedGraphNodeKey\(role,node\)/,"combined graph nodes need one stable role-aware identity helper");
assert.match(graphPermissionMarkup,/function graphPermissionPaths\([^)]*\)[\s\S]*?buildGraphModel\(role\)[\s\S]*?combinedGraphNodeKey\(role,node\)/,"permission evidence must be rebuilt from role-local paths instead of the deduplicated combined graph");
assert.match(html,/assignment\.principalIds\.slice\(0,BOUNDED_SUMMARY_SIZE\)[\s\S]*?assignment-principal-overflow[\s\S]*?data-graph-principal-bound/,"large assignment principal sets need bounded graph nodes plus an explicit searchable overflow path");
assert.match(html,/if\(scopes\.length>BOUNDED_SUMMARY_SIZE\)[\s\S]*?device-group-overflow[\s\S]*?data-graph-scope-bound/,"large inferred or explicit scope sets need bounded graph nodes plus truthful overflow navigation");
assert.match(html,/const visible=matching\.slice\(effectiveAccessPage\*50,\(effectiveAccessPage\+1\)\*50\)/,"effective-access principal selection must page the full collection with at most 50 options");
assert.match(graphPermissionMarkup,/function graphPermissionContext\([^)]*\)/,"selected graph nodes need an explicit permission context resolver");
assert.match(html,/function openGraphPermissionDetail\([^)]*\)/,"graph permissions need a dedicated read-only detail surface");
assert.match(html,/class="graph-permission-row"[^>]*data-graph-permission-open=/,"graph permission rows must be keyboard-operable drill-down controls");
assert.match(html,/Permissions in the path/,"graph permission evidence needs path-specific wording");
assert.match(html,/\[data-graph-permission-open\][\s\S]*?openGraphPermissionDetail/ ,"permission drill-down controls need an interaction handler");
assert.doesNotMatch(html,/Berechtigungsunion/,"the former cross-role permission union must not remain in the selected-node detail");
assert.doesNotMatch(html,/roleGrants\s*\.\s*slice\(\s*0\s*,\s*12\s*\)/,"all contextual grants must remain reachable instead of being statically truncated");
assert.match(html,/id="roleUnknownActions"/,"unknown Graph actions need an editable field");
assert.match(html,/DefenderRbacRuntime\.mapGraphActions\(definition\.rolePermissions\|\|\[\],permissionCatalog\)/,"Graph actions must use the versioned shared-runtime mapper");
assert.doesNotMatch(html,/const graphActionMap\s*=|function mapGraphActions\(/,"presentation code must not duplicate Graph action mapping");
assert.match(html,/function copyRoleToCustom\([\s\S]*?copiedFrom:/,"authoritative roles need a local-copy workflow");
assert.match(html,/sourceRole\.source==="entra"[\s\S]*?workloadIds\.map[\s\S]*?levels\[workloadId\]/,"Entra copies must preserve workload-specific grants");
assert.doesNotMatch(html,/rolePermissionLevel\(role,permission\.id,"all"\)[\s\S]{0,160}rolePermissionsForCopy/,"Entra copy must not flatten grants to a tenant-wide strongest level");
assert.match(html,/no permissions were deliberately derived[\s\S]*?assignments:\(sourceRole\.assignments\|\|\[\]\)[\s\S]*?reviewRequired:true/,"Entra roles without a mapping must retain assignments as review evidence");
assert.match(html,/reviewRequired:true[\s\S]*?Assignment review pending/,"imported Entra assignments need mandatory review before save");
assert.match(html,/principalHasDeviceAclReference[\s\S]*?Access lists of device scopes require an Entra security group/,"ACL-referenced assignment targets must keep group type");
assert.match(html,/const invalidAclRef=[\s\S]*?Assignment target references invalid/,"assignment-target commits need dangling/ACL validation");
assert.match(html,/function principalExplanationMarkup[\s\S]*?What is an assignment target\?[\s\S]*?a security group or a user[\s\S]*?not automatically the Entra object ID/,"principal settings need a plain-language assignment-target and identity explanation");
assert.match(html,/label:"assignment targets"/,"principal settings need a task-oriented tab label");
assert.doesNotMatch(html,/principalInfoButton|kind:"principal-term"/,"a visible principal explanation must not be duplicated by a popover that moves focus outside the modal");
assert.match(html,/class="principal-section-title">Assignment targets<\/h2>\$\{principalExplanationMarkup\(\)\}/,"read-only principal settings must keep the explanation visible without a redundant modal info trigger");
assert.match(html,/class="principal-list" role="table"[\s\S]*?Assignment target[\s\S]*?Object type[\s\S]*?Local model ID[\s\S]*?Membership or sign-in/,"read-only assignment targets need explicit column semantics");
assert.match(html,/function principalTypeLabel[\s\S]*?Entra user[\s\S]*?Entra security group[\s\S]*?function principalReadonlyRow[\s\S]*?data-label="Local model ID"/,"read-only rows must expose type and exact identity fields");
assert.match(html,/function principalEditorRow[\s\S]*?Object type[\s\S]*?Display name[\s\S]*?User principal name \(UPN\)[\s\S]*?Local model ID/,"editable assignment targets need individually labeled fields");
assert.match(html,/data-principal-type[\s\S]*?addEventListener\("change"[\s\S]*?data-principal-detail-label[\s\S]*?input\.type=user\?"text":"number"/,"assignment-target detail fields must follow their selected object type");
assert.match(html,/@media \(max-width: 760px\)[\s\S]*?\.principal-list-head \{ display: none; \}[\s\S]*?\.principal-read-cell::before \{ content: attr\(data-label\);/,"assignment-target rows need explicit mobile field labels");
assert.match(html,/\.btn\.icon-only\.small\.scope-row-action \{ width: 32px; min-width: 32px; min-height: 32px; height: 32px; \}/,"device-scope row actions need a professional desktop target size");
assert.match(html,/@media \(max-width: 760px\)[\s\S]*?\.btn\.icon-only\.small\.scope-row-action \{ width: 40px; min-width: 40px; height: 40px; min-height: 40px; \}/,"device-scope row actions need a touch-sized mobile target");
assert.match(html,/@media \(max-width: 760px\)[\s\S]*?\.mobile-entity-card \.btn\.icon-only\.small \{ width: 40px; min-width: 40px; height: 40px; min-height: 40px; \}/,"every compact mobile entity action needs a touch-sized target");
assert.match(html,/class="btn icon-only small ghost scope-row-action" data-edit-device-group=/,"device-scope detail actions must opt into the dedicated target sizing without changing their table placement");
assert.match(html,/editableStateFingerprint[\s\S]*?editModeDirty[\s\S]*?editableStateFingerprint\(editSession\.baseline\)/,"dirty state must compare the draft to its baseline");
assert.match(html,/canonicalizeEditableState[\s\S]*?Object\.keys\(value\)[\s\S]*?\.sort\(\)/,"draft fingerprints must be key-order independent");
assert.doesNotMatch((html.match(/function persist\(\) \{([\s\S]*?)\n  \}/)||[])[1]||"",/meta\.updatedAt\s*=/,"UI persistence must not change the model timestamp");
assert.match(html,/function saveEditMode\([\s\S]*?const buildNext=\(\)=>\{\s*const next=clone\(state\);next\.meta\.updatedAt=new Date\(\)\.toISOString\(\)[\s\S]*?onConfirm:async\(\)=>\{\s*const next=buildNext\(\);/,"only a confirmed and verified model save should update model time");
assert.doesNotMatch(html,/roleId\.startsWith\("entra-"\)/,"role editor routing must use model lookup, not an ID prefix");
assert.match(html,/function settingsForModel[\s\S]*?state\.settings=settingsForModel\(currentSettings,state\)/,"discard and history must preserve valid UI settings separately");
assert.match(html,/id="assignmentDeviceScopeFieldset"[\s\S]*?id:"assignmentDeviceScopeSearch"[\s\S]*?deviceScopes:selectedLocalDeviceScopes[\s\S]*?data-assignment-device-scope/,"device scopes need a bounded searchable multi-select assignment field that does not discard values for unknown target systems");
assert.match(html,/assignmentDeviceScopeOptions[\s\S]*?PRINCIPAL_BROWSER_PAGE_SIZE[\s\S]*?assignmentDeviceScopePageData/,"assignment device-scope selection must render bounded pages over the complete option set");
assert.match(html,/id="assignmentCustomDeviceScope"[\s\S]*?assignmentCustomDeviceScopeAdd[\s\S]*?Custom application scope, added locally and verbatim/,"assignment scope picker must preserve the ability to add exact custom app scopes");
assert.match(html,/importedTargetSystems=\(value\.dataSources\|\|\[\]\)\.filter\(id=>!catalogTargetSystemIds\.has\(id\)\)[\s\S]*?ID is preserved until you deliberately deselect it/,"editing an assignment must preserve imported target-system IDs that are not in the local catalog");
assert.match(html,/assignment\.deviceScopes\?\.length[\s\S]*?Editable device scope \/ custom application scope/,"editable device scopes must feed the interactive graph");
assert.match(html,/const editableLocal=[\s\S]*?legacy=[\s\S]*?assignment\.deviceScopes=/,"legacy local device refs must migrate into the editable typed scope field");
assert.match(html,/deviceScopes:requireArray\(assignment\?\.deviceScopes\?\?\[\],"deviceScopes"/,"strict imports must accept legacy projects before deviceScopes existed");
assert.match(html,/retainedDeviceScopeRefs=clone\(value\.deviceScopeRefs\|\|\[\]\)\.filter[\s\S]*?retainedScopeRefs=clone\(value\.scopeRefs\|\|\[\]\)\.filter[\s\S]*?retainedRawAppScopeIds=clone\(value\.rawAppScopeIds\|\|\[\]\)\.filter/ ,"saving typed device scopes must retain structured evidence unless its exact scope was explicitly deselected");
assert.match(html,/const details=session\.events\.map[\s\S]*?next\.audit=\[summary,\.\.\.details/,"saved drafts must retain detailed audit events in the verified revision");
assert.match(html,/catalogOverrides[\s\S]*?data-workload-name[\s\S]*?data-permission-label/,"displayed workload and permission labels need local editors");
assert.match(html,/function processImportFile\([\s\S]*?if\(!runtime&&!editModeActive\(\)\)/,"design imports must require edit mode");
assert.match(html,/function openRejectedImportAssessment[\s\S]*?Correct data import[\s\S]*?downloadImportDiagnostics[\s\S]*?importCorrectionText[\s\S]*?retryCorrectedImport[\s\S]*?openLocalImportRescue/,"rejected imports need diagnostics, an in-app correction retry and an explicitly bounded local rescue path");
assert.match(html,/function prepareLocalImportRescue[\s\S]*?local-rescue-never-authoritative[\s\S]*?tenantWrite:false[\s\S]*?deletionAuthority:false[\s\S]*?originalTrustNotInherited:true/,"local import rescue must never inherit trust, deletion authority or tenant write capability");
assert.match(html,/unresolved-defender-role-definition[\s\S]*?unresolved-entra-role-definition[\s\S]*?data-recovery-role[\s\S]*?data-recovery-scope/,"orphan role assignments and unresolved scopes must reach explicit recovery decisions instead of being dropped");
assert.match(html,/file\.too-large[\s\S]*?openRejectedImportAssessment[\s\S]*?file\.read-failed/,"file-size and read failures must open the self-service error center instead of ending in a toast-only dead end");
assert.match(html,/project-contract-no-deletion-authority[\s\S]*?authoritative:false[\s\S]*?sourceStatus:"partial"/,"schema-valid browser project files must remain non-authoritative because their contract has no deletion authority");
assert.match(html,/DefenderRbacRuntime\.importTrust\.assessImportText[\s\S]*?if\(!assessment\.valid\)[\s\S]*?result\.authoritative=assessment\.authoritative===true/,"browser JSON imports must use the bundled shared trust assessment before normalization or authority decisions");
assert.match(html,/authoritativeCollections=runtime&&result\.authoritative===true\?\(result\.availableCollections\|\|\[\]\):\[\]/,"runtime deletion planning must require explicit validated authority");
assert.match(html,/applyReviewedImport\(next,result,plan,resolutions,\{authoritative:result\.authoritative===true,sourceName:observationSourceName,observation\}\)[\s\S]*?problem=projectStateProblem\(updated\);\s*if\(problem\)\{[^\n]*return false;\}[\s\S]*?try\{await backupCurrentRuntimeSource\(\);\}\s*catch\(error\)\{[^\n]*Update aborted[^\n]*return false;\}\s*\}\s*state=updated;/,"runtime refresh must validate its result and stop when its recovery point fails before it replaces the state, and must never synthesize deletion authority");
assert.match(html,/id="refreshInput"/,"runtime snapshot refresh needs a dedicated read-only file input");
assert.match(html,/function handleRuntimeRefreshFile/,"runtime snapshot refresh needs a dedicated handler");
assert.match(html,/runtimeRefreshAction=bffMode\?"refresh-read-only-bff":"refresh-file"[\s\S]*?data-action="\$\{runtimeRefreshAction\}"/,"runtime snapshot refresh must expose a source-specific UI action");
assert.match(html,/function openGuidedImportReview[\s\S]*?data-import-resolution/,"imports need guided per-record decisions");
assert.match(html,/function openGuidedImportReview[\s\S]*?Conflicts still open/,"imports must block unresolved conflicts");
assert.match(html,/reviewEntries=plan\.entries[\s\S]*?"retained"[\s\S]*?Not observed in the latest data state[\s\S]*?Safely retained/,"non-authoritative absences must be visible as non-deletable object-level review entries");
assert.match(html,/function applyReviewedImport[\s\S]*?observation[\s\S]*?applyImportPlan/,"runtime imports must pass a closed source-observation context into the shared application plan");
assert.match(html,/function retainedSourceEvidenceMarkup[\s\S]*?not confirmed as current/,"retained live objects must expose their source-presence uncertainty across views");
assert.match(html,/detailQueue=tenants\.slice\(0,detailTarget\)[\s\S]*?client\.tenant\(tenant\.tenantId\)[\s\S]*?Promise\.all\(Array\.from\(\{length:Math\.min\(4,detailQueue\.length\)/,"MSSP tenant details must hydrate progressively with bounded concurrency after the portfolio opens");
assert.match(html,/Loading tenant overview[\s\S]*?confirmLabel:"Cancel retrieval"[\s\S]*?readOnlyBffOperationToken\+=1/,"live BFF loading dialogs must invalidate superseded UI results when cancelled");
assert.doesNotMatch(html,/confirmLabel:"Discard result"/,"a loading dialog has no result yet; its action cancels the fetch");
assert.match(html,/result\.availableCollections=\[\];[\s\S]*?file-snapshot-authority-unverified/,"unvalidated browser file snapshots must never authorize silent deletions");
assert.match(html,/function tenantSnapshotTemplate\([\s\S]*?status:"partial"[\s\S]*?sha256:/,"the unsigned downloadable snapshot template must remain non-authoritative");
assert.match(html,/defender-rbac-signed-tenant-snapshot[\s\S]*?snapshot:verify[\s\S]*?the browser does not trust any key/,"signed snapshot envelopes must fail closed until an external key verification has happened");
assert.match(html,/PROJECT_ENVELOPE_VERSION = 2[\s\S]*?kind:PROJECT_ENVELOPE_KIND[\s\S]*?producer:/,"project JSON exports need a versioned producer envelope");
assert.match(html,/const exportActions=new Set\([\s\S]*?Draft still open/,"exports must reject an open draft");
assert.match(html,/symbol id="i-undo"[\s\S]*?a9 9 0 1 1/,"undo icon needs a clear circular arrow");
assert.match(html,/symbol id="i-moon"[\s\S]*?fill="currentColor"/,"dark-mode icon needs a high-contrast silhouette");
assert.doesNotMatch(html,/id="appearanceBtn"/,"appearance configuration must not remain in the global header");
assert.match(html,/Generate custom application[\s\S]*?data-action="open-appearance"/,"appearance configuration must remain in Data import and output");
assert.match(html,/id="appBrand"[\s\S]*?id="brandMark"[\s\S]*?id="brandTitle"[\s\S]*?id="brandSubtitle"/,"every displayed brand field needs a stable editable target");
assert.match(html,/<link id="appFavicon" rel="icon" type="image\/svg\+xml" href="data:image\/svg\+xml,[^"]+">/,"the standalone app needs a self-contained default favicon");
assert.match(html,/function defaultBrandSvg\(\) \{ return `<svg viewBox="0 0 128 128"[\s\S]*?M52 24C60 21 68 26 72 24/,"the integrated app icon must use the cockatoo mark");
assert.match(html,/function applyFavicon\(targetDocument,appearance\)[\s\S]*?sanitizeLogoDataUrl\(appearance\?\.logoDataUrl\)[\s\S]*?custom\|\|DEFAULT_FAVICON_DATA_URL/,"appearance customization must override the favicon and restore the orangutan default");
assert.match(html,/\.brand-mark img \{[^}]*object-fit: contain;[^}]*filter: grayscale/,"custom logos must remain bounded and monochrome");
assert.match(html,/\.brand-title \{[^}]*text-overflow: ellipsis;[^}]*white-space: nowrap;/,"a long configured app name must not overflow the header");
assert.match(html,/\.brand-subtitle \{[^}]*-webkit-line-clamp: 2;[^}]*overflow: hidden;/,"a long configured subtitle must stay bounded to two clamped lines instead of being cut mid-word on one");
assert.match(html,/\.view \{ width: 100%; max-width: none; margin: 0; \}/,"every primary workspace must use the available desktop width");
assert.match(html,/\.overview-view \{ width: 100%; max-width: none; \}/,"the overview must not reintroduce a narrower desktop limit");
assert.doesNotMatch(html,/\.view\.matrix-view\s*\{/,'full-width layout must not remain a matrix-only exception');
assert.match(html,/function renderMatrix\(\)[\s\S]*?<section class="view matrix-view">/,"the roles and permissions matrix needs the wide-view layout");
assert.doesNotMatch(html,/writing-mode:\s*vertical-rl/,"matrix permission labels must not require vertical reading");
assert.match(html,/\.perm-head-label \{[^}]*transform: rotate\(-35deg\);[^}]*transform-origin: left bottom;/,"matrix permission labels need a restrained readable angle");
assert.match(html,/\.matrix \.perm-head \{ width: 64px; min-width: 64px;[\s\S]*?\.info-trigger\.perm-head-info \{ width: 32px; min-width: 32px;/,"angled permission headers need stable columns and dedicated info targets");
assert.match(html,/\.perm-head-label \{[^}]*inset-inline-start: 14px;[\s\S]*?\.perm-head-info \{[^}]*inset-inline-start: 0;[\s\S]*?\.info-trigger\.perm-head-info \{[^}]*width: 32px;[^}]*\}/,"matrix help controls must share a clear visual anchor with their angled labels");
assert.doesNotMatch(html,/\.info-trigger\.perm-head-info[^}]*translateX/ ,"matrix help controls must not rely on a detached centering transform");
assert.match(html,/const infoButton = \([^\n]+data-info-trigger[^\n]+aria-haspopup="dialog"[^\n]+aria-controls="appInfoPopover"/,"semantic help needs a reusable accessible info trigger");
assert.match(html,/id="appInfoPopover" role="dialog" aria-modal="false"[\s\S]*?id="infoPopoverMeta"/,"clickable help needs one structured non-modal popover");
assert.match(html,/function resolveInfoModel\(trigger\)[\s\S]*?kind==="permission"[\s\S]*?Catalog path[\s\S]*?Data sources[\s\S]*?complete path of role, assignment target, data source, and scope/,"permission help must expose structured semantics rather than one long tooltip line");
assert.match(html,/class="perm-head-label" data-tooltip-title=[\s\S]*?data-tooltip-meta=[\s\S]*?data-tooltip-copy=[\s\S]*?infoButton\(\{kind:"permission"/,"every matrix heading needs structured hover content and a clickable info path");
assert.match(html,/document\.addEventListener\("click",event=>\{[^\n]*\[data-info-trigger\][^\n]*openInfoPopover\(trigger\)/,"info triggers need delegated click support for dynamically rendered views");

assert.match(html,/function createEmptyState\(options=\{\}\)/,"neutral clean-start factory missing");
assert.match(html,/const base = createEmptyState\(\{theme:input\.settings\?\.theme,appearance:input\.appearance\}\)/,"project normalization must use the neutral base instead of demo data");
assert.match(html,/tenantId:String\(input\.meta\?\.tenantId\?\?base\.meta\.tenantId\)/,"an intentionally empty tenant id must survive normalization");
assert.match(html,/function promptCleanStart\([\s\S]*?cleanStartConfirm[\s\S]*?createEmptyState\([\s\S]*?commit\("Empty project prepared"/,"clean start needs protected draft and explicit confirmation");
assert.match(html,/function promptDeleteAllSnapshots\([\s\S]*?deleteSnapshotsConfirm[\s\S]*?applyVersionMutation\(\{type:"clear",expectedSnapshotIds:snapshots\.map\(snapshot=>snapshot\.id\)\},\{rebase:false\}\)/,"all versions need a separate irreversible, conflict-safe confirmed deletion");
assert.match(html,/data-action="clean-start"[\s\S]*?data-action="clear-snapshots"/,"clean start and full snapshot deletion must be reachable from audit UI");
assert.match(html,/No device scopes modeled yet[\s\S]*?data-action="new-device-group"[\s\S]*?data-nav="io"/,"empty device scopes need create and import paths");

const appearanceStart=html.indexOf("  const APPEARANCE_PRESETS = {");
const appearanceEnd=html.indexOf("\n  function createDemoState()",appearanceStart);
assert.ok(appearanceStart>=0&&appearanceEnd>appearanceStart,"appearance/base-state helper block missing");
const appearanceApi=new Function(`const SCHEMA_VERSION="1.1.0";const APP_RELEASE="0.3.0";const PERMISSION_CATALOG_DATE="2026-12-27";const dataSources=${JSON.stringify(officialDataSourceNames.map((name,index)=>({id:`source-${index}`,activation:"active"})))};${html.slice(appearanceStart,appearanceEnd)};return {normalizeAppearance,createEmptyState,applyFavicon};`)();
const emptyState=appearanceApi.createEmptyState({theme:"dark",tenantName:"New organization",tenantId:""});
assert.equal(emptyState.settings.theme,"dark");
assert.equal(emptyState.meta.tenantId,"");
assert.deepEqual([emptyState.roles,emptyState.principals,emptyState.deviceGroups,emptyState.importedEntraRoles],[[],[],[],[]]);
assert.ok(Object.values(emptyState.workloads).every(workload=>workload.active===false),"clean state must not silently activate demo workloads");
assert.doesNotMatch(JSON.stringify(emptyState),/contoso|role-tier2|grp-soc/i,"clean state must not retain demo identities or selections");
const normalizedAppearance=appearanceApi.normalizeAppearance({appName:"  Customer RBAC  ",subtitle:"Portal",colorPreset:"slate",defaultTheme:"dark"},{strict:true});
assert.equal(normalizedAppearance.appName,"Customer RBAC");
assert.equal(normalizedAppearance.defaultTheme,"dark");
assert.equal(normalizedAppearance.colorPreset,"slate");
assert.equal(appearanceApi.normalizeAppearance({logoDataUrl:"javascript:alert(1)"}).logoDataUrl,"","external or executable logo sources must be rejected");
const faviconAttributes={};
const faviconDocument={querySelector:selector=>selector==="#appFavicon"?{setAttribute:(name,value)=>{faviconAttributes[name]=value;}}:null};
appearanceApi.applyFavicon(faviconDocument,{logoDataUrl:"data:image/png;base64,AA=="});
assert.deepEqual(faviconAttributes,{href:"data:image/png;base64,AA==",type:"image/png"},"a configured logo must also become the favicon");
appearanceApi.applyFavicon(faviconDocument,{logoDataUrl:"javascript:alert(1)"});
assert.equal(faviconAttributes.type,"image/svg+xml","an invalid custom logo must fall back to the integrated favicon type");

assert.match(html,/const EMBEDDED_SEED_ID = "defender-rbac-app-seed"[\s\S]*?const embeddedAppSeedMetadata = inspectEmbeddedAppSeed\(\);[\s\S]*?const STORAGE_KEY = hasEmbeddedAppSeed \? `\$\{STORAGE_PREFIX\}:project` : LEGACY_STORAGE_KEY/,"configured apps need non-sensitive identity metadata and isolated storage without breaking the workspace legacy key");
assert.match(html,/function loadState\([\s\S]*?localStorage\.getItem\(STORAGE_KEY\)[\s\S]*?catch \(error\) \{[\s\S]*?return createRecoveryOnlyProjectPlaceholder\(error\);[\s\S]*?embeddedAppSeed\?\.model[\s\S]*?return createDemoState\(\)/,"valid boot data may fall back to seed or demo, while a corrupt legacy project must return the explicit recovery-only placeholder immediately");
assert.match(html,/let versionSnapshots = null;[\s\S]*?function activateVersionRecovery\(recovery\) \{[\s\S]*?versionSnapshots=null;[\s\S]*?function getSnapshots\(\) \{[\s\S]*?!Array\.isArray\(versionSnapshots\)[\s\S]*?recovery-required/,"a corrupt version store must use an explicit non-list in-memory sentinel instead of impersonating an empty version list");
assert.match(html,/function renderRecoveryOnlyWorkspace\(\)[\s\S]*?data-recovery-only="true"[\s\S]*?neither project content nor a supposedly empty version list[\s\S]*?function renderApp\(\)[\s\S]*?recoveryGateActive\?renderRecoveryOnlyWorkspace\(\)/,"recovery must replace, not decorate, every normal project and version view");
assert.match(html,/const recoveryGateActive=recoveryOnlyState\.active;[\s\S]*?if\(recoveryGateActive\)[\s\S]*?closeModal\(\{preserveEntityRoute:true\}\)[\s\S]*?closeRoleDrawer\(\{force:true\}\)/,"recovery activation must close already-open normal data surfaces");
assert.match(html,/function applyEntityLocationRoute\([\s\S]*?if\(recoveryOnlyState\.active\)[\s\S]*?history\.replaceState\(\{view:"overview",recoveryOnly:true\}[\s\S]*?return;/,"deep-linked entity surfaces must stay closed during recovery-only mode");
assert.match(html,/function handleAction\(action\)[\s\S]*?browserRecoveryActionAllowed\(recoveryOnlyState,action\)/ ,"delegated actions must fail closed outside the recovery action allowlist");
assert.match(html,/function downloadBlob\([\s\S]*?recoveryOnlyState\.blocksRegularExports&&!recoveryExportAllowed/ ,"direct download helpers must fail closed outside the recovery export allowlist");
assert.match(html,/function projectRecoveryMarkup\(\)[\s\S]*?projectRawExported\?"":`disabled aria-disabled="true"`[\s\S]*?function snapshotRecoveryMarkup\(\)[\s\S]*?versionRawExported\?"":`disabled aria-disabled="true"`/ ,"recovery decisions must remain disabled until their matching raw export has completed");
assert.match(html,/async function bootstrapApplication\(\)[\s\S]*?readPurgeInterlock\(\)[\s\S]*?embeddedAppSeed=readEmbeddedAppSeed\(embeddedAppSeedMetadata\)/,"the purge generation must be read before embedded tenant data is parsed");
assert.match(html,/script id="appRuntime"[\s\S]*?function capturePristineAppShell\([\s\S]*?root\.querySelectorAll\(`#\$\{EMBEDDED_SEED_ID\}`\)/,"app export needs a stable runtime and pristine shell without recursive seeds");
assert.match(html,/function buildConfiguredAppHtml\([\s\S]*?type="application\/json"|seed\.type="application\/json"/,"configured application data must use a non-executable JSON seed");
assert.match(html,/function buildConfiguredAppHtml\([\s\S]*?seed\.dataset\.instanceId=envelope\.instanceId/,"configured applications must expose only their non-sensitive storage identity before the purge gate");
assert.match(html,/function buildConfiguredAppHtml\([\s\S]*?offlineConnectSource=\["connect-src","'none'"\]\.join\(" "\)[\s\S]*?csp\.content=csp\.content\.replace\([\s\S]*?offlineConnectSource/,"configured application exports must force the offline no-network CSP even when created from the hosted build");
assert.match(html,/function exportConfiguredAppHtml\([\s\S]*?crypto\?\.randomUUID[\s\S]*?buildConfiguredAppHtml[\s\S]*?text\/html/,"each configured application export needs a fresh isolated identity and complete HTML document");
assert.match(html,/Generate custom application[\s\S]*?data-action="open-appearance"[\s\S]*?data-action="export-app-html"/,"application builder must expose appearance and full app export separately from the static report");
assert.match(html,/Typed templates for data import[\s\S]*?data-action="download-template"[\s\S]*?data-action="download-project-template"[\s\S]*?data-action="download-graph-template"[\s\S]*?data-action="download-snapshot-template"/,"all supported import contracts need downloadable templates");
assert.match(html,/function importFromCsv[\s\S]*?readRoleCsv[\s\S]*?"Data source IDs"[\s\S]*?"Device scopes"/,"CSV template and importer must retain stable IDs and typed scopes");
assert.match(html,/data-copy-value[\s\S]*?function copyExactValue[\s\S]*?navigator\.clipboard/,"exact identifiers need a delegated copy workflow");
assert.match(html,/const blockStaleNativeTransfer=event=>[\s\S]*?addEventListener\("copy",blockStaleNativeTransfer,true\)[\s\S]*?addEventListener\("cut",blockStaleNativeTransfer,true\)[\s\S]*?addEventListener\("dragstart",blockStaleNativeTransfer,true\)/,"native copy, cut, and drag paths must share the purge generation gate");
assert.match(html,/function initializeVersionPersistence\([\s\S]*?loaded\.status==="empty"&&legacyMigrationAllowed/,"cancelled purge generations must preserve valid legacy version migration");
assert.match(html,/async function acceptProjectRecovery\([\s\S]*?withLocalDataExecutionLock\("shared"[\s\S]*?The status of the protected deletion changed during recovery/,"project recovery acceptance must share the purge execution lock and recheck its generation");
assert.match(html,/function queueProjectRepositorySave\(project,\{reportFailure=true\}=\{\}\)[\s\S]*?projectOperationGeneration\+=1;[\s\S]*?repositorySaveChain=/,"project saves must invalidate external project loads before entering the save chain");
assert.match(html,/function queueExternalProjectResetCheck\(\{projectResetSignal=false\}=\{\}\)[\s\S]*?const refreshGeneration=projectOperationGeneration;[\s\S]*?await repositorySaveChain\.catch\(\(\)=>null\);[\s\S]*?if\(refreshGeneration!==projectOperationGeneration\)return;[\s\S]*?const refreshRepository=projectRepository;[\s\S]*?await refreshRepository\.load\(\)[\s\S]*?!projectRefreshIsCurrent\(refreshGeneration,refreshRepository\)\)return;/,"external project refreshes must capture their generation before waiting and discard a load result when a project mutation or repository replacement overtakes it");
assert.match(html,/projectResetSignal\)\{projectSaveConflict=\{project:clone\(state\)[\s\S]*?phase:"external-project-reset"[\s\S]*?The local state was not overwritten/,"a signaled project reset must become an exportable save conflict instead of impersonating a full purge");
assert.match(html,/function handleExternalProjectResetSignal\(\)[\s\S]*?projectOperationGeneration\+=1;[\s\S]*?queueExternalProjectResetCheck\(\{projectResetSignal:true\}\)/,"a project reset signal must invalidate older loads before scheduling its verified check");
assert.match(html,/message\.type==="project-reset"\)\{handleExternalProjectResetSignal\(\);return;\}[\s\S]*?queueExternalVersionRefresh\(\{reopen:message\.type==="reset"\}\)/,"project reset signals must use the existing channel without changing the version-reset path");
assert.equal((html.match(/notifyVersionPeers\("project-reset"\)/g)||[]).length,2,"successful and partially completed project recovery resets must both notify peer tabs");
const projectRefreshGuardSource=html.match(/const projectRefreshIsCurrent = \(generation,repository\) => [^;]+;/)?.[0];
assert.ok(projectRefreshGuardSource,"project refresh generation guard missing");
const projectRefreshGuard=new Function(`let projectOperationGeneration=4;let projectRepository={id:"A"};${projectRefreshGuardSource}return {current:(generation,repository)=>projectRefreshIsCurrent(generation,repository),repository:()=>projectRepository,advance:()=>{projectOperationGeneration+=1;},replace:()=>{projectRepository={id:"B"};}};`)();
const guardedRepository=projectRefreshGuard.repository();
assert.equal(projectRefreshGuard.current(4,guardedRepository),true,"matching generation and repository must be current");
projectRefreshGuard.advance();
assert.equal(projectRefreshGuard.current(4,guardedRepository),false,"a project mutation must stale an in-flight external load");
projectRefreshGuard.replace();
assert.equal(projectRefreshGuard.current(5,guardedRepository),false,"a repository-handle replacement must stale an in-flight external load");
assert.doesNotMatch(html,/<datalist\b|\slist="(?:matrix|scope|entra|graph)SearchOptions"/,"native datalists must not impersonate multi-select filters");
assert.match(html,/function multiSelectFilter\([\s\S]*?data-multi-filter-option[\s\S]*?data-multi-filter-apply/,"reusable filters need explicit checkbox multi-selection and apply action");
assert.match(html,/summary=single\?\.label\|\|\(!selected\.length\?allLabel:label\)[\s\S]*?multi-filter-count/,"multi-select summaries must not duplicate the selected count");
assert.match(html,/data-multi-filter data-transient-picker[\s\S]*?aria-expanded="false"/,"multi-select pickers need an explicit transient and expanded state");
assert.match(html,/id="graphRolePicker" data-transient-picker[\s\S]*?class="btn picker-summary"/,"graph role selection must use the same mediated picker summary");
assert.match(html,/document\.addEventListener\("pointerdown"[\s\S]*?details\[data-transient-picker\]\[open\][\s\S]*?!picker\.contains\(target\)\)picker\.open=false/,"open search and selection windows must close on outside interaction");
assert.match(html,/data-transient-search[\s\S]*?aria-controls="graphIndexResults"[\s\S]*?id="graphIndexResults"/,"indexed graph search needs a mediated transient results panel");
assert.match(html,/!search\.contains\(target\)[\s\S]*?graphSearchResultsOpen=false[\s\S]*?panel\.hidden=true/,"indexed search results must close on outside interaction without clearing the query");
assert.match(html,/event\.key==="Escape"[\s\S]*?details\[data-transient-picker\]\[open\][\s\S]*?picker\.open=false/,"transient pickers must close with Escape before dialogs");
assert.match(html,/\.multi-filter\.align-end \.multi-filter-popover\s*\{[^}]*inset-inline-end:\s*0/s,"multi-select popovers need a collision-aware end alignment");
assert.match(html,/getBoundingClientRect\(\)\.right>innerWidth-12/s,"multi-select filters must measure collisions at the viewport edge");
for(const key of ["matrixRoleIds","matrixSources","matrixWorkloads","scopeGroupIds","entraRoleIds","entraCategories"]){
  assert.match(html,new RegExp(`settingKey:\"${key}\"`),`multi-select filter missing for ${key}`);
}
assert.match(html,/id="matrixSearch" type="search"[\s\S]*?id="scopeSearch" type="search"[\s\S]*?id="entraSearch" type="search"/,"data-heavy views need distinct full-text search fields");
assert.match(html,/\.matrix-legend \{ display: grid; grid-template-columns: repeat\(auto-fit,minmax\(min\(100%,200px\),1fr\)\)/,"matrix legend must reflow without overflowing");
assert.match(html,/\.legend-context \{ grid-column: 1 \/ -1;/,"legend context needs a dedicated row");
assert.match(html,/\.legend-mark \{[^}]*white-space: nowrap;[\s\S]*?\.legend-mark\.read-manage \{ width: 36px;/,"compound grant symbols must remain readable and unbroken");
assert.match(html,/\.graph-role-popover \{[^}]*grid-template-rows: auto auto auto minmax\(0,1fr\) auto;[^}]*max-height: min\(480px,calc\(100dvh - 180px\)\);[^}]*overflow: hidden;/,"graph role picker needs bounded sections instead of one scrolling wall");
assert.match(html,/\.graph-role-list \{[^}]*max-height: min\(320px,42dvh\);[^}]*overflow: auto;/,"only graph role options should scroll");
const overviewMarkup=html.slice(html.indexOf("  function renderOverview()"),html.indexOf("  function roleSearchDocument"));
assert.doesNotMatch(overviewMarkup,/overview-finding-index[^\n]*padStart/,"visible finding ordinals must not use leading zeroes");
assert.match(overviewMarkup,/class="overview-finding-index">\$\{findingOffset\+index\+1\}/,"finding lists must render natural one-based ordinals");
assert.match(overviewMarkup,/class="overview-metrics"[\s\S]*?\$\{coveredSources\}<span class="overview-metric-unit"> of \$\{dataSources\.length\}<\/span>/,"overview metrics must use the actual data-source catalog as their denominator");
assert.doesNotMatch(overviewMarkup,/aria-valuemax="12"|\/12/,"overview must not present an arbitrary role-count target");
assert.match(overviewMarkup,/role="progressbar"[\s\S]*?aria-valuemax="\$\{item\.total\}"[\s\S]*?\$\{item\.granted\}\/\$\{item\.total\}/,"permission coverage must expose its real denominator visibly and semantically");
assert.match(overviewMarkup,/stateWarning=dataStateWarning\(syncStatus\)[\s\S]*?signalTitle=stateWarning\?\.title\|\|\([\s\S]*?signalCopy=stateWarning\?\.copy\|\|\(/,"overview must prioritize incomplete collection state over a reassuring model assessment");
assert.match(overviewMarkup,/actual:"Local actual-state capture",review:"Local review view"/,"overview must not collapse actual and review modes into a target-model label");
assert.match(html,/EVIDENCE_DIMENSION_LABELS=Object\.freeze\(\{schema:"Schema",semantics:"Semantics",authenticity:"Authenticity and integrity",completeness:"Completeness",authority:"Deletion authority",freshness:"Freshness"\}\)[\s\S]*?evidenceHealth\.dimensions\.map/,"collection completeness, provenance, and deletion authority must remain separate evidence claims");
assert.match(overviewMarkup,/syncNeedsAttention[\s\S]*?refresh-read-only-bff[\s\S]*?refresh-file[\s\S]*?Retrieve current data[\s\S]*?Refresh data state/,"an incomplete read-only collection needs a source-specific immediate refresh action");
assert.match(overviewMarkup,/catalogSourceIds=new Set[\s\S]*?coveredSources=\[\.\.\.assignedSourceIds\]\.filter\(id=>catalogSourceIds\.has\(id\)\)\.length[\s\S]*?unknownAssignedSources/,"future source IDs must not inflate the known-catalog coverage denominator");
assert.match(overviewMarkup,/unrestrictedGroups=state\.deviceGroups\.filter\(deviceGroupIsOpen\)[\s\S]*?scopeBadgeClass=!hasScopeData\?"":unrestrictedGroups\.length\?"red":unknownAccessCount\?"amber":"green"/,"scope protection state must follow unprotected groups even when they contain zero devices");
assert.match(overviewMarkup,/findingBadgeLabel=syncNeedsAttention\?"Data situation open"[\s\S]*?Model review limited/,"the finding panel must not emit an all-clear for an incomplete source");
assert.match(overviewMarkup,/class="overview-metrics" role="group" aria-label="Model metrics"/,"overview metrics need an exposed group name");
assert.match(overviewMarkup,/class="risk-count"><span class="sr-only">Affected objects: <\/span>\$\{risk\.count\}/,"finding counts need reliable visible and screen-reader text");
assert.match(html,/const headerSaveStatus=[\s\S]*?\{failed:"#i-alert",editing:"#i-edit",session:"#i-alert",runtime:"#i-lock",saved:"#i-check"\}\[headerSaveStatus\]/,"the header icon must describe only the save state and never show a success icon for locked, conflicting or session-only storage");
assert.match(html,/const freshness=\$\("#dataFreshness"\)[\s\S]*?\["partial","stale","failed"\]\.includes\(syncStatus\)[\s\S]*?partial:"Data state incomplete",stale:"Data state stale",failed:"Data retrieval failed"/,"partial, stale and failed data must be stated separately from the save state");
assert.match(html,/\.data-freshness\[data-status="partial"\], \.data-freshness\[data-status="stale"\] \{ color: var\(--risk-2-text\);/,"stale data hints need the AA-compliant amber text token instead of the 2.9:1 signal colour");
assert.doesNotMatch(html,/\.sync-state\[data-status="partial"\], \.sync-state\[data-status="stale"\] \{ color: var\(--amber\); \}/,"the header status text must not use the low-contrast amber signal colour");
assert.match(html,/\.status-beacon\[data-status="partial"\][\s\S]*?\.status-beacon\[data-status="failed"\][\s\S]*?statusBeacon\.dataset\.status=globalSyncStatus/,"sidebar source status must not retain a success beacon for partial, stale, or failed sync");
assert.match(html,/const surface=dark\?"#1a2129":"#ffffff"/,"appearance soft colors must derive from the current dark surface token");
assert.doesNotMatch(html,/class="mini-ring"/,"ambiguous duplicate KPI rings must not be rendered");
assert.match(html,/\.drawer \{[^}]*width: min\(940px, 96vw\);[^}]*height: 100dvh;/,"role editor must use available desktop space");
assert.match(html,/\.modal\[data-size="workspace"\] \{ width: min\(1240px, 97vw\); \}/,"workspace dialogs need a wide bounded size");
assert.match(html,/settingsTabsMarkup[\s\S]*?data-settings-pane="workloads"[\s\S]*?data-settings-pane="principals"[\s\S]*?data-settings-pane="permissions"/,"long work-context editing must be segmented instead of one scroll wall");
assert.match(html,/\.settings-workload-grid \{ display: grid; grid-template-columns: repeat\(2,minmax\(0,1fr\)\)/,"workload editing must use the width of workspace dialogs");
assert.match(html,/\.copy-tag \.badge \{[^}]*height: 32px;[\s\S]*?\.copy-tag \.copy-trigger \{[^}]*height: 32px;/,"tag value and copy action must share one height");
assert.match(html,/\.copy-list \{ display: flex; flex-wrap: wrap; align-items: flex-start;/,"multiple copy controls need a left-aligned wrapping group that keeps each action adjacent to its value");
assert.match(html,/\.copy-list \.copy-tag \{ width: auto; max-width: 100%; \}/,"copy tags must use their content width instead of pushing the copy action to the far edge");
assert.match(html,/class="data-table-wrap" role="region" aria-label="Show the complete table of prioritized Defender device scopes" tabindex="0"/,"scrollable device-scope tables must be keyboard focusable and named");
assert.match(html,/class="data-table-wrap" role="region" aria-label="Show product capabilities and external boundaries in full" tabindex="0"/,"scrollable capability tables must be keyboard focusable and named");
assert.match(html,/openDeviceGroupReadOnlyModal[\s\S]*?boundedDetailBrowserMarkup\(\{idPrefix:"deviceAclReadonly"[\s\S]*?resultsClass:"device-access-list"[\s\S]*?size:"wide"[\s\S]*?bindBoundedPrincipalBrowser/ ,"device-group details need a wide, searchable, bounded access-list surface");
const copyTokenStart=html.indexOf("  const copyToken");
const copyTokenEnd=html.indexOf("\n  function multiSelectFilter",copyTokenStart);
assert.ok(copyTokenStart>=0&&copyTokenEnd>copyTokenStart,"semantic copy-token helper missing");
const copyTokenMarkup=html.slice(copyTokenStart,copyTokenEnd);
assert.match(copyTokenMarkup,/class="copy-tag[^\"]*"[\s\S]*?copyButton\(/,"copy tokens need a grouped visual value and a real copy button");
assert.doesNotMatch(copyTokenMarkup,/<span class="copy-tag[^\"]*"[^>]*data-copy-value=/,"the visual copy-token wrapper must not impersonate a keyboard-operable control");
const deviceRuleStart=html.indexOf("  function renderDeviceRuleSet");
const deviceRuleEnd=html.indexOf("\n  function openDeviceGroupModal",deviceRuleStart);
assert.ok(deviceRuleStart>=0&&deviceRuleEnd>deviceRuleStart,"structured device matching-rule block missing");
const deviceRuleMarkup=html.slice(deviceRuleStart,deviceRuleEnd);
assert.match(deviceRuleMarkup,/class="device-rule-list"/,"device matching rules need an ordered-list container");
assert.match(deviceRuleMarkup,/class="device-rule-card"/,"each device matching rule needs its own semantic card");
assert.match(deviceRuleMarkup,/rule\.values[\s\S]*?copyToken\(value/,"every raw matching value must have its own exact-copy control");
assert.match(deviceRuleMarkup,/Copy rule as JSON/,"each matching rule needs a lossless JSON copy action");
assert.match(deviceRuleMarkup,/Review the cross-property combination in the tenant/,"multi-property matching must retain its tenant-validation warning");
assert.match(deviceRuleMarkup,/crossProperty=new Set\(rules\.map\([\s\S]*?\)\)\.size>1/,"the cross-property warning must depend on distinct properties, not rule count alone");
assert.doesNotMatch(deviceRuleMarkup,/return explicit\|\|directAcl\|\|!\(group\.accessGroupIds/,"an open device-group ACL must not fan out into every endpoint role");
assert.match(deviceRuleMarkup,/Assignment target ID/,"device access must identify its stable Entra assignment target separately from its display name");
assert.match(deviceRuleMarkup,/copy(?:Token|Field|Inline)\((?:principal|access|item|record)\.id/,"the stable Entra assignment-target ID must be copied from the ID field, never from its display label");
assert.match(html,/id="editModeBtn" aria-label="Edit: Start editing mode"/,"the global header needs the single explicit edit-mode entry point");
assert.doesNotMatch(html,/data-action="enter-edit-mode"/,"views and dialogs must not duplicate the global edit-mode entry point");
assert.equal((html.match(/beginEditMode\(/g)||[]).length,1,"non-header actions must never invoke the edit-mode transition");
const matrixMarkup=html.slice(html.indexOf("  function renderMatrix()"),html.indexOf("\n  function cycleGrant",html.indexOf("  function renderMatrix()")));
assert.doesNotMatch(matrixMarkup,/copyInline\(role\.name/,"matrix role titles must not place a floating copy action beside the display name");
assert.match(matrixMarkup,/copyField\(role\.externalId\|\|role\.templateId\|\|role\.id/,"matrix rows must keep the stable role reference as a compound copy field");
assert.match(html,/principalSummaryMarkup\(group\.accessGroupIds[\s\S]*?bindBoundedPrincipalBrowser\(\{idPrefix:"deviceAclReadonly"[\s\S]*?copyField\(principal\.id,"Copy assignment target ID exactly"\)/,"device ACL summaries must stay bounded while the searchable detail copies each stable principal ID");
assert.match(html,/const hasCopyValue = value => value!=null&&String\(value\)\.trim\(\)!==""/,"copy helpers must reject empty and whitespace-only values");
assert.match(html,/function showCopySuccess\(trigger\)[\s\S]*?use\?\.setAttribute\("href","#i-check"\)/,"copy success must be acknowledged locally at the triggering control");
assert.match(matrixMarkup,/data-grant-action="\$\{immutable\?"detail":"cycle"\}"/,"read-only matrix grants must remain focusable detail actions");
assert.doesNotMatch(matrixMarkup,/const disabled = immutable|class="grant-btn[^\n]*\$\{disabled\}/,"read-only matrix grants must not be disabled controls");
assert.match(html,/id="modalTitle" tabindex="-1"/,"modal heading needs a robust focus fallback");
assert.match(html,/const destructiveConfirm=\/\\bdanger\\b\/\.test\(String\(confirmClass\|\|""\)\);[\s\S]*?'input:not\(\[disabled\]\):not\(\[type="checkbox"\]\)[\s\S]*?const target=destructiveConfirm\?\(\$\("#modalCancelBtn"\)\|\|\$\("#modalTitle"\)\):field\|\|\$\("#modalTitle"\)/,"modal focus must start destructive confirmations on the safe action, skip disabled fields and fall back to its heading");
assert.doesNotMatch(html,/#modalBody button:not\(\[disabled\]\), #modalConfirmBtn:not\(\[disabled\]\)/,"initial dialog focus must never land on an embedded button or the confirm action");
assert.match(html,/--shadow-modal: var\(--shadow\);[\s\S]*?--focus: var\(--interaction\);/,"interactive overlays and copy controls need defined focus and elevation tokens");
assert.match(html,/notice error" role="alert">\$\{icon\("alert","icon-sm"\)\}<div><strong>The application could not be started safely/,"the boot failure notice must preserve the notice icon/content grid and alert semantics");
assert.match(html,/\.sr-only \{[^}]*inset-inline-start: 0;[^}]*clip-path: inset\(50%\);/,"screen-reader labels inside wide tables must not create document overflow");
assert.match(html,/const copyField[\s\S]*?class="copy-field-value"[\s\S]*?copyButton/ ,"exact values need a compound copy field");
assert.doesNotMatch(html,/Permission union[\s\S]{0,500}copy(?:Inline|Tag)\(/,"permission labels and levels must not expose meaningless copy actions");
assert.match(html,/const exportActions=new Set\(\[[^\]]*"export-app-html"/,"configured app export must be blocked while a draft is open");

const jsonScriptStart=html.indexOf("  function jsonForDataScript(value)");
const jsonScriptEnd=html.indexOf("\n  function configuredAppModel()",jsonScriptStart);
assert.ok(jsonScriptStart>=0&&jsonScriptEnd>jsonScriptStart,"safe seed serializer missing");
const jsonForDataScript=new Function(`${html.slice(jsonScriptStart,jsonScriptEnd)};return jsonForDataScript;`)();
const hostileSeed={name:"</script><script>globalThis.compromised=true</script>",separator:"\u2028&"};
const safeSeed=jsonForDataScript(hostileSeed);
assert.doesNotMatch(safeSeed,/<\/script>|<script>|&/,"embedded seed must not contain executable HTML delimiters");
assert.deepEqual(JSON.parse(safeSeed),hostileSeed,"safe seed escaping must preserve the complete model");

const fingerprintStart=html.indexOf("  const canonicalizeEditableState");
const fingerprintEnd=html.indexOf("  const editControlAttrs",fingerprintStart);
assert.ok(fingerprintStart>=0&&fingerprintEnd>fingerprintStart,"draft fingerprint block missing");
const fingerprintApi=new Function(`const clone=structuredClone;let state=null;let editSession=null;${html.slice(fingerprintStart,fingerprintEnd)};return {fingerprint:editableStateFingerprint,dirty:(current,baseline)=>{state=current;editSession={baseline};return editModeDirty();}};`)();
const baseline={meta:{tenantName:"A",updatedAt:"old"},settings:{activeView:"overview"},audit:[{id:"a"}],roles:[{id:"r",permissions:{p:"read"}}]};
const navigationOnly=structuredClone(baseline);navigationOnly.settings.activeView="matrix";navigationOnly.meta.updatedAt="new";navigationOnly.audit.unshift({id:"b"});
assert.equal(fingerprintApi.dirty(navigationOnly,baseline),false,"navigation/audit changes must not dirty the model draft");
const modelChange=structuredClone(baseline);modelChange.roles[0].permissions.p="manage";
assert.equal(fingerprintApi.dirty(modelChange,baseline),true,"role/right changes must dirty the model draft");
const appearanceChange=structuredClone(baseline);appearanceChange.appearance={appName:"Customer RBAC"};
assert.equal(fingerprintApi.dirty(appearanceChange,baseline),true,"appearance changes must be part of the protected model draft");
const reordered={meta:{updatedAt:"elsewhere",tenantName:"A"},settings:{activeView:"graph"},audit:[],roles:[{permissions:{b:"manage",a:"read"},id:"r"}]};
const ordered={meta:{tenantName:"A",updatedAt:"old"},settings:{activeView:"overview"},audit:[],roles:[{id:"r",permissions:{a:"read",b:"manage"}}]};
assert.equal(fingerprintApi.fingerprint(reordered),fingerprintApi.fingerprint(ordered),"object key order must not create a false draft change");
assert.equal(fingerprintApi.fingerprint(structuredClone(baseline)),fingerprintApi.fingerprint(structuredClone(baseline)),"draft fingerprint must be deterministic");

const workloadCatalogMatch=html.match(/const workloadRoleCatalog = (\[[\s\S]*?\n  \]);/);
assert.ok(workloadCatalogMatch,"bundled workload role mapping catalog missing");
const workloadCatalog=JSON.parse(workloadCatalogMatch[1]);
const catalogLevels=new Map([...html.matchAll(/\{ id:"([a-zA-Z.]+)", group:"[^"]+", subgroup:"[^"]+",[^\n]*?levels:\[([^\]]*)\]/g)].map(match=>[match[1],match[2]]));
assert.equal(workloadCatalog.length,67,"workload role mapping catalog must reproduce every published row");
assert.equal(new Set(workloadCatalog.map(row=>row.section)).size,7,"workload role mapping catalog must cover the seven published tables");
for(const row of workloadCatalog){
  assert.ok(row.name&&row.kind&&row.source,`workload mapping row is incomplete: ${JSON.stringify(row)}`);
  assert.ok(Object.keys(row.permissions).length||row.note,`${row.name}: a row without a Unified RBAC equivalent must say why`);
  for(const [id,level] of Object.entries(row.permissions)){
    assert.ok(catalogLevels.has(id),`${row.name}: unknown permission ${id}`);
    assert.ok(catalogLevels.get(id).includes(`"${level}"`),`${row.name}: ${id} does not offer level ${level}`);
  }
}
assert.match(html,/data-workload-section[\s\S]{0,2000}data-workload-role/,"workload role mappings must be rendered as searchable rows");

// Markdown table cells: a backslash must be escaped before the pipe, otherwise
// a value ending in "\" would un-escape the cell separator.
const markdownCellSource=presentationTemplate.match(/function md\(value\) \{ return ([^\n]+?); \}\n/u);
assert.ok(markdownCellSource,"the Markdown cell escaper must stay a single testable expression");
const markdownCell=new Function("value",`return ${markdownCellSource[1]};`);
assert.equal(markdownCell("a|b"),"a\\|b");
assert.equal(markdownCell("a\\|b"),"a\\\\\\|b","a literal backslash must not swallow the pipe escape");
assert.equal(markdownCell("C:\\Temp\\"),"C:\\\\Temp\\\\");
assert.equal(markdownCell("line one\r\nline two"),"line one line two");
assert.equal(markdownCell(null),"");

console.log(`layout/editability e2e ok: ${fixtureDocument.pageCount} standard page, ${largeDocument.pageCount} paginated pages, protected editing and no node or edge collisions`);
