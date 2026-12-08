import assert from "node:assert/strict";
import { readdirSync, readFileSync, statSync } from "node:fs";
import { dirname, join, relative } from "node:path";
import { fileURLToPath } from "node:url";

const projectRoot=join(dirname(fileURLToPath(import.meta.url)),"..");
const sourceRoot=join(projectRoot,"src");
const forbiddenSink=/\.(?:innerHTML|outerHTML)\s*=|\.insertAdjacentHTML\s*\(/u;

function sourceFiles(directory) {
  return readdirSync(directory).flatMap(name=>{
    const path=join(directory,name),status=statSync(path);
    if(status.isDirectory())return sourceFiles(path);
    return status.isFile()&&/\.(?:html|mjs)$/u.test(name)?[path]:[];
  });
}

export function htmlSinkViolations(source,{fileName="source"}={}) {
  return String(source).split(/\r?\n/u).flatMap((line,index)=>{
    if(!forbiddenSink.test(line))return [];
    const reviewed=fileName.endsWith("src/presentation/index.template.html")
      && line.includes("template.innerHTML=String(html)")
      && line.includes("html-sink-reviewed");
    return reviewed?[]:[{fileName,line:index+1,source:line.trim()}];
  });
}

const violations=sourceFiles(sourceRoot).flatMap(path=>htmlSinkViolations(readFileSync(path,"utf8"),{
  fileName:relative(projectRoot,path).replaceAll("\\","/")
}));
assert.equal(violations.length,0,violations.map(item=>`${item.fileName}:${item.line} ${item.source}`).join("\n"));

const template=readFileSync(join(sourceRoot,"presentation","index.template.html"),"utf8");
assert.match(template,/function createSafeHtmlFragment\(html\)/u,"the reviewed HTML sanitizer helper must remain present");
{
  const blocked=/const BLOCKED_HTML_ELEMENTS="([^"]+)";/u.exec(template)?.[1].split(",")??[];
  for(const element of ["script","iframe","object","embed","base","foreignObject","link","animate","set","animateTransform","animateMotion"]){
    assert.ok(blocked.includes(element),`the HTML sanitizer must remove <${element}> (SVG animation elements can rewrite href to a javascript: URL)`);
  }
}
assert.match(template,/function setSafeHtml\(target,html\)/u,"the replacing safe-render helper must remain present");
assert.match(template,/function appendSafeHtml\(target,html\)/u,"the appending safe-render helper must remain present");
assert.equal(htmlSinkViolations('target.innerHTML=`<img src=x onerror="alert(1)">`;',{fileName:"src/example.mjs"}).length,1,"the gate must reject an intentionally unsafe direct sink");

console.log("html sink gate ok");
