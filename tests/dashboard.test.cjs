const test=require("node:test"),assert=require("node:assert/strict");
const {sample,newcomer,analyze,summarize}=require("../dashboard.js");
test("first demo establishes baseline",()=>{assert.deepEqual(summarize(analyze(sample,new Set())),{total:3,newCount:0,known:3,riskCount:2})});
test("new device raises a critical flag",()=>{const d=analyze([...sample,newcomer],new Set(sample.map(x=>x.mac)));assert.equal(summarize(d).newCount,1);assert.equal(d[3].risks[0].severity,"CRITICAL")});
test("import keeps classification",()=>{assert.equal(analyze([{...newcomer,status:"NEW"}])[0].status,"NEW")});
test("reject invalid input",()=>{assert.throws(()=>analyze([{...newcomer,ip:"999.1.1.1"}]));assert.throws(()=>analyze([newcomer,newcomer]))});
