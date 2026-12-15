// Persistent worker per circuit. Only one worker proves or verifies at a time.
const {groth16} = require("snarkjs");
const {providerHasher} = require("./provider-input.cjs");
const fs = require("node:fs");
const readline = require("node:readline");
const {performance} = require("node:perf_hooks");
const assert = require("node:assert/strict");

async function samples(variant) {
    const hash = await providerHasher();
    function row(offset, mask, result) {
        const node = mask.map((_,i)=>offset+i+1);
        const salt = node.map(i=>1000*i+7);
        const leaf = node.map((key,i)=>hash([32,23,key,mask[i],salt[i]]));
        const weight = Array(10).fill(1);
        const input = {directory:23,capBps:3000,node,weight,leaf,mask,salt};
        if (variant==="positive") input.picked = [1,1,1,1,0,0,0,0,0,0];
        return {input,signals:[result,23,3000,...node,...leaf,...weight].map(String)};
    }
    const h = 1<<15;
    return {
        pass:row(0,[1,2,4,h,1,2,4,h,1,2],1),
        cap:row(10,[1,2,4,h,1,2,4,h,1,1],0),
        quartet:row(20,[14,13,11,7,16,16,16,h,h,h],0)
    };
}

async function worker(variant) {
    assert(["positive","exact"].includes(variant));
    const data = await samples(variant);
    const vk = JSON.parse(fs.readFileSync("vk.json"));
    const lines = readline.createInterface({input:process.stdin,crlfDelay:Infinity});
    for await (const name of lines) {
        assert(name==="pass" || variant==="exact");
        const {input,signals} = data[name];
        const a = performance.now();
        const {proof,publicSignals} = await groth16.fullProve(input,"trial_js/trial.wasm","trial.zkey");
        const b = performance.now();
        const ok = await groth16.verify(vk,signals,proof);
        const c = performance.now();
        assert.equal(ok,true);
        assert.deepEqual(publicSignals,signals);
        const result = {proveMs:+(b-a).toFixed(3), verifyMs:+(c-b).toFixed(3),
            peakRssKiB:process.resourceUsage().maxRSS,
            proofBytes:Buffer.byteLength(JSON.stringify(proof)),proof,publicSignals};
        process.stdout.write(JSON.stringify(result)+"\n");
    }
}

async function check(file) {
    const record = JSON.parse(fs.readFileSync(file));
    const data = await samples("exact");
    for (const [cell,items] of Object.entries(record.cells)) {
        const [variant,name] = cell.split(".");
        const {vk} = record.variants[variant];
        const {proof,publicSignals} = items.sample;
        assert.deepEqual(publicSignals,data[name].signals);
        assert.equal(Buffer.byteLength(JSON.stringify(proof)),items.proofBytes[0]);
        assert.equal(await groth16.verify(vk,publicSignals,proof),true);
        const changed = [...publicSignals];
        changed[0] = publicSignals[0]==="1" ? "0" : "1";
        assert.equal(await groth16.verify(vk,changed,proof),false);
    }
}
const [mode, file] = process.argv.slice(2);
(mode==="check"?check(file):worker(mode)).then(()=>process.exit(0)).catch(e=>{
    console.error(e);process.exit(1);
});
