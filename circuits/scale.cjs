// Inputs are deterministic, public, and valid under the synthetic one-AS-per-member fixture.
// The same witness file is reused for timing independent random Groth16 proofs.
const fs = require("node:fs");
const snarkjs = require("snarkjs");
const assert = require("node:assert/strict");
const { performance } = require("node:perf_hooks");

function vector(hash, tag, head, rows) {
    let digest;
    for (let b=0; 10*b<rows.length; b++) {
        const part = rows.slice(10*b,10*b+10);
        const hdr = b === 0 ? head : [digest, b, rows.length];
        digest = hash([tag, ...hdr, ...part, ...Array(10-part.length).fill(0)]);
    }
    return digest;
}

async function fixture(n,k,m,d) {
    const hash = await require("./provider-input.cjs").providerHasher();
    const seq = (len,f) => Array.from({length:len},(_,i) => f(i));
    const input = {
        scope: 2, epoch: 3, context: 4, selectionBlind: 5, stakeBlind: 7,
        evidenceBlind: 8, directory: 9, capBps: 3000,
        node: seq(n,i=>i+1), weight: Array(n).fill(1), salt: seq(n,i=>1000*i+7),
        picked: seq(n,i=>Number(i<k)), branch: seq(n,()=>[]), pick: seq(n,()=>[])
    };
    // Place a bit in the last AS label, exercising upper limbs at large M.
    const limbs = Math.ceil(m/128);
    input.upper = seq(n,i=>seq(limbs,l=>{
        const bit = m-1-(i%m);
        return (Math.floor(bit/128) === l ? 1n<<BigInt(bit%128) : 0n).toString();
    }));
    const encoded = input.upper.map(row=>limbs===1 ? row[0] : hash(row));
    input.selection = vector(hash,1,[input.scope,input.epoch,input.selectionBlind],input.node);
    input.stakes = vector(hash,21,[input.selection,input.context,input.stakeBlind],input.weight);
    input.evidence = vector(hash,5,[input.selection,input.context,input.evidenceBlind],encoded);
    // Construct a prefix of occupied slots, with all-empty subtrees hashed once per height.
    let layer = seq(n,i=>hash([32,input.directory,input.node[i],encoded[i],input.salt[i]]));
    let padding = hash([34,input.directory,0,0,0]);
    for (let h=0; h<d; h++) {
        while (layer.length%4) layer.push(padding);
        for (let i=0; i<n; i++) {
            const j = Math.floor(i/4**h);
            input.branch[i].push(layer.slice(j-j%4,j-j%4+4));
            input.pick[i].push(seq(4,t=>Number(t===j%4)));
        }
        layer = seq(layer.length/4,j=>hash(layer.slice(4*j,4*j+4)));
        padding = hash(Array(4).fill(padding));
    }
    assert.equal(layer.length,1);
    input.routeRoot = layer[0];
    const capacity = Math.floor(252/(2*d));
    input.positions = seq(Math.ceil(n/capacity),b=>
        seq(Math.min(n-b*capacity,capacity),i=>i+b*capacity)
            .reduceRight((agg,slot)=>(agg<<BigInt(2*d))+BigInt(slot),0n).toString());
    const wasm = "trial_js/trial.wasm";
    await snarkjs.wtns.calculate(input,wasm,"trial.wtns");
    // All position words must be bound, including the final truncated word.
    const wc = await require(process.cwd()+"/trial_js/witness_calculator.js")(fs.readFileSync(wasm));
    const wires = await wc.calculateWitness(input,true);
    const pub = [input.scope,input.epoch,input.selection,input.context,input.stakes,input.capBps,
        input.evidence,input.directory,input.routeRoot,...input.positions].map(String);
    assert.deepEqual(wires.slice(1,1+pub.length).map(String),pub);
    fs.writeFileSync("public.json", JSON.stringify(pub));
    const bad = structuredClone(input);
    bad.positions[bad.positions.length-1] = (1n^BigInt(bad.positions.at(-1))).toString();
    await assert.rejects(wc.calculateWitness(bad,true),/Assert Failed/);
    const wide = structuredClone(input);
    wide.upper[0][limbs-1] = "0";
    await assert.rejects(wc.calculateWitness(wide,true),/Assert Failed/);
}

async function run(reps) {
    const vk = JSON.parse(fs.readFileSync("vk.json"));
    const expected = JSON.parse(fs.readFileSync("public.json"));
    const proveMs=[], verifyMs=[], proofBytes=[];
    let sample;
    for (let i=-2; i<reps; i++) {
        const a = performance.now();
        const {proof,publicSignals} = await snarkjs.groth16.prove("proving.zkey","trial.wtns");
        const b = performance.now();
        const ok = await snarkjs.groth16.verify(vk,expected,proof);
        const c = performance.now();
        assert.deepEqual(publicSignals,expected);
        assert.equal(ok,true);
        if (i>=0) {
            proveMs.push(+(b-a).toFixed(3));
            verifyMs.push(+(c-b).toFixed(3));
            proofBytes.push(Buffer.byteLength(JSON.stringify(proof)));
            if (i===0) sample = {vk, publicSignals, proof};
        }
    }
    const peakRssKiB = process.resourceUsage().maxRSS;
    await new Promise(resolve=>process.stdout.write(
        JSON.stringify({proveMs,verifyMs,proofBytes,peakRssKiB,sample}),resolve));
}

async function check(files) {
    let passed=0;
    for (const file of files) {
        const row = JSON.parse(fs.readFileSync(file));
        if (!row.sample) {
            assert(!row.zkeyBytes);
            continue;
        }
        const {vk, publicSignals, proof} = row.sample;
        assert.equal(publicSignals.length,row.public);
        assert.equal(Buffer.byteLength(JSON.stringify(proof)),row.proofBytes[0]);
        assert(await snarkjs.groth16.verify(vk,publicSignals,proof));
        const wrong = [...publicSignals];
        wrong[wrong.length-1]=(BigInt(wrong.at(-1))^1n).toString();
        assert.equal(await snarkjs.groth16.verify(vk,wrong,proof),false);
        passed++;
    }
    console.log("Verified %d stored proofs and rejected %d changed position inputs.",passed,passed);
}

const [mode, ...params] = process.argv.slice(2);
assert(["input","run","check"].includes(mode));
(mode === "input" ? fixture(...params.map(Number)) :
    mode === "check" ? check(params) : run(Number(params[0])))
    .then(()=>process.exit(0)).catch(e=>{ console.error(e); process.exit(1); });
