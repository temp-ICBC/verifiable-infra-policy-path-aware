// Synthetic public rows, with neither a setup nor a signing authority.
// The same labels, keys, salts, weights and commitments enter each variant.
const fs = require("node:fs");
const path = require("node:path");
const assert = require("node:assert/strict");
const snarkjs = require("snarkjs");
const {providerHasher} = require("./provider-input.cjs");

const M = Number(process.argv[2]);
assert([16,172].includes(M));
const common = {directory: 23, capBps: 3000};

function sample(hash, offset, masks) {
    const node = masks.map((_,i) => offset+i+1);
    const mask = masks.map(String);
    const salt = node.map(i => 1000*i+7);
    const leaf = node.map((key,i) => hash([32,common.directory,key,mask[i],salt[i]]));
    return {...common,node,mask,salt,leaf,weight:Array(10).fill(1)};
}

async function circuit(name) {
    const dir = path.join(process.cwd(), name+"-"+M);
    const build = require(path.join(dir, "trial_js/witness_calculator.js"));
    const wc = await build(fs.readFileSync(path.join(dir,"trial_js/trial.wasm")));
    return {
        async check(x, result) {
            const wires = await wc.calculateWitness(x, true);
            const expected = [result,x.directory,x.capBps,...x.node.flat(),...x.leaf.flat(),
                              ...x.weight.flat()];
            assert.deepEqual(wires.slice(1,1+expected.length).map(String),expected.map(String));
            const binary = await wc.calculateWTNSBin(x, true);
            assert.equal(await snarkjs.wtns.check(path.join(dir,"trial.r1cs"),binary),true);
        },
        async reject(x) {
            await assert.rejects(wc.calculateWitness(x, true), /Assert Failed/);
        }
    };
}

function tape(draws) {
    const result = {...common};
    for (const key of ["node","mask","salt","leaf","weight"]) result[key] = draws.map(d => d[key]);
    return result;
}

async function run() {
    const hash = await providerHasher();
    const high = 1n << BigInt(M-1);
    const good = sample(hash,0,[1,2,4,high,1,2,4,high,1,2]);
    const cap = sample(hash,10,[1,2,4,high,1,2,4,high,1,1]);
    // The first four sets intersect pairwise. The remaining two groups
    // are internally identical. No AS appears on more than three rows.
    const group = sample(hash,20,[14,13,11,7,16,16,16,high,high,high]);
    const picked = [1,1,1,1,0,0,0,0,0,0];
    const changed = structuredClone(good);
    changed.mask[3] = "32"; // Still qualifies, but no longer opens the pinned leaf.

    const positive = await circuit("positive");
    await positive.check({...good,picked},1);
    for (const bad of [cap,group,changed]) await positive.reject({...bad,picked});
    await positive.reject({...good,picked:[1,1,1,0,0,0,0,0,0,0]});
    await positive.reject({...good,picked:[1,1,1,0,1,0,0,0,0,0]});

    const exact = await circuit("exact");
    await exact.check(good,1);
    await exact.check(cap,0);
    await exact.check(group,0);
    await exact.reject(changed);

    const full = await circuit("election");
    const losses = [cap,group,cap,group,cap,group,cap];
    await full.check(tape([good,...losses]),1);
    await full.check(tape([...losses,good]),8);
    await full.check(tape([...losses,group]),0);
}
run().then(()=>process.exit(0)).catch(e=>{console.error(e);process.exit(1);});
