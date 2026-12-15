// Exercise the unchanged Scaled(10,4,256,5) relation with one full private directory.
// Output contains only aggregate checks. The transcript is a laboratory fixture.
const assert = require("node:assert/strict");
const fs = require("node:fs");
const snarkjs = require("snarkjs");
const {providerHasher} = require("./provider-input.cjs");

const width = 128n;
const low = (1n << width) - 1n;
const limbPair = m => [(m & low).toString(), (m >> width).toString()];
const node = i => i + 1;
const salt = i => 1000*i + 7;
const directory = 9;

function tree(hash, rows) {
    const encoded = rows.map(mask => hash(limbPair(mask)));
    const leaves = encoded.map((m, i) => hash([32, directory, node(i), m, salt(i)]));
    const empty = hash([34, directory, 0, 0, 0]);
    while (leaves.length < 1024) leaves.push(empty);
    const layers = [leaves];
    for (let h=0; h<5; h++) {
        const layer = layers[h];
        const parents = [];
        for (let i=0; i<layer.length; i+=4) parents.push(hash(layer.slice(i,i+4)));
        layers.push(parents);
    }
    assert.equal(layers[5].length, 1);
    return {encoded, layers};
}

function opening(hash, rows, {encoded, layers}, {draw, picked, maxLoad}) {
    assert.equal(new Set(draw).size, 10);
    const upper = draw.map(i => limbPair(rows[i]));
    assert(upper.some(row => row[1] !== "0"));
    assert(upper.some(row => row[0] !== "0"));
    const loads = Array.from({length:256}, (_, j) =>
        draw.filter(i => (rows[i] >> BigInt(j)) & 1n).length);
    assert.equal(Math.max(...loads), maxLoad);
    const x = {
        scope:2, epoch:3, context:4, selectionBlind:5, stakeBlind:7, evidenceBlind:8,
        directory, capBps:3000, node:draw.map(node), weight:Array(10).fill(1),
        salt:draw.map(salt), picked, upper, branch:[], pick:[], routeRoot:layers[5][0],
        positions:[draw.reduceRight((word,i) => (word<<10n) + BigInt(i), 0n).toString()]
    };
    x.selection = hash([1, x.scope, x.epoch, x.selectionBlind, ...x.node]);
    x.stakes = hash([21, x.selection, x.context, x.stakeBlind, ...x.weight]);
    x.evidence = hash([5, x.selection, x.context, x.evidenceBlind, ...draw.map(i => encoded[i])]);
    for (let j of draw) {
        const branch = [], pick = [];
        for (let h=0; h<5; h++) {
            branch.push(layers[h].slice(j-j%4,j-j%4+4));
            pick.push([0,1,2,3].map(d => Number(d === j%4)));
            j = Math.floor(j/4);
        }
        x.branch.push(branch);
        x.pick.push(pick);
    }
    return x;
}

async function run() {
    const {rows:raw, labels, positive, capViolation} = JSON.parse(fs.readFileSync(0, "utf8"));
    const rows = raw.map(BigInt);
    assert.equal(rows.reduce((acc,m) => acc|m, 0n), (1n << BigInt(labels))-1n);
    const hash = await providerHasher();
    const t = tree(hash, rows);
    const good = opening(hash, rows, t, positive);
    const bad = opening(hash, rows, t, capViolation);
    assert.equal(good.routeRoot, bad.routeRoot);
    const wasm = fs.readFileSync("trial_js/trial.wasm");
    const build = require(process.cwd()+"/trial_js/witness_calculator.js");
    const wc = await build(wasm);
    async function check(x) {
        const w = await wc.calculateWitness(x, true);
        const pub = [x.scope,x.epoch,x.selection,x.context,x.stakes,x.capBps,
                     x.evidence,x.directory,x.routeRoot,...x.positions];
        assert.deepEqual(w.slice(1,11).map(String), pub.map(String));
        const witness = await wc.calculateWTNSBin(x, true);
        assert.equal(await snarkjs.wtns.check("trial.r1cs", witness), true);
    }
    await check(good);
    // The failed draw has a valid quartet. It passes under the exact relaxed cap.
    assert.equal(capViolation.maxLoad, 4);
    await check({...bad, capBps:4000});
    await assert.rejects(wc.calculateWitness(bad,true), /Assert Failed/);

    // Delete a high-limb membership. Recompute the evidence vector to isolate the
    // old directory opening. A deletion preserves the two monotone predicates.
    const altered = rows.slice();
    const slot = positive.draw.find(i => (rows[i] >> width) && (rows[i] & low));
    assert.notEqual(slot, undefined);
    const high = altered[slot] >> width;
    altered[slot] = (altered[slot] & low) | ((high & (high-1n)) << width);
    const rebuilt = tree(hash, altered);
    const changed = structuredClone(good);
    changed.upper[positive.draw.indexOf(slot)] = limbPair(altered[slot]);
    changed.evidence = hash([5, good.selection, good.context, good.evidenceBlind,
                            ...positive.draw.map(i => rebuilt.encoded[i])]);
    assert.notEqual(changed.evidence, good.evidence);
    assert.notEqual(rebuilt.layers[5][0], good.routeRoot);
    await assert.rejects(wc.calculateWitness(changed,true), /Assert Failed/);
    const adjusted = positive.draw.map(i => altered[i]);
    const maxLoad = Math.max(...Array.from({length:256}, (_, j) =>
        adjusted.filter(m => (m >> BigInt(j)) & 1n).length));
    const fresh = opening(hash, altered, rebuilt, {...positive, maxLoad});
    assert.equal(fresh.evidence, changed.evidence);
    await check(fresh);
    await assert.rejects(wc.calculateWitness({...fresh, routeRoot:good.routeRoot}, true),
                         /Assert Failed/);

    return {positive:{maxLoad:positive.maxLoad, capBps:3000, r1csChecked:true},
            capViolation:{maxLoad:capViolation.maxLoad, capBps:3000, witnessRejected:true,
                          relaxedCapBps:4000, relaxedR1csChecked:true},
            modifiedMask:{staleBranchRejected:true, updatedR1csChecked:true,
                          staleRootRejected:true}};
}

run().then(result => process.stdout.write(JSON.stringify(result), () => process.exit(0)))
     .catch(e => { console.error("RIS circuit check failed at", e.stack.split("\n")
         .find(line => line.includes("ris-witness.cjs:"))); process.exit(1); });
