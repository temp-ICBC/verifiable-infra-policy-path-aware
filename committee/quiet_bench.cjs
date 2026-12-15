// Warm verification only. Input reconstruction and I/O are outside the timer.
const assert = require("node:assert/strict");
const { readFileSync } = require("node:fs");
const { createRequire } = require("node:module");
const { performance } = require("node:perf_hooks");
const fromCircuit = createRequire(require.resolve("../circuits/first-draw.cjs"));
const { groth16 } = fromCircuit("snarkjs");
const { validateProof } = fromCircuit("./committee-proof.cjs");
const { fieldId } = fromCircuit("./demo-runtime.cjs");

function pack({ first, directory, capBps, draws }) {
    const rows = draws.flat();
    return [String(first), fieldId("directory", directory), String(capBps),
        ...rows.map(r => fieldId("node", r.key)), ...rows.map(r => r.leaf),
        ...rows.map(r => r.weight)];
}

async function main() {
    const { vk, cases } = JSON.parse(readFileSync(0, "utf8"));
    assert.equal(vk.nPublic, 243);
    const records = cases.map(({ statement, signals, proof }) => ({
        signals: statement ? pack(statement) : signals, proof,
    }));
    assert.equal(new Set(records.map(r => r.signals[1])).size, records.length);
    for (const { signals } of records) assert.equal(signals.length, vk.nPublic);
    async function verify({signals, proof}) {
        const start = performance.now();
        validateProof(proof);
        assert(await groth16.verify(vk, signals, proof));
        return performance.now() - start;
    }
    // Prime the worker pool with a certificate of each outcome.
    await verify(records.find(r => r.signals[0] === "0"));
    await verify(records.find(r => r.signals[0] !== "0"));
    const warmMs = [];
    for (const record of records) warmMs.push(await verify(record));
    await new Promise((resolve, reject) => {
        process.stdout.write(JSON.stringify({ cases: records, warmMs }),
            err => err ? reject(err) : resolve());
    });
}

main().then(() => process.exit(0), err => {
    console.error(err);
    process.exit(1);
});
