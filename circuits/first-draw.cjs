// Inputs are reconstructed from an independent checkpoint by committee.first.
// Only the prover receives the additional mask/salt openings over stdin.
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const { performance } = require("node:perf_hooks");
const { groth16 } = require("snarkjs");
const { fieldId, runDemo } = require("./demo-runtime.cjs");
const { validateProof } = require("./committee-proof.cjs");
const scalar = 21888242871839275222246405745257275088548364400416034343698204186575808495617n;

const name = "first-draw";
const [action, dir, iterations] = process.argv.slice(2);
const file = s => path.join(dir, name + s);
const read = f => JSON.parse(fs.readFileSync(f, "utf8"));

function statement(data) {
    const { directory, capBps, draws, first } = data;
    assert.match(directory, /^[0-9a-f]{64}$/);
    assert(Number.isInteger(first) && first >= 0 && first <= 8);
    assert(Number.isInteger(capBps) && capBps >= 0 && capBps <= 10000);
    assert.equal(draws.length, 8);
    for (const draw of draws) {
        assert.equal(draw.length, 10);
        assert.equal(new Set(draw.map(r => r.key)).size, 10);
        for (const r of draw) {
            assert.equal(typeof r.key, "string");
            assert.match(r.weight, /^[1-9][0-9]{0,19}$/);
            assert(BigInt(r.weight) < 1n << 64n);
            assert.match(r.leaf, /^(0|[1-9][0-9]{0,76})$/);
        }
    }
    const node = draws.map(g => g.map(r => fieldId("node", r.key)));
    const leaf = draws.map(g => g.map(r => r.leaf));
    const weight = draws.map(g => g.map(r => r.weight));
    const d = fieldId("directory", directory);
    const signals = [String(first), d, String(capBps), ...node.flat(), ...leaf.flat(), ...weight.flat()];
    assert(signals.length === 243 && signals.every(x => BigInt(x) < scalar));
    return { signals, inputs: { directory: d, capBps, node, leaf, weight } };
}
async function main() {
    const vk = read(file(".vkey.json"));
    assert.equal(vk.nPublic, 243);
    const req = read(0);
    const { signals, inputs } = statement(req.statement);
    const bench = action === "bench" || action === "warm";
    const proving = action === "prove" || action === "bench";
    assert(["prove", "verify", "bench", "warm"].includes(action));
    if (proving) {
        inputs.mask = req.openings.map(g => g.map(r => r.mask));
        inputs.salt = req.openings.map(g => g.map(r => r.salt));
    }
    const count = bench ? Number(iterations) : 1;
    assert(Number.isInteger(count) && count > 0);
    const trials = [];
    let proof = req.proof;
    for (let t = 0; t < count; t++) {
        const start = performance.now();
        if (proving) {
            const result = await groth16.fullProve(inputs, file("_js/first-draw.wasm"), file(".zkey"));
            assert.deepEqual(result.publicSignals, signals);
            proof = result.proof;
        }
        const checked = performance.now();
        validateProof(proof);
        assert(await groth16.verify(vk, signals, proof), "first qualifying draw rejected");
        trials.push([performance.now() - checked, checked - start]);
    }
    const response = bench ? {proof, trials} : (action === "prove" ? proof : true);
    fs.writeFileSync(1, JSON.stringify(response) + "\n");
}

if (action === "setup") {
    fs.mkdirSync(dir, {mode: 0o700});
    runDemo(name, 16, async runner => {
        runner.compile();
        const vk = runner.setup();
        assert.equal(vk.nPublic, 243);
        runner.exportProvingKey(file(".zkey"));
        runner.exportWitnessGenerator(dir);
        fs.writeFileSync(file(".vkey.json"), JSON.stringify(vk) + "\n", {flag: "wx"});
    });
} else {
    main().then(() => process.exit(0), err => {
        // Never echo private inputs if a malformed opening fails.
        console.error("First-draw proof failed:", err.code || err.name);
        process.exit(1);
    });
}
