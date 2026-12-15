// Prover preload measures exactly the in-memory stages in snarkjs fullProve.
// The verifier benchmarks use the unchanged bridge and a separate warm process.
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const resolved = require.resolve("snarkjs", { paths: [path.resolve(__dirname, "../circuits")] });
const snark = require(resolved);
const {groth16, wtns} = snark;
const packageFile = path.resolve(path.dirname(resolved), "../package.json");
const version = JSON.parse(fs.readFileSync(packageFile)).version;
const elapsed = start => Number(process.hrtime.bigint() - start) / 1e6;

if (require.main !== module) {
    // Preload in a one-shot Node subprocess. No secret inputs leave that process.
    const timings = {};
    snark.groth16 = {
        ...groth16,
        async fullProve(input, wasm, zkey) {
            const witness = {type: "mem"};
            let start = process.hrtime.bigint();
            await wtns.calculate(input, wasm, witness);
            timings.witness = elapsed(start);
            start = process.hrtime.bigint();
            const result = await groth16.prove(zkey, witness);
            timings.prove = elapsed(start);
            return result;
        },
        async verify(vk, signals, proof) {
            const start = process.hrtime.bigint();
            const ok = await groth16.verify(vk, signals, proof);
            timings.selfCheck = elapsed(start);
            assert.ok(ok);
            fs.writeFileSync(2, JSON.stringify({timings, signals}) + "\n");
            return ok;
        },
    };
} else {
    async function run() {
        const vk = JSON.parse(fs.readFileSync(process.argv[2]));
        const samples = JSON.parse(fs.readFileSync(0));
        const times = [];
        for (const {signals, proof} of [samples[0], ...samples]) {
            const start = process.hrtime.bigint();
            assert.ok(await groth16.verify(vk, signals, proof));
            times.push(elapsed(start));
        }
        const first = times.shift();
        fs.writeFileSync(1, JSON.stringify({node: process.version, snarkjs: version, first, times}));
    }
    run().then(() => process.exit(0)).catch(e => { console.error(e); process.exit(1); });
}
