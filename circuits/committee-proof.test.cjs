// Run after "node circuits/committee-proof.cjs setup KEYDIR".
const assert = require("node:assert/strict");
const { spawnSync } = require("node:child_process");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { buildDirectory } = require("./committee-directory.cjs");
const { fieldId } = require("./demo-runtime.cjs");
const { providerHasher } = require("./provider-input.cjs");

const [keyDir, unboundDir] = process.argv.slice(2);
assert.ok(keyDir, "Usage: node committee-proof.test.cjs KEYDIR [UNBOUND_KEYDIR]");
const work = fs.mkdtempSync(path.join(os.tmpdir(), "committee-bridge-"));
const cli = path.join(__dirname, "committee-proof.cjs");
const input = path.join(work, "input.json");
const output = path.join(work, "receipt.json");
const basePublic = {
    scope: "ethereum:lab", epoch: "42", context: "ab".repeat(32),
    keys: Array.from({ length: 10 }, (_, i) => "key-" + i),
    weights: Array(10).fill("10"), capBps: "4000"
};
const basePrivate = { ...basePublic, upper: [1,2,4,8,7,1,1,2,4,8] };

function run(mode, rows, status, receipt) {
    fs.writeFileSync(input, JSON.stringify(rows));
    const verifying = mode.startsWith("verify");
    const dir = mode.endsWith("-unbound") ? unboundDir : keyDir;
    if (verifying) fs.writeFileSync(output, JSON.stringify(receipt));
    else fs.rmSync(output, { force: true });
    const result = spawnSync(process.execPath, [cli, mode, verifying ? work : dir,
        input, output], { stdio: ["ignore", "ignore", status ? "ignore" : "inherit"] });
    if (result.error) throw result.error;
    assert.equal(result.status, status, mode + " returned unexpected status");
    if (!verifying) assert.equal(fs.existsSync(output), status === 0);
    if (!status) return JSON.parse(fs.readFileSync(output));
}

async function check() {
    const vk = "committee-policy.vkey.json";
    fs.copyFileSync(path.join(keyDir, vk), path.join(work, vk));
    assert.equal(JSON.parse(fs.readFileSync(path.join(work, vk))).nPublic, 9);
    const hash = await providerHasher();
    const directory = "de".repeat(32);
    const { routeRoot, openings } = buildDirectory(hash, fieldId("directory", directory),
        basePublic.keys.map((key, i) => ({
            node: fieldId("node", key), upper: basePrivate.upper[i]
        })));
    const publicData = { ...basePublic, directory, routeRoot };
    const privateData = { ...basePrivate, ...publicData, openings };
    const first = run("prove", privateData, 0);
    const second = run("prove", privateData, 0);
    assert.deepEqual(Object.keys(first).sort(),
        ["evidence", "format", "proof", "selectionBlind", "stakeBlind"]);
    assert.equal(first.format, "committee-groth16/v4");
    assert.equal(first.proof.protocol, "groth16");
    assert.notEqual(first.evidence, second.evidence);
    run("verify", publicData, 0, first);
    run("verify", publicData, 0, second);
    // Both statements are satisfiable on these rows. The verifying key is
    // unchanged, but each proof must bind the exact application threshold.
    const loose = run("prove", { ...privateData, capBps: "10000" }, 0);
    run("verify", { ...publicData, capBps: "10000" }, 0, loose);
    run("verify", publicData, 1, loose);
    run("verify", { ...publicData, capBps: "4001" }, 1, first);
    run("prove", { ...privateData, capBps: "3999" }, 1);
    // JSON.stringify omits the undefined entry, exercising a missing cap.
    for (const capBps of [undefined, 4000, null, "04000", "-1", "4000.0", "4000 ", "10001"]) {
        run("verify", { ...publicData, capBps }, 1, first);
        run("prove", { ...privateData, capBps }, 1);
    }
    run("verify", { ...publicData, cap: "4000" }, 1, first);
    run("prove", { ...privateData, cap: "4000" }, 1);
    for (const change of [{ epoch: "43" }, { context: "cc".repeat(32) }, { scope: "sui:lab" },
        { keys: [...publicData.keys].reverse() }, { weights: Array(10).fill("11") },
        { directory: "ef".repeat(32) }, { routeRoot: String(BigInt(routeRoot) + 1n) }]) {
        run("verify", { ...publicData, ...change }, 1, first);
    }
    for (const field of ["evidence", "proof", "selectionBlind", "stakeBlind"]) {
        run("verify", publicData, 1, { ...first, [field]: second[field] });
    }
    run("verify", publicData, 1, { ...first, format: "committee-groth16/v1" });
    run("verify", publicData, 1, { ...first, format: "committee-groth16/v2" });
    run("verify", publicData, 1, { ...first, format: "committee-groth16/v3" });
    run("verify", publicData, 1, { ...first, format: "committee-groth16/v5" });
    run("verify", basePublic, 1, first);
    run("verify", publicData, 1, { ...first, openings });
    run("verify", publicData, 1, { ...first, capBps: "5000" });
    run("verify", publicData, 1, { ...first, picked: [1,1,1,1,0,0,0,0,0,0] });
    run("verify", publicData, 1, { ...first, proof: { ...first.proof, upper: privateData.upper } });
    run("verify", publicData, 1, { ...first, evidence: "0" + first.evidence });
    if (unboundDir) {
        const key = "committee-unbound.vkey.json";
        fs.copyFileSync(path.join(unboundDir, key), path.join(work, key));
        const other = run("prove-unbound", basePrivate, 0);
        assert.equal(other.format, "committee-groth16/v5");
        run("verify-unbound", basePublic, 0, other);
        run("verify-unbound", { ...basePublic, capBps: "4500" }, 1, other);
        run("prove-unbound", { ...basePrivate, capBps: undefined }, 1);
        run("verify", publicData, 1, other);
        run("verify-unbound", basePublic, 1, first);
        run("prove-unbound", { ...basePrivate, upper: [1,2,4,8,7,1,1,2,4,9] }, 1);
    }
    for (const change of [{ upper: Array(10).fill(1) },
        // Changing the last mask preserves both policies. The opening must fail.
        { upper: [1,2,4,8,7,1,1,2,4,16] },
        { openings: [...openings.slice(0, 9), openings[8]] },
        { upper: [1,2,4,8,7,1,1,2,4,0] },
        { weights: ["11", ...publicData.weights.slice(1)] },
        { weights: Array(10).fill("010") }, { upper: Array(10).fill(0) }]) {
        run("prove", { ...privateData, ...change }, 1);
    }
    console.log("Verified authenticated committee proofs and rejected substitutions, downgrades and invalid witnesses.");
}

check().finally(() => fs.rmSync(work, { recursive: true, force: true }))
    .catch(error => { console.error(error); process.exitCode = 1; });
