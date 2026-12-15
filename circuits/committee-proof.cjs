// The verifier authenticates the route root independently of the selector.
// The unbound benchmark omits directory openings and has its own proof format.
const assert = require("node:assert/strict");
const { execFileSync } = require("node:child_process");
const fs = require("node:fs");
const path = require("node:path");
const { groth16 } = require("snarkjs");
const { fieldId, randomBlind, runDemo } = require("./demo-runtime.cjs");
const { pickFour, providerHasher } = require("./provider-input.cjs");
const { encodeFields } = require("./verify.cjs");

const unified = "committee-policy";
const unbound = "committee-unbound";
const direct = "committee-direct";
const circuits = { [unified]: 15, [unbound]: 13, [direct]: 15 };
const read = file => JSON.parse(fs.readFileSync(file, "utf8"));
const write = (file, value) => fs.writeFileSync(file, JSON.stringify(value) + "\n",
    { flag: "wx", mode: 0o600 });

// runDemo owns the setup process and deletes its temporary build on exit.
// Keep exactly the witness generator that was compiled with the R1CS.
function setupOne(dir, name) {
    assert.ok(Object.hasOwn(circuits, name));
    runDemo(name, circuits[name], async runner => {
        runner.compile();
        const vk = runner.setup();
        runner.exportProvingKey(path.join(dir, name + ".zkey"));
        write(path.join(dir, name + ".vkey.json"), vk);
        runner.exportWitnessGenerator(dir);
    });
}

function setup(dir, name) {
    fs.mkdirSync(dir, { mode: 0o700 });
    try {
        execFileSync(process.execPath, [__filename, "_setup", dir, name],
            { stdio: ["ignore", "inherit", "inherit"] });
    } catch (error) {
        fs.rmSync(dir, { recursive: true, force: true });
        throw error;
    }
}

function fields(obj, names) {
    assert.deepEqual(Object.keys(obj).sort(), names.sort(), "Unexpected JSON fields");
}

// Do not accept extra witness data or noncanonical encodings in a public receipt.
function validateProof(proof) {
    fields(proof, ["protocol", "curve", "pi_a", "pi_b", "pi_c"]);
    assert.ok(proof.protocol === "groth16" && proof.curve === "bn128");
    const modulus = 21888242871839275222246405745257275088696311157297823662689037894645226208583n;
    const fq = x => typeof x === "string" && /^(0|[1-9][0-9]{0,76})$/.test(x) && BigInt(x) < modulus;
    for (const point of [proof.pi_a, proof.pi_c]) {
        assert.ok(Array.isArray(point) && point.length === 3 && point.every(fq) && point[2] === "1");
    }
    assert.ok(Array.isArray(proof.pi_b) && proof.pi_b.length === 3 &&
        proof.pi_b.every(pair => Array.isArray(pair) && pair.length === 2 && pair.every(fq)));
    assert.deepEqual(proof.pi_b[2], ["1", "0"]);
}

function validate(data, proving, bound, indexed) {
    const names = ["scope", "epoch", "context", "keys", "weights", "capBps"];
    if (bound) {
        names.push("directory", "routeRoot");
        assert.ok(typeof data.directory === "string" && /^[0-9a-f]{64}$/.test(data.directory));
        if (proving) {
            names.push("openings");
            assert.ok(Array.isArray(data.openings) && data.openings.length === 10);
            for (const op of data.openings) fields(op, ["salt", "branch", "pick"]);
        }
    }
    if (indexed) {
        names.push("positions");
        assert.ok(typeof data.positions === "string" && /^(0|[1-9][0-9]{0,30})$/.test(data.positions)
            && BigInt(data.positions) < (1n << 100n), "Bad validator positions");
    }
    fields(data, proving ? names.concat("upper") : names);
    const label = x => typeof x === "string" && x.length && x.trim() === x &&
        Buffer.from(x).toString() === x;
    const uint64 = x => typeof x === "string" && /^(0|[1-9][0-9]{0,19})$/.test(x) &&
        BigInt(x) < (1n << 64n);
    function ten(rows, test) {
        assert.ok(Array.isArray(rows) && rows.length === 10 && rows.every(test), "Invalid row");
    }
    assert.ok(label(data.scope) && uint64(data.epoch));
    assert.ok(uint64(data.capBps) && BigInt(data.capBps) <= 10000n, "Invalid exposure cap");
    assert.ok(typeof data.context === "string" && /^[0-9a-f]{64}$/.test(data.context));
    ten(data.keys, label);
    assert.equal(new Set(data.keys).size, 10, "Duplicate validator");
    ten(data.weights, x => uint64(x) && x !== "0");
    if (proving) {
        ten(data.upper, x => Number.isInteger(x) && x > 0 && x < 65536);
    }
}

async function bridge(dir, data, receipt, name) {
    // The verifier chooses the relation before parsing any untrusted receipt.
    const indexed = name === direct, bound = indexed || name === unified;
    const format = indexed ? "committee-groth16/v6" : bound ? "committee-groth16/v4" : "committee-groth16/v5";
    const proving = receipt === undefined;
    validate(data, proving, bound, indexed);
    if (!proving) {
        fields(receipt, ["format", "selectionBlind", "stakeBlind", "evidence", "proof"]);
        assert.equal(receipt.format, format);
    }
    const hash = await providerHasher();
    const node = data.keys.map(key => fieldId("node", key));
    const scope = fieldId("scope", data.scope);
    const context = fieldId("committee-context", data.context);
    // Both sides obtain the public cap from the application policy. The
    // verifier never accepts a selector-supplied override in the receipt.
    const { epoch, weights: weight, upper, capBps } = data;
    const { selectionBlind, stakeBlind } = proving
        ? { selectionBlind: randomBlind(), stakeBlind: randomBlind() } : receipt;
    for (const blind of [selectionBlind, stakeBlind]) {
        assert.ok(typeof blind === "string" && /^(0|[1-9][0-9]{0,74})$/.test(blind) &&
            BigInt(blind) < (1n << 248n), "Bad public opening");
    }
    const selection = hash([1, scope, epoch, selectionBlind, ...node]);
    const stakes = hash([21, selection, context, stakeBlind, ...weight]);
    const common = { scope, epoch, selection, context, selectionBlind, node };
    const roots = bound ? {
        directory: fieldId("directory", data.directory),
        routeRoot: data.routeRoot
    } : {};
    if (indexed) roots.positions = data.positions;
    if (proving) {
        const picked = pickFour(upper);
        assert.ok(picked, "No four disjoint AS sets");
        const evidenceBlind = randomBlind();
        const evidence = hash([5, selection, context, evidenceBlind, ...upper]);
        const witness = { ...common, stakes, stakeBlind, weight, capBps, evidence,
            evidenceBlind, upper, picked, ...roots };
        if (bound) {
            for (const field of ["salt", "branch", "pick"]) {
                witness[field] = data.openings.map(op => op[field]);
            }
        }
        const { proof } = await groth16.fullProve(witness,
            path.join(dir, name + "_js", name + ".wasm"), path.join(dir, name + ".zkey"));
        receipt = { format, selectionBlind, stakeBlind, evidence, proof };
    }
    const signals = [scope, epoch, selection, context, stakes, capBps, receipt.evidence];
    if (bound) signals.push(roots.directory, roots.routeRoot);
    if (indexed) signals.push(roots.positions);
    const vk = read(path.join(dir, name + ".vkey.json"));
    encodeFields(signals, vk.nPublic);
    validateProof(receipt.proof);
    assert.ok(await groth16.verify(vk, signals, receipt.proof), name + " rejected");
    return receipt;
}

async function main() {
    const [action, dir, input, output] = process.argv.slice(2);
    const match = /^(setup|prove|verify)(-unbound|-direct)?$/.exec(action);
    const mode = match?.[1];
    const name = match?.[2] === "-direct" ? direct : match?.[2] ? unbound : unified;
    if (mode === "setup" && process.argv.length === 4) return setup(dir, name);
    if (name === direct && input === "--stdio" && process.argv.length === 5 &&
        (mode === "prove" || mode === "verify")) {
        const request = read(0);
        fields(request, mode === "verify" ? ["statement", "receipt"] : ["statement"]);
        const result = await bridge(dir, request.statement, request.receipt, name);
        fs.writeFileSync(1, JSON.stringify(result) + "\n");
        return;
    }
    if (!["prove", "verify"].includes(mode) || process.argv.length !== 6) {
        throw new Error("Usage: setup NEW_KEYDIR | prove KEYDIR INPUT OUTPUT | verify KEYDIR PUBLIC OUTPUT (suffix: -direct for signed logs, -unbound for benchmark)");
    }
    const receipt = await bridge(dir, read(input), mode === "verify" ? read(output) : undefined, name);
    if (mode === "prove") write(output, receipt);
}

if (require.main !== module) {
    module.exports = { validateProof };
} else if (process.argv[2] === "_setup") {
    setupOne(process.argv[3], process.argv[4]);
} else {
    main().then(() => process.exit(0), error => {
        console.error(error.message);
        process.exit(1);
    });
}
