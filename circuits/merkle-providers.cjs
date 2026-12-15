const assert = require("node:assert/strict");
const { createPrivateKey, createPublicKey, sign, verify } = require("node:crypto");
const fs = require("node:fs");
const path = require("node:path");
const { performance } = require("node:perf_hooks");
const { randomBlind, runDemo } = require("./demo-runtime.cjs");
const { committedInput, normalize, pickFour, providerHasher } = require("./provider-input.cjs");
const { encodeFields } = require("./verify.cjs");
const dense = require("./verify-providers.cjs");

const FIELD_NAMES = ["scope", "epoch", "selection", "root", "context"];
const DOMAIN = Buffer.from("zk-scion/provider-merkle-16/v1/issuer\0");
const json = (name) => JSON.parse(fs.readFileSync(name, "utf8"));
const fields = (obj) => FIELD_NAMES.map((key) => obj[key]);
const message = (publicSignals) => Buffer.concat([DOMAIN, encodeFields(publicSignals, 5)]);
const write = (file, obj, mode = 0o600) => fs.writeFileSync(file, JSON.stringify(obj), { mode, flag: "wx" });

function tree(hash, rows, selection, salts) {
    const leaves = rows.node.map((node, i) => hash([6, selection, rows.context, i, node, rows.upper[i], salts[i]]));
    for (let i = 10; i < 16; i++) leaves.push(hash([8, selection, rows.context, i]));
    const levels = [leaves];
    while (levels.at(-1).length > 1) {
        const current = levels.at(-1);
        const next = [];
        for (let i = 0; i < current.length; i += 2) next.push(hash([7, current[i], current[i+1]]));
        levels.push(next);
    }
    return {
        root: levels[4][0],
        openings: salts.map((salt, i) => ({
            salt,
            siblings: levels.slice(0, 4).map((level, d) => level[(i >> d) ^ 1])
        }))
    };
}

async function authorize(snapshotFile, pem, directory, denseGrantFile) {
    const rows = normalize(json(snapshotFile));
    const secretKey = createPrivateKey(fs.readFileSync(pem));
    if (secretKey.asymmetricKeyType !== "ed25519") throw new Error("Expected an Ed25519 normalizer key");
    const authority = createPublicKey(secretKey);
    const hash = await providerHasher();
    let selectionBlind;
    if (denseGrantFile) {
        // Hold the *same* hidden selection and authorized normalized masks
        // fixed in a comparison between the two independent representations.
        const old = json(denseGrantFile);
        const computed = committedInput(hash, rows, old.selectionBlind, old.evidenceBlind);
        assert.ok(dense.verifyAuthorization({ ...old.publicData, issuer: authority },
            dense.PUBLIC_KEYS.map((k) => computed[k]), Buffer.from(old.endorsement, "base64")));
        selectionBlind = old.selectionBlind;
    } else {
        selectionBlind = randomBlind();
    }
    const start = performance.now();
    const selection = hash([1, rows.scope, rows.epoch, selectionBlind, ...rows.node]);
    const inventory = tree(hash, rows, selection, Array.from({ length: 10 }, randomBlind));
    const pins = {
        scope: rows.scope, epoch: rows.epoch, selection, root: inventory.root, context: rows.context,
        issuer: authority.export({ type: "spki", format: "pem" })
    };
    const signature = sign(null, message(fields(pins)), secretKey).toString("base64");
    const treeAndSignMs = performance.now() - start;
    fs.mkdirSync(directory, { mode: 0o700 });
    try {
        write(path.join(directory, "pins.json"), pins);
        write(path.join(directory, "grant.json"), { selectionBlind, signature });
        for (let i = 0; i < 10; i++) write(path.join(directory, "row-" + i + ".json"), inventory.openings[i]);
    } catch (error) {
        fs.rmSync(directory, { recursive: true, force: true });
        throw error;
    }
    console.log(JSON.stringify({ status: "authorized", treeAndSignMs }));
}

function witness(rows, selectionBlind, pins, slot, loadOpening) {
    const records = slot.map(loadOpening);
    return {
        scope: rows.scope, epoch: rows.epoch, context: rows.context, node: rows.node,
        selection: pins.selection, root: pins.root, selectionBlind,
        slot, mask: slot.map((i) => rows.upper[i]), salt: records.map((r) => r.salt),
        siblings: records.map((r) => r.siblings)
    };
}

async function verifyReceipt(pins, vkey, receipt) {
    if (!fields(pins).every((value, i) => value === receipt.publicSignals[i])) return false;
    const issuer = createPublicKey(pins.issuer);
    if (issuer.asymmetricKeyType !== "ed25519" ||
        !verify(null, message(receipt.publicSignals), issuer, Buffer.from(receipt.signature, "base64"))) return false;
    return require("snarkjs").groth16.verify(vkey, receipt.publicSignals, receipt.proof);
}

async function prove(runner, snapshotFile, grantDir, keyDir, outDir, repetitions) {
    if (!/^(?:[1-9]|[1-9][0-9]|100)$/.test(repetitions)) throw new Error("runs must be between 1 and 100");
    const rows = normalize(json(snapshotFile));
    const hash = await providerHasher();
    const picked = pickFour(rows.upper);
    if (!picked) throw new Error("No four disjoint upper envelopes");
    const slot = picked.flatMap((bit, i) => bit ? [i] : []);
    const pins = json(path.join(grantDir, "pins.json"));
    const grant = json(path.join(grantDir, "grant.json"));
    assert.equal(hash([1, rows.scope, rows.epoch, grant.selectionBlind, ...rows.node]), pins.selection);
    assert.equal(rows.context, pins.context);
    const actual = witness(rows, grant.selectionBlind, pins, slot, (i) => json(path.join(grantDir, "row-" + i + ".json")));
    let start = performance.now();
    runner.compile();
    const compileMs = performance.now() - start;
    runner.importProvingKey(path.join(keyDir, "proving.zkey"));
    const vk = json(path.join(keyDir, "vkey.json"));
    const samples = [];
    let receipt;
    for (let i = 0; i < Number(repetitions); i++) {
        start = performance.now();
        runner.witness(actual);
        const witnessMs = performance.now() - start;
        start = performance.now();
        receipt = { ...runner.provePrepared(), signature: grant.signature };
        const proveMs = performance.now() - start;
        assert.deepEqual(receipt.publicSignals, fields(pins));
        start = performance.now();
        assert.ok(await verifyReceipt(pins, vk, receipt));
        samples.push({ witnessMs, proveMs, verifyMs: performance.now() - start });
    }
    // Distinct, independently mutable parts of an authenticated opening.
    for (const change of [
        (w) => { w.siblings[0][0] = (BigInt(w.siblings[0][0]) + 1n).toString(); },
        (w) => { w.salt[1] = (BigInt(w.salt[1]) + 1n).toString(); },
        (w) => { w.mask[0] ^= 1; },
        (w) => { w.slot[1] = w.slot[0]; },
        (w) => { w.slot[3] = 10; },
        (w) => { w.context = (BigInt(w.context) + 1n).toString(); },
        (w) => { w.root = (BigInt(w.root) + 1n).toString(); }
    ]) {
        const altered = structuredClone(actual);
        change(altered);
        runner.expectBadWitness(altered);
    }
    // A genuine alternative tree authenticates each bad input below. These
    // witnesses fail specifically because of the overlap or roster join.
    const shared = { ...rows, upper: Array(10).fill(1) };
    const switched = structuredClone(rows);
    [switched.node[slot[0]], switched.node[slot[1]]] = [switched.node[slot[1]], switched.node[slot[0]]];
    for (const candidate of [shared, switched]) {
        const alternative = tree(hash, candidate, pins.selection, Array.from({ length: 10 }, randomBlind));
        const opened = witness({ ...candidate, node: rows.node }, grant.selectionBlind,
            { ...pins, root: alternative.root }, slot, (i) => alternative.openings[i]);
        runner.expectBadWitness(opened);
    }
    assert.equal(await verifyReceipt({ ...pins, root: "0" }, vk, receipt), false);
    const badSig = Buffer.from(receipt.signature, "base64");
    badSig[0] ^= 1;
    assert.equal(await verifyReceipt(pins, vk, { ...receipt, signature: badSig.toString("base64") }), false);
    const summary = {
        circuit: "providers-merkle", status: "verified", compileMs, samples,
        treeLeaves: 16, privateOpenings: 4, privateSiblingFields: 16,
        proofJsonBytes: Buffer.byteLength(JSON.stringify(receipt.proof)),
        publicSignals: receipt.publicSignals.length
    };
    fs.mkdirSync(outDir, { mode: 0o700 });
    try {
        write(path.join(outDir, "proof.json"), receipt);
        write(path.join(outDir, "summary.json"), summary);
    } catch (error) {
        fs.rmSync(outDir, { recursive: true, force: true });
        throw error;
    }
    console.log(JSON.stringify(summary));
}

if (require.main === module) {
    const [command, ...args] = process.argv.slice(2);
    async function main() {
        if (command === "authorize" && [3,4].includes(args.length)) {
            return authorize(...args);
        }
        if (command === "verify" && args.length === 3) {
            if (!await verifyReceipt(json(args[0]), json(args[2]), json(args[1]))) throw new Error("Rejected");
            console.log("Merkle provider proof verified");
            return;
        }
        throw new Error("Usage: merkle-providers.cjs authorize SNAPSHOT ISSUER_PEM NEW_DIR [DENSE_AUTH] | " +
            "prove SNAPSHOT AUTH_DIR KEY_DIR NEW_OUT_DIR RUNS | verify PINS PROOF VK");
    }
    if (command === "prove" && args.length === 5) {
        runDemo("providers-merkle", 13, (runner) => prove(runner, ...args));
    } else {
        main().then(() => process.exit(0), (err) => { console.error(err.message); process.exit(1); });
    }
}

module.exports = { tree, verifyReceipt };
