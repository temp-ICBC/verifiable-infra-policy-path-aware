const assert = require("node:assert/strict");
const { createPublicKey, generateKeyPairSync } = require("node:crypto");
const fs = require("node:fs");
const path = require("node:path");
const { performance } = require("node:perf_hooks");
const { parseArgs } = require("node:util");
const { runDemo } = require("./demo-runtime.cjs");
const { normalize, pickFour, providerHasher, committedInput } = require("./provider-input.cjs");
const { authorize } = require("./authorize-providers.cjs");
const { PUBLIC_KEYS, verifyAuthorization, verifyProviders } = require("./verify-providers.cjs");

function exportExample(directory, trusted, artifact) {
    fs.mkdirSync(directory, { mode: 0o700 });
    try {
        const settings = { ...trusted, issuer: trusted.issuer.export({ type: "spki", format: "pem" }) };
        const bundle = { ...artifact, endorsement: artifact.endorsement.toString("base64") };
        fs.writeFileSync(path.join(directory, "trust.json"), JSON.stringify(settings));
        fs.writeFileSync(path.join(directory, "proof.json"), JSON.stringify(bundle));
    } catch (error) {
        fs.rmSync(directory, { recursive: true, force: true });
        throw error;
    }
}

async function demo(runner) {
    const { values } = parseArgs({ options: {
        snapshot: { type: "string", default: path.join(__dirname, "provider-example.json") },
        authorization: { type: "string" },
        setup: { type: "string" },
        runs: { type: "string", default: "1" },
        out: { type: "string" }
    } });
    if (!/^(?:[1-9]|[1-9][0-9]|100)$/.test(values.runs)) throw new Error("--runs must be between 1 and 100");
    const source = JSON.parse(fs.readFileSync(values.snapshot, "utf8"));
    const normalized = normalize(source);
    const picked = pickFour(normalized.upper);
    if (!picked) throw new Error("No four disjoint upper envelopes for this selection");

    const hash = await providerHasher();
    const authorization = values.authorization
        ? JSON.parse(fs.readFileSync(values.authorization, "utf8"))
        : authorize(normalized, hash, generateKeyPairSync("ed25519").privateKey);
    const { publicData, selectionBlind, evidenceBlind } = authorization;
    const issuer = createPublicKey(authorization.issuer);
    const endorsement = Buffer.from(authorization.endorsement, "base64");
    const commit = (records) => committedInput(hash, records, selectionBlind, evidenceBlind);
    const input = { ...commit(normalized), picked };
    const fields = PUBLIC_KEYS.map((key) => input[key]);
    assert.ok(verifyAuthorization({ ...publicData, issuer }, fields, endorsement),
        "The supplied snapshot and openings must match the authorized statement");

    let start = performance.now();
    runner.compile();
    const compileMs = performance.now() - start;
    start = performance.now();
    let vkey;
    let setupMs = null;
    let keyLoadMs = null;
    if (values.setup) {
        runner.importProvingKey(path.join(values.setup, "proving.zkey"));
        vkey = JSON.parse(fs.readFileSync(path.join(values.setup, "vkey.json"), "utf8"));
        keyLoadMs = performance.now() - start;
    } else {
        vkey = runner.setup();
        setupMs = performance.now() - start;
    }
    const trusted = { ...publicData, issuer, vkey };
    const samples = [];
    let artifact;
    for (let i = 0; i < Number(values.runs); i++) {
        start = performance.now();
        runner.witness(input);
        const witnessMs = performance.now() - start;
        start = performance.now();
        artifact = { ...runner.provePrepared(), endorsement };
        const proveMs = performance.now() - start;
        assert.deepEqual(artifact.publicSignals, fields);
        start = performance.now();
        assert.equal(await verifyProviders(trusted, artifact), true);
        const verifyMs = performance.now() - start;
        samples.push({ witnessMs, proveMs, verifyMs });
    }

    for (const key of PUBLIC_KEYS) {
        const replacement = fields[PUBLIC_KEYS.indexOf(key)] === "0" ? "1" : "0";
        assert.equal(await verifyProviders({ ...trusted, [key]: replacement }, artifact), false);
    }
    const wrongKey = generateKeyPairSync("ed25519").publicKey;
    assert.equal(await verifyProviders({ ...trusted, issuer: wrongKey }, artifact), false);
    const badSignature = Buffer.from(endorsement);
    badSignature[0] ^= 1;
    assert.equal(await verifyProviders(trusted, { ...artifact, endorsement: badSignature }), false);
    // Negating a G1 point preserves curve membership while changing the
    // pairing equation. Keep the genuine signature and all five pins intact.
    const alteredProof = structuredClone(artifact.proof);
    const baseField = 21888242871839275222246405745257275088696311157297823662689037894645226208583n;
    alteredProof.pi_a[1] = (baseField - BigInt(alteredProof.pi_a[1])).toString();
    assert.equal(await verifyProviders(trusted, { ...artifact, proof: alteredProof }), false);

    // Negatives with recomputed commitments ensure that rejection tests the
    // relation itself, independently of hash consistency or the input parser.
    function badRecords(rows) {
        runner.expectBadWitness({ ...commit({ ...normalized, ...rows }), picked });
    }
    badRecords({ upper: Array(10).fill(1) });
    badRecords({ upper: Array(10).fill(1 << 16) });
    badRecords({ node: Array(10).fill(normalized.node[0]) });
    badRecords({ node: ["0", ...normalized.node.slice(1)] });
    const alteredMasks = [...normalized.upper];
    alteredMasks[0] ^= 1;
    runner.expectBadWitness({ ...input, upper: alteredMasks });
    const tooFew = [...picked];
    tooFew[tooFew.indexOf(1)] = 0;
    runner.expectBadWitness({ ...input, picked: tooFew });
    const nonBoolean = [...picked];
    nonBoolean[nonBoolean.indexOf(0)] = 2;
    runner.expectBadWitness({ ...input, picked: nonBoolean });
    if (values.out) exportExample(values.out, trusted, artifact);
    console.log(JSON.stringify({
        circuit: "providers", compileMs, setupMs, keyLoadMs, samples,
        authorization: values.authorization ? "external" : "demo",
        proofJsonBytes: Buffer.byteLength(JSON.stringify(artifact.proof)),
        publicSignals: fields.length, status: "verified"
    }));
}

runDemo("providers", 11, demo);
