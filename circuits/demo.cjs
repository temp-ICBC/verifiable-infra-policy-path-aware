const assert = require("node:assert/strict");
const { generateKeyPairSync, sign } = require("node:crypto");
const { fixtureInputs, runDemo } = require("./demo-runtime.cjs");
const { endorsementMessage, verifyAttachment } = require("./verify.cjs");

async function demo({ compile, witness, expectBadWitness, setup, prove }) {
    const { ids, attachments, scope, epoch, inputFor } = await fixtureInputs();
    const input = inputFor();
    compile();
    witness(input);
    expectBadWitness(inputFor(ids, ids.map((_, i) => 11 + (i % 3))));
    expectBadWitness(inputFor(ids.map((id, i) => i === 1 ? ids[0] : id), attachments));
    expectBadWitness(inputFor(ids, [2 ** 48, ...attachments.slice(1)]));
    expectBadWitness(inputFor(ids, [0, ...attachments.slice(1)]));
    expectBadWitness({ ...input, asn: attachments.map((asn, i) => i === 0 ? asn + 1 : asn) });
    const vkey = setup();
    const proof = prove(input);

    const issuer = generateKeyPairSync("ed25519");
    // The selector fixes the ordered peers. The demo issuer stands in for enrollment
    // and trusts the fixture's rows when endorsing the independently calculated digest.
    const expected = [scope, epoch, input.selection, input.evidence];
    const trusted = { issuer: issuer.publicKey, vkey, scope, epoch, selection: input.selection };
    const artifact = {
        ...proof,
        endorsement: sign(null, endorsementMessage(expected), issuer.privateKey)
    };
    assert.deepEqual(expected, artifact.publicSignals);
    assert.equal(await verifyAttachment(trusted, artifact), true);
    for (const [key, value] of [["scope", "0"], ["epoch", "18"], ["selection", "0"]]) {
        assert.equal(await verifyAttachment({ ...trusted, [key]: value }, artifact), false);
    }
    const otherIssuer = generateKeyPairSync("ed25519").publicKey;
    assert.equal(await verifyAttachment({ ...trusted, issuer: otherIssuer }, artifact), false);
    const changed = [...expected.slice(0, 3), (BigInt(expected[3]) + 1n).toString()];
    const changedEndorsement = sign(null, endorsementMessage(changed), issuer.privateKey);
    assert.equal(await verifyAttachment(trusted, {
        ...artifact, publicSignals: changed, endorsement: changedEndorsement
    }), false);
    assert.throws(() => endorsementMessage(["00", ...expected.slice(1)]), /canonical/);
    console.log("Verified one issuer-endorsed Groth16 proof. Rejected all invalid witnesses and statements.");
}

runDemo("attachment", 11, demo);
