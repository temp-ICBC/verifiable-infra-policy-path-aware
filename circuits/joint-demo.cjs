const assert = require("node:assert/strict");
const { generateKeyPairSync, sign } = require("node:crypto");
const { fieldId, fixtureInputs, randomBlind, runDemo } = require("./demo-runtime.cjs");
const { endorsementMessage, verifyJoint } = require("./verify-joint.cjs");

function publicFields(input) {
    return [input.scope, input.epoch, input.selection, input.evidence, input.routeCommitment];
}

// Descriptor labels stand in for authenticated interface-level SCION path descriptors.
function routeInput(attachment, hash, selected, legs, descriptors, routeBlind) {
    const src = legs.map((leg) => selected.indexOf(leg.src));
    const dst = legs.map((leg) => selected.indexOf(leg.dst));
    const length = legs.map((leg) => leg.path.length);
    const path = legs.map((leg) => [...leg.path, ...Array(8 - leg.path.length).fill(0)]);
    const pathId = descriptors.map((label) => fieldId("path", label));
    const legDigests = legs.map((_, i) => hash([3, src[i], dst[i], length[i], pathId[i], ...path[i]]));
    const routeCommitment = hash([4, attachment.selection, routeBlind, ...legDigests]);
    return { ...attachment, src, dst, length, path, pathId, routeBlind, routeCommitment };
}

async function demo({ compile, expectBadWitness, setup, prove }) {
    const { fixture, hash, inputFor, scope, epoch } = await fixtureInputs();
    const descriptors = ["fixture-leg-0/interface-a", "fixture-leg-1/interface-a"];
    const routeBlind = randomBlind();
    const input = (legs = fixture.legs, labels = descriptors) =>
        routeInput(inputFor(), hash, fixture.selected, legs, labels, routeBlind);
    const chosen = input();
    // Fix selector decisions before reading any proof output. The demonstrator uses
    // the synthetic directory as its issuer's source of truth for both kinds of records.
    const selector = { scope, epoch, selection: chosen.selection, routeCommitment: chosen.routeCommitment };
    const issuer = generateKeyPairSync("ed25519");
    compile();
    const vkey = setup();
    const trusted = { ...selector, issuer: issuer.publicKey, vkey };

    function endorsedProof(instance) {
        const expected = publicFields(instance);
        const endorsement = sign(null, endorsementMessage(expected), issuer.privateKey);
        const artifact = { ...prove(instance), endorsement };
        assert.deepEqual(artifact.publicSignals, expected);
        return artifact;
    }
    const good = endorsedProof(chosen);
    assert.equal(await verifyJoint(trusted, good), true);
    const wrongKey = generateKeyPairSync("ed25519").publicKey;
    assert.equal(await verifyJoint({ ...trusted, issuer: wrongKey }, good), false);

    // Each alternative gets a real proof and an endorsement valid for its own
    // route. Only the selector's independently fixed commitment distinguishes it.
    const [first, second] = fixture.legs;
    const otherRoute = { ...second, path: [103, 201, 204, 104] };
    const alternatives = [
        input([first, otherRoute], [descriptors[0], "fixture-leg-1/alternative-route"]),
        input(fixture.legs, [descriptors[0], "fixture-leg-1/interface-b"])
    ];
    for (const alternate of alternatives) {
        const substitute = endorsedProof(alternate);
        assert.notEqual(alternate.routeCommitment, selector.routeCommitment);
        assert.equal(await verifyJoint({ ...trusted, routeCommitment: alternate.routeCommitment }, substitute), true);
        assert.equal(await verifyJoint(trusted, substitute), false);
    }

    // A fully recomputed digest for a route sharing both transit ASes still
    // fails the circuit. Check that its attachment statement is held fixed.
    const highOverlap = { ...second, path: [103, 201, 202, 104] };
    const bad = input([first, highOverlap], [descriptors[0], "fixture-leg-1/high-overlap"]);
    assert.equal(bad.evidence, chosen.evidence);
    assert.notEqual(bad.routeCommitment, chosen.routeCommitment);
    expectBadWitness(bad);

    console.log("Verified joint Groth16 proof. Rejected an untrusted issuer, two endorsed route substitutions, and excess sharing.");
}

runDemo("joint", 13, demo);
