const { verify } = require("node:crypto");
const { groth16 } = require("snarkjs");
const { encodeFields } = require("./verify.cjs");

const DOMAIN = Buffer.from("zk-scion/selection-and-transit/v1/issuer\0");

function endorsementMessage(fields) {
    return Buffer.concat([DOMAIN, encodeFields(fields, 5)]);
}

// Configure the issuer key, Groth16 verification key and the application's
// selected roster/route commitments independently of the submitted artifact.
async function verifyJoint(trusted, artifact) {
    const fields = artifact.publicSignals;
    const message = endorsementMessage(fields);
    const [scope, epoch, selection, , routeCommitment] = fields;
    if (scope !== trusted.scope || epoch !== trusted.epoch ||
        selection !== trusted.selection || routeCommitment !== trusted.routeCommitment) {
        return false;
    }
    if (trusted.issuer.asymmetricKeyType !== "ed25519" ||
        !verify(null, message, trusted.issuer, artifact.endorsement)) {
        return false;
    }
    return groth16.verify(trusted.vkey, fields, artifact.proof);
}

module.exports = { endorsementMessage, verifyJoint };
