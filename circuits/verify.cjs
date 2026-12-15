const { verify } = require("node:crypto");
const { groth16 } = require("snarkjs");

const SCALAR_MODULUS = 21888242871839275222246405745257275088548364400416034343698204186575808495617n;
const DOMAIN = Buffer.from("zk-scion/attachment-diversity/v1/issuer\0");

function encodeFields(fields, count) {
    if (!Array.isArray(fields) || fields.length !== count) {
        throw new Error("Wrong number of public inputs");
    }
    const encoded = fields.map((value) => {
        if (typeof value !== "string" || value.length === 0 || value.length > 77 ||
            /[^0-9]/.test(value) || (value.length > 1 && value[0] === "0") ||
            BigInt(value) >= SCALAR_MODULUS) {
            throw new Error("Expected a canonical BN254 scalar");
        }
        return Buffer.from(BigInt(value).toString(16).padStart(64, "0"), "hex");
    });
    if (BigInt(fields[1]) >= 1n << 64n) throw new Error("Epoch out of range");
    return Buffer.concat(encoded);
}

function endorsementMessage(fields) {
    return Buffer.concat([DOMAIN, encodeFields(fields, 4)]);
}

// trusted is verifier configuration, independent of the proof provider.
async function verifyAttachment(trusted, artifact) {
    const message = endorsementMessage(artifact.publicSignals);
    const [scope, epoch, selection] = artifact.publicSignals;
    if (scope !== trusted.scope || epoch !== trusted.epoch || selection !== trusted.selection) {
        return false;
    }
    if (trusted.issuer.asymmetricKeyType !== "ed25519" ||
        !verify(null, message, trusted.issuer, artifact.endorsement)) {
        return false;
    }
    return groth16.verify(trusted.vkey, artifact.publicSignals, artifact.proof);
}

module.exports = { encodeFields, endorsementMessage, verifyAttachment };
