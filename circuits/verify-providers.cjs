const { createPublicKey, verify } = require("node:crypto");
const fs = require("node:fs");
const { groth16 } = require("snarkjs");
const { encodeFields } = require("./verify.cjs");

const DOMAIN = Buffer.from("zk-scion/provider-diversity/v1/issuer\0");
const PUBLIC_KEYS = ["scope", "epoch", "selection", "evidence", "context"];

function endorsementMessage(fields) {
    return Buffer.concat([DOMAIN, encodeFields(fields, PUBLIC_KEYS.length)]);
}

function verifyAuthorization(trusted, fields, signature) {
    const message = endorsementMessage(fields);
    if (!PUBLIC_KEYS.every((name, i) => fields[i] === trusted[name])) return false;
    return trusted.issuer.asymmetricKeyType === "ed25519" && verify(null, message, trusted.issuer, signature);
}

async function verifyProviders(trusted, artifact) {
    if (!verifyAuthorization(trusted, artifact.publicSignals, artifact.endorsement)) return false;
    return groth16.verify(trusted.vkey, artifact.publicSignals, artifact.proof);
}

if (require.main === module) {
    async function main() {
        if (process.argv.length < 4 || process.argv.length > 5) {
            throw new Error("Usage: node verify-providers.cjs TRUST.json PROOF.json [TRUSTED-VKEY.json]");
        }
        const trusted = JSON.parse(fs.readFileSync(process.argv[2], "utf8"));
        const artifact = JSON.parse(fs.readFileSync(process.argv[3], "utf8"));
        if (process.argv[4]) trusted.vkey = JSON.parse(fs.readFileSync(process.argv[4], "utf8"));
        trusted.issuer = createPublicKey(trusted.issuer);
        artifact.endorsement = Buffer.from(artifact.endorsement, "base64");
        if (!await verifyProviders(trusted, artifact)) throw new Error("Provider proof rejected");
        console.log("Provider proof verified");
    }
    main().then(() => process.exit(0), (error) => { console.error(error.message); process.exit(1); });
}

module.exports = { PUBLIC_KEYS, endorsementMessage, verifyAuthorization, verifyProviders };
