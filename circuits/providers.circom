pragma circom 2.2.3;

include "circomlib/circuits/poseidon.circom";
include "circomlib/circuits/comparators.circom";

// Each bit denotes one provider in the verifier-approved namespace. The
// issuer endorses a conservative upper mask for each of the ten services.
template ProviderDiversity() {
    signal input scope;
    signal input epoch;
    signal input selection;
    signal input evidence;
    signal input context;
    signal input selectionBlind;
    signal input evidenceBlind;
    signal input node[10];
    signal input upper[10];
    signal input picked[10];

    component epochBits = Num2Bits(64);
    epochBits.in <== epoch;

    component rosterHash = Poseidon(14);
    rosterHash.inputs[0] <== 1;
    rosterHash.inputs[1] <== scope;
    rosterHash.inputs[2] <== epoch;
    rosterHash.inputs[3] <== selectionBlind;
    component masksHash = Poseidon(14);
    masksHash.inputs[0] <== 5;
    masksHash.inputs[1] <== selection;
    masksHash.inputs[2] <== context;
    masksHash.inputs[3] <== evidenceBlind;

    component maskBits[10];
    component emptyNode[10];
    component sameNode[10][10];
    signal active[10][16];
    var count = 0;
    for (var i = 0; i < 10; i++) {
        rosterHash.inputs[4 + i] <== node[i];
        masksHash.inputs[4 + i] <== upper[i];
        emptyNode[i] = IsZero();
        emptyNode[i].in <== node[i];
        emptyNode[i].out === 0;
        for (var j = 0; j < i; j++) {
            sameNode[i][j] = IsEqual();
            sameNode[i][j].in[0] <== node[i];
            sameNode[i][j].in[1] <== node[j];
            sameNode[i][j].out === 0;
        }
        picked[i] * (picked[i] - 1) === 0;
        count += picked[i];
        maskBits[i] = Num2Bits(16);
        maskBits[i].in <== upper[i];
        for (var p = 0; p < 16; p++) {
            active[i][p] <== picked[i] * maskBits[i].out[p];
        }
    }
    count === 4;
    rosterHash.out === selection;
    masksHash.out === evidence;

    // Four masks are pairwise disjoint iff every provider appears at most
    // once. Each sum is between zero and four, ruling out field wraparound.
    for (var p = 0; p < 16; p++) {
        var uses = 0;
        for (var i = 0; i < 10; i++) {
            uses += active[i][p];
        }
        uses * (uses - 1) === 0;
    }
}

component main {public [scope, epoch, selection, evidence, context]} = ProviderDiversity();
