pragma circom 2.2.3;

include "circomlib/circuits/poseidon.circom";
include "circomlib/circuits/comparators.circom";

// An issuer authenticates a perfect depth-four tree over roster slots.
// This is the application's Poseidon tree profile for normalized evidence.
template MerkleProviderDiversity() {
    signal input scope;
    signal input epoch;
    signal input selection;
    signal input root;
    signal input context;
    signal input selectionBlind;
    signal input node[10];
    signal input slot[4];
    signal input mask[4];
    signal input salt[4];
    signal input siblings[4][4];

    component epochRange = Num2Bits(64);
    epochRange.in <== epoch;
    component roster = Poseidon(14);
    roster.inputs[0] <== 1;
    roster.inputs[1] <== scope;
    roster.inputs[2] <== epoch;
    roster.inputs[3] <== selectionBlind;
    component empty[10];
    component equal[10][10];
    for (var i = 0; i < 10; i++) {
        roster.inputs[4+i] <== node[i];
        empty[i] = IsZero();
        empty[i].in <== node[i];
        empty[i].out === 0;
        for (var j = 0; j < i; j++) {
            equal[i][j] = IsEqual();
            equal[i][j].in[0] <== node[i];
            equal[i][j].in[1] <== node[j];
            equal[i][j].out === 0;
        }
    }
    roster.out === selection;

    component indexBits[4];
    component increasing[3];
    component at[4][10];
    signal nodeTerm[4][10];
    component leaf[4];
    component nodeHash[4][4];
    component maskBits[4];
    signal branch[4][5];
    signal left[4][4];
    for (var i = 0; i < 4; i++) {
        indexBits[i] = Num2Bits(4);
        indexBits[i].in <== slot[i];
        if (i > 0) {
            increasing[i-1] = LessThan(4);
            increasing[i-1].in[0] <== slot[i-1];
            increasing[i-1].in[1] <== slot[i];
            increasing[i-1].out === 1;
        }
        var hit = 0;
        var chosenNode = 0;
        for (var j = 0; j < 10; j++) {
            at[i][j] = IsEqual();
            at[i][j].in[0] <== slot[i];
            at[i][j].in[1] <== j;
            nodeTerm[i][j] <== at[i][j].out * node[j];
            hit += at[i][j].out;
            chosenNode += nodeTerm[i][j];
        }
        hit === 1;
        maskBits[i] = Num2Bits(16);
        maskBits[i].in <== mask[i];
        leaf[i] = Poseidon(7);
        leaf[i].inputs[0] <== 6;
        leaf[i].inputs[1] <== selection;
        leaf[i].inputs[2] <== context;
        leaf[i].inputs[3] <== slot[i];
        leaf[i].inputs[4] <== chosenNode;
        leaf[i].inputs[5] <== mask[i];
        leaf[i].inputs[6] <== salt[i];
        branch[i][0] <== leaf[i].out;
        for (var d = 0; d < 4; d++) {
            left[i][d] <== branch[i][d] + indexBits[i].out[d] * (siblings[i][d] - branch[i][d]);
            nodeHash[i][d] = Poseidon(3);
            nodeHash[i][d].inputs[0] <== 7;
            nodeHash[i][d].inputs[1] <== left[i][d];
            nodeHash[i][d].inputs[2] <== branch[i][d] + siblings[i][d] - left[i][d];
            branch[i][d+1] <== nodeHash[i][d].out;
        }
        branch[i][4] === root;
    }
    for (var p = 0; p < 16; p++) {
        var uses = 0;
        for (var i = 0; i < 4; i++) uses += maskBits[i].out[p];
        uses * (uses - 1) === 0;
    }
}

component main {public [scope, epoch, selection, root, context]} = MerkleProviderDiversity();
