pragma circom 2.2.3;

include "circomlib/circuits/poseidon.circom";
include "circomlib/circuits/comparators.circom";

// The verifier fixes both commitments, scope and epoch from outside the prover.
template AttachmentDiversity() {
    signal input scope;
    signal input epoch;
    signal input selection;
    signal input evidence;
    signal input node[10];
    signal input asn[10];
    signal input selectionBlind;
    signal input evidenceBlind;

    component epochBits = Num2Bits(64);
    epochBits.in <== epoch;
    component selectionHash = Poseidon(14);
    selectionHash.inputs[0] <== 1;
    selectionHash.inputs[1] <== scope;
    selectionHash.inputs[2] <== epoch;
    selectionHash.inputs[3] <== selectionBlind;
    component evidenceHash = Poseidon(13);
    evidenceHash.inputs[0] <== 2;
    evidenceHash.inputs[1] <== selection;
    evidenceHash.inputs[2] <== evidenceBlind;

    component asBits[10];
    component zeroAs[10];
    component zeroNode[10];
    component equalNode[10][10];
    component equalAs[10][10];
    signal firstSoFar[10][11];
    var distinctCount = 0;
    for (var i = 0; i < 10; i++) {
        selectionHash.inputs[4+i] <== node[i];
        evidenceHash.inputs[3+i] <== asn[i];
        asBits[i] = Num2Bits(48);
        asBits[i].in <== asn[i];
        zeroAs[i] = IsZero();
        zeroAs[i].in <== asn[i];
        zeroAs[i].out === 0;
        zeroNode[i] = IsZero();
        zeroNode[i].in <== node[i];
        zeroNode[i].out === 0;

        firstSoFar[i][0] <== 1;
        for (var j = 0; j < i; j++) {
            equalNode[i][j] = IsEqual();
            equalNode[i][j].in[0] <== node[i];
            equalNode[i][j].in[1] <== node[j];
            equalNode[i][j].out === 0;
            equalAs[i][j] = IsEqual();
            equalAs[i][j].in[0] <== asn[i];
            equalAs[i][j].in[1] <== asn[j];
            firstSoFar[i][j+1] <== firstSoFar[i][j] * (1-equalAs[i][j].out);
        }
        distinctCount += firstSoFar[i][i];
    }
    component enough = LessThan(4);
    enough.in[0] <== 3;
    enough.in[1] <== distinctCount;
    enough.out === 1;
    selectionHash.out === selection;
    evidenceHash.out === evidence;
}
