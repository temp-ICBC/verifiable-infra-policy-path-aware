pragma circom 2.2.3;

include "attachment-template.circom";
include "../policy/path-circuit/transit.circom";

// The selector pins the route commitment. The issuer endorses the same commitment
// after checking which AS sequence belongs to each path identifier.
template SelectionAndTransit() {
    signal input scope;
    signal input epoch;
    signal input selection;
    signal input evidence;
    signal input routeCommitment;
    signal input node[10];
    signal input asn[10];
    signal input selectionBlind;
    signal input evidenceBlind;
    signal input routeBlind;
    signal input src[2];
    signal input dst[2];
    signal input length[2];
    signal input pathId[2];
    signal input path[2][8];

    component diversity = AttachmentDiversity();
    diversity.scope <== scope;
    diversity.epoch <== epoch;
    diversity.selection <== selection;
    diversity.evidence <== evidence;
    diversity.selectionBlind <== selectionBlind;
    diversity.evidenceBlind <== evidenceBlind;

    component transit = TransitOverlap();
    for (var i = 0; i < 10; i++) {
        diversity.node[i] <== node[i];
        diversity.asn[i] <== asn[i];
        transit.selectedAs[i] <== asn[i];
    }

    component legHash[2];
    component idBits[2];
    component zeroId[2];
    component routeHash = Poseidon(5);
    routeHash.inputs[0] <== 4;
    routeHash.inputs[1] <== selection;
    routeHash.inputs[2] <== routeBlind;
    for (var j = 0; j < 2; j++) {
        transit.src[j] <== src[j];
        transit.dst[j] <== dst[j];
        transit.length[j] <== length[j];
        idBits[j] = Num2Bits(248);
        idBits[j].in <== pathId[j];
        zeroId[j] = IsZero();
        zeroId[j].in <== pathId[j];
        zeroId[j].out === 0;

        legHash[j] = Poseidon(13);
        legHash[j].inputs[0] <== 3;
        legHash[j].inputs[1] <== src[j];
        legHash[j].inputs[2] <== dst[j];
        legHash[j].inputs[3] <== length[j];
        legHash[j].inputs[4] <== pathId[j];
        for (var k = 0; k < 8; k++) {
            transit.path[j][k] <== path[j][k];
            legHash[j].inputs[5+k] <== path[j][k];
        }
        routeHash.inputs[3+j] <== legHash[j].out;
    }
    routeHash.out === routeCommitment;
}

component main {public [scope, epoch, selection, evidence, routeCommitment]} = SelectionAndTransit();
