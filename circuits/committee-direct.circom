pragma circom 2.2.3;

include "committee-opening.circom";

component main {public [scope, epoch, selection, context, stakes, capBps, evidence,
    directory, routeRoot, positions]} = AuthenticatedCommittee(1);
