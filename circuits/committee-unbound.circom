pragma circom 2.2.3;

include "committee-gates.circom";

// Benchmark only. The prover can choose any masks satisfying the policy.
component main {public [scope, epoch, selection, context, stakes, capBps, evidence]} = CommitteePolicy();
