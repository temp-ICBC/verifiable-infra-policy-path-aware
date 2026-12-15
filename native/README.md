# Authenticated SCION core paths for an offline selection audit

The adapter verifies public test credentials and signed path segments against a relying party's pinned historical trust state. It calls the SCION Go implementation to verify the base TRCs and AS certificate chains, authenticate the original segment entries with their predecessor-associated data, and construct the forwarding paths. The output identifies the ordered ASes and interfaces of each directed path. This profile covers single core segments on simple paths between distinct core ASes. The topology, applications, ASes and keys in the experiments are controlled laboratory fixtures. [Upstream revision](https://github.com/scionproto/scion/tree/2c6b1976644970af8ab003d54c288c08595cddc3)

## Evidence and selected routes

| Fixture | Authenticated network facts | Application choices |
| --- | --- | --- |
| [Ten endpoints](fixture-ten/verified.json) | Two ISDs, two base TRCs, thirteen AS chains and twenty cross-ISD paths. Sixty AS entries cover twenty three-AS core segments. | Ten source ASes have one baseline and one shared-bridge route to the same destination for each source. Exhaustive checks find exactly one of 210 four-member subsets has pairwise-disjoint AS sets on the baseline, including both endpoints. Selecting the shared-bridge route for every member yields zero qualifying subsets. All ten then transit `1-ff00:0:150`. [Selected path IDs](fixture-ten/selections.json) |
| [Four endpoints](fixture/verified.json) | Two ISDs, two base TRCs, four AS chains and four directed paths. Twelve AS entries cover four three-AS core segments. | Each direction of two interdomain connections has a separately signed segment. Every path shares the same pair of core ASes when endpoints are included. The fixture supports tests comparing logical path exposure with separately enrolled service attributes. |

The two directories are independently generated PKIs. Each contains a verifier input (`trust.json`), a portable public evidence bundle (`bundle.json`), and the expected native report (`verified.json`). A relying party provisions the correct trust input, including epoch and root SHA-256 digests, independently of the prover. It supplies the authorized service selection separately. The example choice file enumerates experimental assignments, with equal source/destination pairs across the two choices. A proof that covers a deployed selection needs the application's commitment to that choice. Publishing the experimental choices and enrollment labels supports reproducibility. Their confidentiality in a deployment depends on keeping the witness and corresponding external metadata private.

## Reproduce the native reports

Build with Go 1.26.4 and Git. Supply a clean SCION checkout at revision `2c6b1976644970af8ab003d54c288c08595cddc3`. Normal Go module download rules apply during the build. With an existing Linux/amd64 Bazel build of that revision, the optional `--bazel-output-base` accepts the path printed by `bazel info output_base` and uses its populated source and SDK cache offline.

```sh
python3 native/build.py /path/to/scion /tmp/scion-evidence --test
/tmp/scion-evidence verify native/fixture-ten/trust.json native/fixture-ten/bundle.json > /tmp/verified-ten.json
cmp /tmp/verified-ten.json native/fixture-ten/verified.json
/tmp/scion-evidence verify native/fixture/trust.json native/fixture/bundle.json > /tmp/verified-four.json
cmp /tmp/verified-four.json native/fixture/verified.json
```

Adding `--benchmark` runs the standard Go benchmark for both workloads five times at one second per sample. The measured function receives the outer bundle in memory. It decodes the DER TRCs, PEM chains and protobuf segments, authenticates them, runs the path combinator and builds the normalized output. It excludes disk I/O, outer JSON decoding, process startup, enrollment and external inventory checking, enclave execution, and ZK proving.

Five measured warm in-process samples on a Linux/amd64 Core i7-13700H with Go 1.26.4 had median 1.97 ms for all four paths and 6.58 ms for the larger twenty-path catalog. The twenty-path samples range from 5.91 to 7.16 ms. Each sample is the Go benchmark’s average per operation across its iteration count. [Measured benchmark output](benchmark.txt)

To generate a new independent PKI, use a matching upstream `scion-pki` executable and a new output directory. Each generation uses a temporary directory, fresh SCION testcrypto keys and fresh symmetric hop MAC keys. Only public certificates, signed segment bytes, public verifier settings, choices and reports are exported. New signatures, root pins, timestamps, path identifiers and credential lifetimes will differ. A service credential or selection signed against an earlier generation applies only to that earlier snapshot.

```sh
/tmp/scion-evidence generate-ten /path/to/scion-pki native/topology-ten.yml /tmp/new-ten-host-pki
/tmp/scion-evidence generate /path/to/scion-pki native/topology.yml /tmp/new-four-host-pki
```

## What verification establishes

1. Match the root set to the configured digests and ISDs. Check base TRC content, voting signatures and validity at the supplied audit epoch. Each fixture has one test voting AS in each ISD. No single verifier receives evidence of real operator independence from those votes.
2. Validate the two-certificate AS/issuing-CA chain against the correct TRC using `cppki.VerifyChain`. Check the ISD scope of the leaf, CA and roots. Require each participating AS to be listed as a core AS in its TRC. The profile uses one AS chain per AS and one base TRC per ISD.
3. Parse and structurally validate each native protobuf segment, enforce a simple core path and live hop fields, and check the verification key ID, signer IA, TRC version, signature time and certified key. Verify every signature with `segment.VerifyASEntry`, using the original signed envelopes and preceding entries. The generator issues an authentic temporary hop MAC for each AS. Ordinary external verifiers authenticate the MAC bytes inside the signed control-plane statement. Per-packet forwarding and private router-key checks are separate claims. [Native segment validation](https://github.com/scionproto/scion/blob/2c6b1976644970af8ab003d54c288c08595cddc3/pkg/segment/seg.go) · [SCION CP-PKI checks](https://datatracker.ietf.org/doc/html/draft-dekater-scion-pki-15#section-4.2.2)
4. Call upstream `combinator.Combine` with the destination's signed core segment and the reverse construction direction used for forwarding. Extract the source, destination, ordered traversed ASes, and ordered `{ia,id}` interfaces. The expiry is conservative across selected certificates, relevant ISD root validity and usable hop fields. The path ID is SHA-256 over `scion-core-route/v1`, a NUL byte, big-endian uint64 source IA, destination IA, interface count, and the ordered IA/ID pairs as big-endian uint64s, followed by the upstream encoded forwarding-path bytes. Different hop fields or interfaces can thus change the selected descriptor even when the AS sequence is identical. [Reference path combinator](https://github.com/scionproto/scion/blob/2c6b1976644970af8ab003d54c288c08595cddc3/private/path/combinator/combinator.go)
5. Pass the report to a selector/enrollment verifier that matches application keys to the selected path IDs, scope, time and service attachments. For logical AS disjointness across this fixture, normalize the verified IAs into the agreed AS-identity namespace before converting sets to masks. For physical providers, separately authorize an issuer competent to attest bounds on each named dependency. Moving native validation outside the ZK circuit places its correctness in the normalizer or verifier that ran these checks.

Both fixtures grant 5,400 seconds between the audit epoch and the first operative path expiry. This controlled setting tests exact signed-path agreement. It supplies no observation of live routers, service location, commercial provider relationships or the fraction of deployment paths with available evidence. Broader profiles require TRC updates/grace periods, non-core segments, peering, shortcuts and production clock policies.

The tests replay both archived reports, enumerate the ten-host controls, and reject a changed AS signature, a wrong bound signer, changes to a signed predecessor, unauthenticated/missing TRCs or chains, a future segment, an expired segment and a duplicate path.
