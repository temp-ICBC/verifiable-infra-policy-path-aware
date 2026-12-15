# Observed AS overlap in RIPE RIS

The study uses [RIPE NCC's Routing Information Service (RIS)](https://www.ripe.net/ris)
through the [RIPEstat BGP State API](https://data.stat.ripe.net/docs/data-api/api-endpoints/bgp-state).
[RIPE Atlas](https://atlas.ripe.net/) provided the prefix sampling frame.
The observations are AS sequences reported by BGP peers to collectors.
Distinct observations from one peer AS can arise at different routers or sites.
We use them as hypothetical route choices, with no inference about SCION,
forwarding, validator identity, simultaneous availability or failover.

The source data remain subject to the
[RIPEstat service terms](https://www.ripe.net/about-us/legal/ripestat-service-terms-and-conditions/).
Article 3.2 requires research notification to stat@ripe.net and attribution.
Article 3.3 restricts redistribution of RIPEstat data. This archive contains
our analysis and aggregate statistics, without raw responses, path lists,
addresses, probe identifiers or locations. It grants no license to the
underlying data.

## Reproduction

Run from the root with a local directory of historical responses.

```sh
python3 -B -m committee.ris_study INPUT_DIRECTORY --verify
```

The analysis runs offline. The directory needs one plain JSON response named
`ris-*.json` per prefix. If supplied, `manifest.json` contains an `inputs`
array of records with `file` and `sha256` for integrity checks. If supplied,
`atlas-first-page.json` is the historical Atlas API response that the code uses
to check the prefix sample. The verification flag compares every reported
aggregate and a SHA-256 digest of the ordered, normalized route arrays with
`results.json`. Omit the flag for a different sample.

The original snapshot was collected on 8 November 2026. Data preparation used
the first 500 public connected probes returned by the Atlas v2 probes endpoint
with `status=1&is_public=true&page_size=500`. It retained 465 entries with an
IPv4 prefix, IPv4 ASN and recorded coordinates. Python's Random(6705) shuffled
these in API order. The first 50 selected 49 distinct IPv4 prefixes. Each BGP
State resource was one of those prefixes. All responses had the same state
timestamp, 2026-11-08T17:59:57 UTC. Exact reproduction requires the original
sampling frame and state. A later Atlas query can draw different probes.
The convenience sample and filtering for multiple paths prevent
population-level inference.

The study collapses adjacent AS repeats and excludes self paths, loops and
noninteger sequences. It groups exact-prefix observations by the first and last AS,
independently for each prefix. Each retained pair has at least two distinct
AS sequences to a common prefix. Of the 739 eligible pairs, 32 had two
qualifying prefixes. For these the prefix string with the lower SHA-256
digest determines the menu. Within each menu, the code orders routes by
AS count and then lexicographic AS sequence.

For each of 10,000 trials, Python's Random(20261215) samples ten distinct
ordered pairs uniformly without replacement. The same trials evaluate one,
two or all paths. The cap allows three members per AS. The group test seeks
four members whose aggregate AS sets are pairwise disjoint. Both tests
include endpoints. The 172-AS experiment evaluates the policy offline.

## Sensitivity to the sample

The Wilson score intervals quantify Monte Carlo error conditional on this
fixed pool. Each trial starts a fresh draw, so committees may overlap across
trials. The `capWilson95` field concerns the cap alone. The `wilson95` field
concerns the conjunction. For independent retries, `byEight` and `byEight95`
apply the increasing function `1 − (1 − p)^8` to the joint estimate and its
interval endpoints. These intervals do not capture uncertainty about a new
population of networks.

To measure the influence of individual prefixes, we removed each of the 46
represented prefixes in turn. We discarded any draw containing a pair assigned
to that prefix, keeping all other menus fixed. Conditioning on exclusion
preserves uniform sampling among the remaining pairs. Each deletion retained
at least 7,402 trials. The range of the resulting full-union joint estimates
was 5.29% to 7.53%. These are sensitivity extrema.

We repeated the paired draws on 356 menus whose first two paths had equal AS
counts, resetting the same random seed. Admitting the second path under union
reduced joint passes from 2,380 to 681. The restriction changes the pool.
It isolates alternatives of the same length within each menu, while allowing
route composition and total union size to change.

We ranked ASes that never appeared as endpoints by the number of menus
containing them anywhere, breaking ties by increasing ASN. AS1299 and AS3356
appeared in 337 and 270 menus respectively. Among 6,805 draws that passed on
the shortest path and failed on the full union, 6,275 exceeded the cap on
one or both. Other ASes can exceed the cap on those same draws. These counts
measure co-occurrence and do not assign a unique cause to each failure.

## Inference from repeated selection

Each ordered pair stands for one persistent synthetic key. Across all
projections the target is the same binary attribute, presence of the most
prevalent transit AS (AS1299) anywhere in its full menu. We use 337 positives
and 402 negatives. The observer sees the public draw sequence through first
success or exhaustion. This reveals the decisions for that prefix of the
sequence. We assume no access to the underlying menu for a named key.

Each of ten blocks uses a fresh random seed from 20261216 through 20261225.
For each of 1,000 rounds, we generate 32 independent ten-key draws. Each
policy and budget uses the same tape, stopping at its first success or its
budget of 1, 8 or 32. We report the aggregate success rate and number of
rejected draws per round, plus median AUC across blocks. AUC assigns half a
point to a tied positive-negative pair. All results are conditional on fixed
menus and persistent identities.

The control score is the negative count of appearances on the unfiltered first
draw. The frequency score is the negative count of appearances in successful
committees. A calibrated observer additionally uses class-level rates, estimated
on the initial 10,000 labeled draws. For class `c`, its rate `q_c` is the number
of seats from that class on accepted draws plus one, divided by all seats from
that class plus two. For a key seen on `s` successful and `f` failed draws, the
score is

```
s log(q_1 / q_0) + f log((1 − q_1) / (1 − q_0)).
```

Calibration and evaluation use the same population with disjoint random seeds.
Only the aggregate class rates enter this score. It approximates the evidence
from repeated appearances as independent and ignores which other keys were
present. Its AUC measures the performance of this particular observer.

The field `stoppingEntropyBits` is the entropy of the first-success index
including a separate exhaustion symbol. For independent attempts with joint
success probability `p`, this is the binary entropy of `p` times the expected
number of attempts, `[1 − (1 − p)^B] / p`, with entropy zero for deterministic
outcomes. We use the calibration estimate of `p`. This measures variability
of the public stopping symbol over random tapes. It does not estimate the
mutual information between a particular key's class and its public transcript.


## Paired scores and circuit consistency

The ratio score is the negative fraction of visible appearances that
succeeded. A never-observed key receives the negative overall acceptance
rate from calibration. All trials use unit weights, so weights alone give
a constant score and AUC 0.5. We report the 25th, 50th and 75th percentiles
of the block AUCs and of differences from inverse winner frequency within
each block. Percentile interpolation uses the index p times (n minus 1).
A [separate witness check](witness.md) evaluates the 256-label compliance
circuit using the full-union masks from the same historical data.
