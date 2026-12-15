# Selection feasibility and disclosure

Run these commands from the project root using Python 3.11 or later.

```sh
python3 -m unittest committee.test_selection_study
python3 -m committee.selection_study --verify
```

Omit `--verify` to regenerate `committee/recorded/selection-study.json`. The
comparison with the larger circuit uses the same Circom and circomlib
installation as `circuits/first-counts.py`. To reproduce the separate
compilation result, run

```sh
python3 circuits/cap-only-counts.py | diff -u committee/recorded/cap-only-counts.json -
```

The compiler operates on temporary copies of the first-draw circuit.
It removes the pair and quartet check and retains the mask commitments,
public inputs, cap test and first-success logic. The resulting constraint
counts measure compilation only.

## Exact selection from a small number of route classes

Each key has one nonempty mask, unit weight and one of ten routes in
`menu_study.NAMES`. The cap limits each AS to three of ten seats. The
optional group rule requires four pairwise AS-disjoint members. The
balanced population has ten keys per route. The concentrated population
has 22 keys on each of the four distinguished routes and two on each
remaining route.

Let `m[j]` denote the class size. Recursion enumerates integer allocations
`v[j]` of the seats subject to remaining AS capacities and class sizes.
A feasible allocation occupies a block of exactly
`product(comb(m[j], v[j]))` ranks. Each allocation enters once, including
those supporting several quartets. A search on cumulative block sizes
locates the allocation. Mixed-radix division of the local rank yields a
subset rank per class. Lexicographic unranking then selects distinct keys
within each class. Each feasible committee belongs to one allocation and
has exactly one decomposition into class subsets, establishing a bijection.
The tests exhaust small asymmetric cases and check all four full-population
counts against the earlier independent enumeration.

A uniform integer below the total therefore selects uniformly from the
feasible sets whenever at least one exists. The worked example uses seeded
Python randomness for repeatability. A deployment needs unpredictable,
unbiased randomness and a way to prove completeness of the private
allocation table. The calculation is offline and has no proof of table
construction. Enumeration can grow combinatorially with the number of
distinct masks. The 121 feasible allocations for the balanced joint policy
depend on the small number of classes.

## Public observations across rounds

Draws are independent uniform ten-key subsets, sampled without replacement
within each draw. The same population and masks persist across rounds.
These simulations model the draw distribution without invoking a chain
adapter or a prover. Each trace uses the same draws across budgets, stopping
at the first success or the budget. The seed is 20261215. Each cell reports
the median AUC across 30 traces of 100 rounds each. A round corresponds to
one election. With a cadence of one election every ten minutes, for
example, 100 rounds span 16 hours and 40 minutes.

For single-draw success probability `p` and budget `B`, success has
probability `s = 1 - (1-p)^B`. The public index includes an exhaustion
symbol. On replay, the expected numbers of decisions and rejections are
`s/p` and `s/p - s`, respectively. By the entropy chain rule, each
reached trial contributes `h2(p)` bits of marginal entropy. Thus the index
entropy is `h2(p) s/p` with the limiting value zero at `p=0`. Under a
random permutation of the fixed class assignments this is an upper bound
on information about the assignment conditional on the public draws.
The index determines the labels for all reached trials. These labels
are dependent. The entropy bound neither estimates recovered route
identities nor ensures privacy under repeated elections.

The binary target is whether a key lies on a route in any disjoint
quartet of the full population. The cap-only experiment keeps this target
as a control. The synthetic variant replaces label `ff00:0:240` on the
fourth route by a fresh label, creating three possible quartets and seven
positive classes. This change tests mask sensitivity without making a
claim that the altered route is available in SCION.

* `winsAucMedian` ranks keys by appearances in accepted committees.
* `winsModelAucMedian` uses known aggregate masks and class sizes to
  compute marginal posterior odds given appearances in accepted committees.
* `prefixAucMedian` includes appearances in replayed rejected committees
  in those odds.

For a key in class `j`, let `q[j]` be its inclusion probability conditional
on acceptance. This equals the weighted mean number of seats in that class
divided by its size. Inclusion conditional on rejection has probability
`(0.1 - p q[j])/(1-p)` by total probability. Given a sequence of public
outcomes, the per-key inclusion indicators are conditionally independent
across draws. The model multiplies their Bernoulli likelihoods for each
class, weights by class size and sums separately over positive and negative
classes. The ratio is a score using only that key's inclusion history.
No secret per-key class enters the score. True classes enter AUC evaluation,
with half credit for ties. A joint attack using co-occurrence may reveal
more. These results concern stable synthetic route classes.

## Limits of short rejection certificates

Connect two vertices exactly when their masks are disjoint. A proper
three-colouring excludes a clique of size four. Search uses backtracking
to test existence of a colouring. Under identical nonempty masks, duplicate
vertices can reuse colours and cannot coexist in a clique. Hence one
representative per present class suffices for the synthetic support test.
Of 1,023 nonempty supports, all 959 without a quartet admit a colouring.

The second test reuses the 10,000 seeded samples of ordered pairs in
`menu_study.reference` with the first shortest path per pair. Of 7,006
samples without a quartet, 6,900 admit a colouring. Among the 80 samples
passing the cap, two lack a quartet and only one of these admits a
colouring. Failure to find a colouring cannot justify acceptance. The
study uses an exhaustive quartet check for ground truth. No colouring
constraint has been added to the election circuit.
