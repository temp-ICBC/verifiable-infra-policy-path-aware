package main

import (
	"context"
	"math/bits"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	cpb "github.com/scionproto/scion/pkg/proto/control_plane"
	seg "github.com/scionproto/scion/pkg/segment"
	"google.golang.org/protobuf/proto"
)

func fixture(tb testing.TB) (Trust, Bundle, Report) {
	return loadFixture(tb, fixtureDir())
}

func fixtureDir() string {
	if basedir := os.Getenv("SCION_EVIDENCE_FIXTURE"); basedir != "" {
		return basedir
	}
	return "fixture"
}

func loadFixture(tb testing.TB, dir string) (Trust, Bundle, Report) {
	tb.Helper()

	var p Trust
	var b Bundle
	var expected Report
	for f, v := range map[string]any{"trust.json": &p, "bundle.json": &b, "verified.json": &expected} {
		if err := readJSON(filepath.Join(dir, f), v); err != nil {
			tb.Fatal(err)
		}
	}
	return p, b, expected
}

func TestPositiveReferencePaths(t *testing.T) {
	p, b, expected := fixture(t)
	actual, err := verify(p, b)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(actual, expected) {
		t.Fatal("report differs from archived evidence")
	}
	wanted := map[string][]string{
		"1-ff00:0:110": {"1-ff00:0:110", "1-ff00:0:120", "2-ff00:0:210"},
		"2-ff00:0:210": {"2-ff00:0:210", "1-ff00:0:120", "1-ff00:0:110"},
		"1-ff00:0:120": {"1-ff00:0:120", "2-ff00:0:210", "2-ff00:0:220"},
		"2-ff00:0:220": {"2-ff00:0:220", "2-ff00:0:210", "1-ff00:0:120"},
	}
	for _, r := range actual.Paths {
		if !reflect.DeepEqual(r.ASes, wanted[r.Src]) || len(r.Interfaces) != 4 || r.Expires <= p.Epoch {
			t.Fatalf("unexpected directed route %+v", r)
		}
		delete(wanted, r.Src)
	}
	if len(wanted) != 0 {
		t.Fatal("missing route")
	}
}

func TestRejectChangedEvidence(t *testing.T) {
	cases := map[string]func(*Trust, *Bundle){
		"unrecognized-trust-digest": func(p *Trust, b *Bundle) { p.Roots[0].Digest = p.Roots[1].Digest },
		"missing-trc":               func(p *Trust, b *Bundle) { b.TRCs = b.TRCs[1:] },
		"missing-certificate-chain": func(p *Trust, b *Bundle) { b.Chains = b.Chains[1:] },
		"stale-segment":             func(p *Trust, b *Bundle) { p.Epoch += 5400 },
		"future-segment":            func(p *Trust, b *Bundle) { p.Epoch-- },
		"changed-AS-signature": func(p *Trust, b *Bundle) {
			var pb cpb.PathSegment
			if err := proto.Unmarshal(b.Segments[0], &pb); err != nil {
				t.Fatal(err)
			}
			pb.AsEntries[len(pb.AsEntries)-1].Signed.Signature[0] ^= 1
			var err error
			b.Segments[0], err = proto.Marshal(&pb)
			if err != nil {
				t.Fatal(err)
			}
		},
		"duplicate-route": func(p *Trust, b *Bundle) { b.Segments = append(b.Segments, b.Segments[0]) },
	}
	for label, mutate := range cases {
		t.Run(label, func(t *testing.T) {
			p, b, _ := fixture(t)
			mutate(&p, &b)
			if _, err := verify(p, b); err == nil {
				t.Fatal("accepted invalid fixture")
			}
		})
	}
}

func TestSignatureBindsPredecessorAndIA(t *testing.T) {
	p, b, _ := fixture(t)
	at := time.Unix(p.Epoch, 0)
	auth, err := authorities(p, b, at)
	if err != nil {
		t.Fatal(err)
	}
	var pb cpb.PathSegment
	if err := proto.Unmarshal(b.Segments[0], &pb); err != nil {
		t.Fatal(err)
	}
	s, err := seg.SegmentFromPB(&pb)
	if err != nil {
		t.Fatal(err)
	}
	last := len(s.ASEntries) - 1
	ia := s.ASEntries[last].Local
	a := auth[ia]
	v := entryVerifier{ia, a.cert, a.trc, s.Info.Timestamp, at}
	ctx := context.Background()
	if err := s.VerifyASEntry(ctx, v, last); err != nil {
		t.Fatal(err)
	}
	wrong := v
	wrong.ia = s.ASEntries[0].Local
	if err := s.VerifyASEntry(ctx, wrong, last); err == nil {
		t.Fatal("accepted mismatched entry signer")
	}
	s.ASEntries[0].Signed.Signature[0] ^= 1
	if err := s.VerifyASEntry(ctx, v, last); err == nil {
		t.Fatal("accepted last signature after preceding bytes were changed")
	}
}

func BenchmarkNativeNormalization(b *testing.B) {
	p, e, _ := fixture(b)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := verify(p, e); err != nil {
			b.Fatal(err)
		}
	}
}

func largeFixture() string { return filepath.Join(filepath.Dir(fixtureDir()), "fixture-ten") }

func TestNativeTenSelectionAndNegativeControl(t *testing.T) {
	dir := largeFixture()
	p, b, expected := loadFixture(t, dir)
	report, err := verify(p, b)
	if err != nil || !reflect.DeepEqual(report, expected) {
		t.Fatalf("replay mismatch: %v", err)
	}
	byID := map[string]Route{}
	labels := map[string]bool{}
	for _, r := range report.Paths {
		byID[r.ID] = r
		for _, ia := range r.ASes {
			labels[ia] = true
		}
	}
	if len(report.Paths) != 20 || len(labels) != 13 || len(b.Chains) != 13 {
		t.Fatalf("incomplete study topology")
	}
	var selection struct {
		Baseline []string `json:"baseline"`
		Bridge   []string `json:"shared_bridge"`
	}
	if err := readJSON(filepath.Join(dir, "selections.json"), &selection); err != nil {
		t.Fatal(err)
	}
	if len(selection.Baseline) != 10 || len(selection.Bridge) != 10 {
		t.Fatal("wrong selection size")
	}
	sources := map[string]bool{}
	for i, id := range selection.Baseline {
		x, y := byID[id], byID[selection.Bridge[i]]
		if len(x.ASes) != 3 || len(y.ASes) != 3 || x.Src != y.Src || x.Dst != y.Dst || sources[x.Src] || y.ASes[1] != "1-ff00:0:150" {
			t.Fatalf("incorrect path pairing at row %d", i)
		}
		sources[x.Src] = true
	}
	for index, selected := range [][]string{selection.Baseline, selection.Bridge} {
		count := 0
		for mask := 0; mask < 1<<10; mask++ {
			if bits.OnesCount(uint(mask)) != 4 {
				continue
			}
			used := map[string]bool{}
			disjoint := true
			for i, id := range selected {
				if mask&(1<<i) == 0 {
					continue
				}
				for _, ia := range byID[id].ASes {
					if used[ia] {
						disjoint = false
					}
					used[ia] = true
				}
			}
			if disjoint {
				count++
			}
		}
		if count != []int{1, 0}[index] {
			t.Fatalf("selection %d returned %d qualifying subsets", index, count)
		}
	}
}

func BenchmarkNativeNormalizationTen(b *testing.B) {
	p, e, _ := loadFixture(b, largeFixture())
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := verify(p, e); err != nil {
			b.Fatal(err)
		}
	}
}
