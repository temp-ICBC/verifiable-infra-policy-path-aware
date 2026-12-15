// Command scion-evidence replays signed core segments for a pinned historical audit.
package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"sort"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/scionproto/scion/pkg/addr"
	cpb "github.com/scionproto/scion/pkg/proto/control_plane"
	cryptopb "github.com/scionproto/scion/pkg/proto/crypto"
	"github.com/scionproto/scion/pkg/scrypto/cppki"
	"github.com/scionproto/scion/pkg/scrypto/signed"
	seg "github.com/scionproto/scion/pkg/segment"
	"github.com/scionproto/scion/private/path/combinator"
)

type RootPin struct {
	ISD    uint16 `json:"isd"`
	Digest string `json:"sha256"`
}

type Trust struct {
	Epoch int64     `json:"epoch"`
	Roots []RootPin `json:"roots"`
}

type Bundle struct {
	TRCs     [][]byte `json:"base_trcs_der"`
	Chains   [][]byte `json:"as_chains_pem"`
	Segments [][]byte `json:"core_segments_proto"`
}

type Interface struct {
	IA string `json:"ia"`
	ID uint64 `json:"id"`
}

type Route struct {
	ID         string      `json:"id"`
	Src        string      `json:"src"`
	Dst        string      `json:"dst"`
	ASes       []string    `json:"ases"`
	Interfaces []Interface `json:"interfaces"`
	Expires    int64       `json:"expires"`
}
type Report struct {
	Trust
	Paths []Route `json:"paths"`
}

func digest(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func readJSON(file string, out any) error {
	f, err := os.Open(file)
	if err != nil {
		return err
	}
	defer f.Close()
	d := json.NewDecoder(f)
	d.DisallowUnknownFields()
	if err := d.Decode(out); err != nil {
		return err
	}
	if err := d.Decode(new(any)); err != io.EOF {
		return errors.New("expected a single JSON document")
	}
	return nil
}

type entryVerifier struct {
	ia          addr.IA
	leaf        *x509.Certificate
	root        *cppki.TRC
	segmentTime time.Time
	at          time.Time
}

func (v entryVerifier) Verify(_ context.Context, msg *cryptopb.SignedMessage, ad ...[]byte) (*signed.Message, error) {
	h, err := signed.ExtractUnverifiedHeader(msg)
	if err != nil {
		return nil, err
	}
	var key cpb.VerificationKeyID
	if err := proto.Unmarshal(h.VerificationKeyID, &key); err != nil {
		return nil, err
	}
	if key.IsdAs != uint64(v.ia) || len(key.SubjectKeyId) == 0 || !bytes.Equal(key.SubjectKeyId, v.leaf.SubjectKeyId) ||
		key.TrcBase != uint64(v.root.ID.Base) || key.TrcSerial != uint64(v.root.ID.Serial) {
		return nil, fmt.Errorf("signer identity, key or TRC mismatch for %s", v.ia)
	}
	if h.Timestamp.Before(v.segmentTime) || h.Timestamp.After(v.at) || h.Timestamp.Before(v.leaf.NotBefore) || !v.root.Validity.Contains(h.Timestamp) {
		return nil, fmt.Errorf("signature time outside accepted window for %s", v.ia)
	}
	return signed.Verify(msg, v.leaf.PublicKey, ad...)
}

type authority struct {
	cert    *x509.Certificate
	trc     *cppki.TRC
	expires time.Time
}

func authorities(pin Trust, b Bundle, at time.Time) (map[addr.IA]authority, error) {
	expected := map[addr.ISD]string{}
	for _, p := range pin.Roots {
		id := addr.ISD(p.ISD)
		_, exists := expected[id]
		if p.ISD == 0 || exists || len(p.Digest) != 64 {
			return nil, errors.New("invalid or duplicate root pin")
		}
		expected[id] = p.Digest
	}
	if len(expected) == 0 || len(b.TRCs) != len(expected) {
		return nil, errors.New("root set differs from configured pins")
	}
	roots := map[addr.ISD]*cppki.TRC{}
	expiries := map[addr.ISD]time.Time{}
	for _, raw := range b.TRCs {
		st, err := cppki.DecodeSignedTRC(raw)
		if err != nil {
			return nil, err
		}
		t := &st.TRC
		id := t.ID.ISD
		if expected[id] != digest(raw) || roots[id] != nil {
			return nil, fmt.Errorf("untrusted or duplicate root for ISD %d", id)
		}
		if !t.ID.IsBase() || !t.Validity.Contains(at) {
			return nil, fmt.Errorf("base TRC not valid at audit time")
		}
		if err = st.Verify(nil); err != nil {
			return nil, err
		}
		roots[id] = t
		limit := t.Validity.NotAfter
		anchors, err := t.RootCerts()
		if err != nil {
			return nil, err
		}
		for _, anchor := range anchors {
			ia, err := cppki.ExtractIA(anchor.Subject)
			if err != nil || ia.ISD() != id {
				return nil, errors.New("root not scoped to the indicated ISD")
			}
			if anchor.NotAfter.Before(limit) {
				limit = anchor.NotAfter
			}
		}
		expiries[id] = limit
	}
	result := map[addr.IA]authority{}
	for _, raw := range b.Chains {
		c, err := cppki.ParsePEMCerts(raw)
		if err != nil {
			return nil, err
		}
		if len(c) != 2 {
			return nil, errors.New("expected AS and issuing CA")
		}
		ia, err := cppki.ExtractIA(c[0].Subject)
		if err != nil {
			return nil, err
		}
		ca, err := cppki.ExtractIA(c[1].Subject)
		if err != nil || ca.ISD() != ia.ISD() {
			return nil, errors.New("CA outside signing AS's ISD")
		}
		if _, dup := result[ia]; dup {
			return nil, fmt.Errorf("duplicate chain for %s", ia)
		}
		trc := roots[ia.ISD()]
		if trc == nil {
			return nil, fmt.Errorf("no root for %s", ia)
		}
		if err := cppki.VerifyChain(c, cppki.VerifyOptions{TRC: []*cppki.TRC{trc}, CurrentTime: at}); err != nil {
			return nil, err
		}
		until := expiries[ia.ISD()]
		for _, cert := range c {
			if cert.NotAfter.Before(until) {
				until = cert.NotAfter
			}
		}
		result[ia] = authority{c[0], trc, until}
	}
	return result, nil
}

func normalize(raw []byte, at time.Time, auth map[addr.IA]authority) (Route, error) {
	var out Route
	var pb cpb.PathSegment
	if err := proto.Unmarshal(raw, &pb); err != nil {
		return out, err
	}
	if len(pb.AsEntries) < 2 || len(pb.AsEntries) > 63 {
		return out, errors.New("core segment requires 2 to 63 AS entries")
	}
	for _, ae := range pb.AsEntries {
		if ae.GetSigned() == nil {
			return out, errors.New("missing signed AS entry")
		}
	}
	s, err := seg.SegmentFromPB(&pb)
	if err != nil {
		return out, err
	}
	until := s.MinExpiry()
	if at.Before(s.Info.Timestamp) || !at.Before(until) {
		return out, errors.New("segment outside audit window")
	}
	seen := map[addr.IA]bool{}
	for i, entry := range s.ASEntries {
		a, ok := auth[entry.Local]
		if !ok || !slices.Contains(a.trc.CoreASes, entry.Local.AS()) {
			return out, fmt.Errorf("missing core AS authority for %s", entry.Local)
		}
		if seen[entry.Local] || len(entry.PeerEntries) > 0 {
			return out, errors.New("profile requires simple core segment without peerings")
		}
		seen[entry.Local] = true
		hf := entry.HopEntry.HopField
		if (i > 0 && hf.ConsIngress == 0) || (i+1 < len(s.ASEntries) && hf.ConsEgress == 0) {
			return out, errors.New("zero internal interface")
		}
		v := entryVerifier{entry.Local, a.cert, a.trc, s.Info.Timestamp, at}
		if err := s.VerifyASEntry(context.Background(), v, i); err != nil {
			return out, fmt.Errorf("signature of AS %s: %w", entry.Local, err)
		}
		if a.expires.Before(until) {
			until = a.expires
		}
	}
	// Core segments from the lookup service are used in reverse construction direction.
	src, dst := s.ASEntries[len(s.ASEntries)-1].Local, s.ASEntries[0].Local
	paths := combinator.Combine(src, dst, nil, []*seg.PathSegment{s}, nil, false)
	if len(paths) != 1 {
		return out, errors.New("expected one canonical forwarding path")
	}
	path := paths[0]
	if path.Metadata.Expiry.Before(until) {
		until = path.Metadata.Expiry
	}
	if !at.Before(until) {
		return out, errors.New("no remaining validity")
	}
	out = Route{Src: src.String(), Dst: dst.String(), Expires: until.Unix()}
	var descriptor bytes.Buffer
	descriptor.WriteString("scion-core-route/v1\x00")
	for _, v := range []uint64{uint64(src), uint64(dst), uint64(len(path.Metadata.Interfaces))} {
		binary.Write(&descriptor, binary.BigEndian, v)
	}
	for _, f := range path.Metadata.Interfaces {
		out.Interfaces = append(out.Interfaces, Interface{f.IA.String(), uint64(f.ID)})
		if len(out.ASes) == 0 || out.ASes[len(out.ASes)-1] != f.IA.String() {
			out.ASes = append(out.ASes, f.IA.String())
		}
		binary.Write(&descriptor, binary.BigEndian, uint64(f.IA))
		binary.Write(&descriptor, binary.BigEndian, uint64(f.ID))
	}
	descriptor.Write(path.SCIONPath.Raw)
	out.ID = digest(descriptor.Bytes())
	return out, nil
}

func verify(pin Trust, b Bundle) (Report, error) {
	out := Report{Trust: pin}
	if pin.Epoch <= 0 || len(b.Segments) == 0 {
		return out, errors.New("missing epoch or segments")
	}
	at := time.Unix(pin.Epoch, 0).UTC()
	auth, err := authorities(pin, b, at)
	if err != nil {
		return out, err
	}
	seen := map[string]bool{}
	for _, raw := range b.Segments {
		route, err := normalize(raw, at, auth)
		if err != nil {
			return out, err
		}
		if seen[route.ID] {
			return out, errors.New("duplicate path")
		}
		seen[route.ID] = true
		out.Paths = append(out.Paths, route)
	}
	sort.Slice(out.Paths, func(i, j int) bool { return out.Paths[i].ID < out.Paths[j].ID })
	return out, nil
}

func run(args []string) error {
	if len(args) == 4 && (args[0] == "generate" || args[0] == "generate-ten") {
		return generate(args[1], args[2], args[3], args[0] == "generate-ten")
	}
	if len(args) != 3 || args[0] != "verify" {
		return errors.New("usage: scion-evidence verify TRUST.json BUNDLE.json | generate[-ten] SCION-PKI TOPOLOGY.yml NEW-DIR")
	}
	var p Trust
	var b Bundle
	if err := readJSON(args[1], &p); err != nil {
		return err
	}
	if err := readJSON(args[2], &b); err != nil {
		return err
	}
	result, err := verify(p, b)
	if err != nil {
		return err
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(result)
}
func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
