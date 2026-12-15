package main

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/scionproto/scion/pkg/addr"
	cpb "github.com/scionproto/scion/pkg/proto/control_plane"
	cryptopb "github.com/scionproto/scion/pkg/proto/crypto"
	"github.com/scionproto/scion/pkg/scrypto"
	"github.com/scionproto/scion/pkg/scrypto/cppki"
	"github.com/scionproto/scion/pkg/scrypto/signed"
	seg "github.com/scionproto/scion/pkg/segment"
	spath "github.com/scionproto/scion/pkg/slayers/path"
	"google.golang.org/protobuf/proto"
)

type fixtureSigner struct {
	key   crypto.Signer
	keyID []byte
	at    time.Time
}

func (s fixtureSigner) Sign(_ context.Context, body []byte, ad ...[]byte) (*cryptopb.SignedMessage, error) {
	n := 0
	for _, a := range ad {
		n += len(a)
	}
	return signed.Sign(signed.Header{SignatureAlgorithm: signed.ECDSAWithSHA256, VerificationKeyID: s.keyID, Timestamp: s.at, AssociatedDataLength: n}, body, s.key, ad...)
}

type member struct {
	ia     addr.IA
	signer fixtureSigner
	hopKey [16]byte
}

func createSegment(nodes []member, route []int, segmentID uint16, at time.Time) ([]byte, error) {
	s, err := seg.CreateSegment(at, segmentID)
	if err != nil {
		return nil, err
	}
	info := spath.InfoField{SegID: segmentID, Timestamp: uint32(at.Unix()), ConsDir: true}
	for i, index := range route {
		node := nodes[index]
		var ingress, egress uint16
		var next addr.IA
		if i > 0 {
			ingress = uint16(route[i-1] + 1)
		}
		if i+1 < len(route) {
			egress = uint16(route[i+1] + 1)
			next = nodes[route[i+1]].ia
		}
		hf := spath.HopField{ExpTime: 15, ConsIngress: ingress, ConsEgress: egress}
		mac, err := scrypto.InitMac(node.hopKey[:])
		if err != nil {
			return nil, err
		}
		hf.Mac = spath.MAC(mac, info, hf, nil)
		entry := seg.ASEntry{Local: node.ia, Next: next, MTU: 1472, HopEntry: seg.HopEntry{HopField: seg.HopField{ExpTime: hf.ExpTime, ConsIngress: ingress, ConsEgress: egress, MAC: hf.Mac}}}
		if i > 0 {
			entry.HopEntry.IngressMTU = 1472
		}
		if err := s.AddASEntry(context.Background(), entry, node.signer); err != nil {
			return nil, err
		}
		info.UpdateSegID(hf.Mac)
	}
	return proto.Marshal(seg.PathSegmentToPB(s))
}

func topologyProfile(ten bool) ([]string, [][]int) {
	if !ten {
		return []string{"1-ff00:0:110", "1-ff00:0:120", "2-ff00:0:210", "2-ff00:0:220"}, [][]int{{2, 1, 0}, {0, 1, 2}, {3, 2, 1}, {1, 2, 3}}
	}
	names := []string{
		"1-ff00:0:110", "1-ff00:0:111", "2-ff00:0:210",
		"1-ff00:0:120", "2-ff00:0:211", "2-ff00:0:220",
		"2-ff00:0:230", "1-ff00:0:113", "1-ff00:0:130",
		"2-ff00:0:240", "2-ff00:0:213", "1-ff00:0:140",
		"1-ff00:0:150",
	}
	selected := [][]int{{0, 1, 2}, {3, 4, 5}, {6, 7, 8}, {9, 10, 11}, {1, 3, 4}, {2, 5, 3}, {4, 6, 0}, {5, 1, 11}, {7, 8, 9}, {10, 2, 8}}
	routes := slices.Clone(selected)
	for _, r := range selected {
		routes = append(routes, []int{r[0], 12, r[2]})
	}
	return names, routes
}

func generate(pki, topology, out string, ten bool) error {
	// Generate dedicated throwaway keys. Never accept key files or use external AS secrets.
	scratch, err := os.MkdirTemp("", "scion-evidence-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(scratch)
	cmd := exec.Command(pki, "testcrypto", "-t", topology, "-o", scratch)
	if msg, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("testcrypto: %s: %w", msg, err)
	}
	at := time.Now().UTC().Truncate(time.Second)
	pin := Trust{Epoch: at.Unix()}
	var b Bundle
	for _, isd := range []int{1, 2} {
		raw, err := os.ReadFile(filepath.Join(scratch, "trcs", fmt.Sprintf("ISD%d-B1-S1.trc", isd)))
		if err != nil {
			return err
		}
		if block, _ := pem.Decode(raw); block != nil {
			raw = block.Bytes
		}
		b.TRCs = append(b.TRCs, raw)
		pin.Roots = append(pin.Roots, RootPin{uint16(isd), digest(raw)})
	}
	var nodes []member
	names, routes := topologyProfile(ten)
	for _, name := range names {
		ia := addr.MustParseIA(name)
		asFile := strings.ReplaceAll(ia.AS().String(), ":", "_")
		chain, err := os.ReadFile(filepath.Join(scratch, "certs", fmt.Sprintf("ISD%d-AS%s.pem", ia.ISD(), asFile)))
		if err != nil {
			return err
		}
		b.Chains = append(b.Chains, chain)
		certs, err := cppki.ParsePEMCerts(chain)
		if err != nil {
			return err
		}
		raw, err := os.ReadFile(filepath.Join(scratch, "AS"+asFile, "crypto/as/cp-as.key"))
		if err != nil {
			return err
		}
		block, _ := pem.Decode(raw)
		if block == nil {
			return fmt.Errorf("testcrypto key missing for %s", name)
		}
		key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			return err
		}
		signer, ok := key.(crypto.Signer)
		if !ok {
			return fmt.Errorf("unsupported test key for %s", name)
		}
		keyID, err := proto.Marshal(&cpb.VerificationKeyID{IsdAs: uint64(ia), TrcBase: 1, TrcSerial: 1, SubjectKeyId: certs[0].SubjectKeyId})
		if err != nil {
			return err
		}
		node := member{ia: ia, signer: fixtureSigner{signer, keyID, at}}
		if _, err := rand.Read(node.hopKey[:]); err != nil {
			return err
		}
		nodes = append(nodes, node)
	}
	for i, route := range routes {
		construction := slices.Clone(route)
		slices.Reverse(construction)
		raw, err := createSegment(nodes, construction, uint16(1100+i), at)
		if err != nil {
			return err
		}
		b.Segments = append(b.Segments, raw)
	}
	report, err := verify(pin, b)
	if err != nil {
		return fmt.Errorf("generated fixture verification: %w", err)
	}
	if err := os.Mkdir(out, 0755); err != nil {
		return err
	}
	type output struct {
		name string
		data any
	}
	files := []output{{"trust.json", pin}, {"bundle.json", b}, {"verified.json", report}}
	if ten {
		ids := map[string]string{}
		for _, r := range report.Paths {
			ids[strings.Join(r.ASes, ",")] = r.ID
		}
		choices := make([]string, len(routes))
		for i, route := range routes {
			seq := []string{names[route[0]], names[route[1]], names[route[2]]}
			choices[i] = ids[strings.Join(seq, ",")]
			if choices[i] == "" {
				return fmt.Errorf("missing generated route for %v", seq)
			}
		}
		files = append(files, output{"selections.json", map[string][]string{"baseline": choices[:10], "shared_bridge": choices[10:]}})
	}
	for _, f := range files {
		raw, err := json.MarshalIndent(f.data, "", "  ")
		if err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(out, f.name), append(raw, '\n'), 0644); err != nil {
			return err
		}
	}
	return nil
}
