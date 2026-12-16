package main

import (
	"encoding/hex"
	"fmt"
	"testing"
)

// Reference vectors from the Certificate Transparency RFC 6962 test suite (leaf inputs, root hashes).
func TestMerkleRFC6962Vectors(t *testing.T) {
	leaves := [][]byte{{}, {0x00}, {0x10}, {0x20, 0x21}, {0x30, 0x31}, {0x40, 0x41, 0x42, 0x43}, {0x50, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57},
		{0x60, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68, 0x69, 0x6a, 0x6b, 0x6c, 0x6d, 0x6e, 0x6f}}
	roots := []string{
		"6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d",
		"fac54203e7cc696cf0dfcb42c92a1d9dbaf70ad9e621f4bd8d98662f00e3c125",
		"aeb6bcfe274b70a14fb067a5e5578264db0fa9b51af5e0ba159158f329e06e77",
		"d37ee418976dd95753c1c73862b9398fa2a2cf9b4ff0fdfe8b30cd95209614b7",
		"4e3bbb1f7b478dcfe71fb631631519a3bca12c9aefca1612bfce4c13a86264d4",
		"76e67dadbcdf1e10e1b74ddc608abd2f98dfb16fbce75277b5232a127f2087ef",
		"ddb89be403809e325750d3d263cd78929c2942b7942a34b77e122c9594a74c8c",
		"5dc9da79a70659a9ad559cb701ded9a2ab9d823aad2f4960cfe370eff4604328",
	}
	if got := hex.EncodeToString(MerkleRoot(nil)); got != "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" {
		t.Errorf("empty root %s", got)
	}
	for i, want := range roots {
		if got := hex.EncodeToString(MerkleRoot(leaves[:i+1])); got != want {
			t.Errorf("%d leaves: got %s want %s", i+1, got, want)
		}
	}
}

// The spec describes the tree as "an odd node promoted unchanged"; check it equals the RFC 6962 recursion.
func TestMerklePromotionEqualsRecursion(t *testing.T) {
	for n := 1; n <= 70; n++ {
		var hs [][]byte
		for i := 0; i < n; i++ {
			hs = append(hs, leafHash([]byte(fmt.Sprint("leaf", i))))
		}
		level := hs
		for len(level) > 1 {
			var next [][]byte
			for i := 0; i < len(level); i += 2 {
				if i+1 < len(level) {
					next = append(next, nodeHash(level[i], level[i+1]))
				} else {
					next = append(next, level[i])
				}
			}
			level = next
		}
		if hex.EncodeToString(level[0]) != hex.EncodeToString(MerkleRootFromHashes(hs)) {
			t.Fatalf("n=%d promotion differs from RFC 6962 recursion", n)
		}
	}
}

func TestInclusionProofs(t *testing.T) {
	for n := 1; n <= 40; n++ {
		var hs [][]byte
		for i := 0; i < n; i++ {
			hs = append(hs, leafHash([]byte(fmt.Sprint("leaf", i))))
		}
		root := MerkleRootFromHashes(hs)
		for m := 0; m < n; m++ {
			p := InclusionProof(hs, m)
			if err := VerifyInclusion(hs[m], m, n, p, root); err != nil {
				t.Fatalf("n=%d m=%d: %v", n, m, err)
			}
			if n > 1 {
				if VerifyInclusion(leafHash([]byte("other")), m, n, p, root) == nil {
					t.Fatalf("n=%d m=%d: wrong leaf accepted", n, m)
				}
				if VerifyInclusion(hs[m], (m+1)%n, n, p, root) == nil {
					t.Fatalf("n=%d m=%d: wrong index accepted", n, m)
				}
				q := append([]ProofStep{}, p...)
				if q[0].Side == "L" {
					q[0].Side = "R"
				} else {
					q[0].Side = "L"
				}
				if VerifyInclusion(hs[m], m, n, q, root) == nil {
					t.Fatalf("n=%d m=%d: flipped side accepted", n, m)
				}
				if VerifyInclusion(hs[m], m, n, p[:len(p)-1], root) == nil {
					t.Fatalf("n=%d m=%d: truncated proof accepted", n, m)
				}
				if VerifyInclusion(hs[m], m, n, append(append([]ProofStep{}, p...), p[0]), root) == nil {
					t.Fatalf("n=%d m=%d: extended proof accepted", n, m)
				}
			}
		}
	}
}

func TestMerkleTamperChangesRoot(t *testing.T) {
	a := [][]byte{[]byte("a"), []byte("b"), []byte("c"), []byte("d"), []byte("e")}
	r := hex.EncodeToString(MerkleRoot(a))
	b := [][]byte{a[1], a[0], a[2], a[3], a[4]}
	if hex.EncodeToString(MerkleRoot(b)) == r {
		t.Error("reordering did not change the root")
	}
	if hex.EncodeToString(MerkleRoot(a[:4])) == r {
		t.Error("dropping a leaf did not change the root")
	}
	h := append(leafHash(a[0]), leafHash(a[1])...)
	if hex.EncodeToString(MerkleRoot([][]byte{h})) == hex.EncodeToString(MerkleRoot(a[:2])) {
		t.Error("no domain separation between leaves and nodes")
	}
}
