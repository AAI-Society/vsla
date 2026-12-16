package main

// RFC 6962 Merkle tree over a list of leaf byte strings.

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
)

func sha(b ...[]byte) []byte {
	h := sha256.New()
	for _, x := range b {
		h.Write(x)
	}
	return h.Sum(nil)
}

func hexSHA(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }

func leafHash(leaf []byte) []byte { return sha([]byte{0}, leaf) }
func nodeHash(l, r []byte) []byte { return sha([]byte{1}, l, r) }

func largestPow2Below(n int) int {
	k := 1
	for k*2 < n {
		k *= 2
	}
	return k
}

// MerkleRootFromHashes is MTH over leaf hashes (already SHA-256(0x00||leaf)).
func MerkleRootFromHashes(h [][]byte) []byte {
	switch len(h) {
	case 0:
		return sha()
	case 1:
		return h[0]
	}
	k := largestPow2Below(len(h))
	return nodeHash(MerkleRootFromHashes(h[:k]), MerkleRootFromHashes(h[k:]))
}

func MerkleRoot(leaves [][]byte) []byte {
	hs := make([][]byte, len(leaves))
	for i, l := range leaves {
		hs[i] = leafHash(l)
	}
	return MerkleRootFromHashes(hs)
}

// ProofStep is one element of an inclusion proof: Side "L" means the sibling is on the left.
type ProofStep struct {
	Side string
	Hash []byte
}

// InclusionProof builds the audit path for leaf index m (RFC 6962 section 2.1.1).
func InclusionProof(hashes [][]byte, m int) []ProofStep {
	n := len(hashes)
	if n <= 1 {
		return nil
	}
	k := largestPow2Below(n)
	if m < k {
		return append(InclusionProof(hashes[:k], m), ProofStep{"R", MerkleRootFromHashes(hashes[k:])})
	}
	return append(InclusionProof(hashes[k:], m-k), ProofStep{"L", MerkleRootFromHashes(hashes[:k])})
}

// VerifyInclusion recomputes the root from a leaf hash, its index, the tree size and the proof,
// using the RFC 9162 verification procedure, and also requires the side labels to be consistent.
func VerifyInclusion(lh []byte, idx, size int, proof []ProofStep, root []byte) error {
	if idx < 0 || size < 1 || idx >= size {
		return errors.New("leaf index outside tree")
	}
	fn, sn := idx, size-1
	r := lh
	for i, p := range proof {
		if sn == 0 {
			return errors.New("proof too long")
		}
		left := fn&1 == 1 || fn == sn
		if left {
			if p.Side != "L" {
				return fmt.Errorf("proof step %d: side %q inconsistent with leaf index", i, p.Side)
			}
			r = nodeHash(p.Hash, r)
			for fn&1 == 0 && fn != 0 {
				fn >>= 1
				sn >>= 1
			}
		} else {
			if p.Side != "R" {
				return fmt.Errorf("proof step %d: side %q inconsistent with leaf index", i, p.Side)
			}
			r = nodeHash(r, p.Hash)
		}
		fn >>= 1
		sn >>= 1
	}
	if sn != 0 {
		return errors.New("proof too short")
	}
	if !bytes.Equal(r, root) {
		return errors.New("recomputed root differs")
	}
	return nil
}
