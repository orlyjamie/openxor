// SPDX-License-Identifier: Apache-2.0

package shard

import (
	"crypto/rand"
	"fmt"
	"testing"
)

// benchSize is the size of the file the benchmarks scramble: 16 MB, that is
// 16,000,000 bytes. The test workflow runs each benchmark once, on one
// machine: go test ./shard -run '^$' -bench '^Benchmark(Scramble|Unscramble)16MB$' -benchtime 1x
const benchSize = 16_000_000

// benchSettings are the settings the benchmarks scramble with: the default
// of 2 shards with both needed, and 5 shards with any 3 needed.
var benchSettings = [][2]int{{2, 2}, {3, 5}}

func benchSecret(b *testing.B) Secret {
	b.Helper()
	content := make([]byte, benchSize)
	if _, err := rand.Read(content); err != nil {
		b.Fatal(err)
	}
	return Secret{Kind: File, Name: "video.mov", Content: content}
}

// BenchmarkScramble16MB times Scramble on a 16 MB file, with the operating
// system's randomness, so the time is that of the work, not of making
// hardware randomness. It includes Scramble's own check: rebuilding from
// every combination, and unscrambling every shard in memory.
func BenchmarkScramble16MB(b *testing.B) {
	s := benchSecret(b)
	for _, kn := range benchSettings {
		b.Run(fmt.Sprintf("%d-of-%d", kn[0], kn[1]), func(b *testing.B) {
			b.SetBytes(benchSize)
			for range b.N {
				if _, err := Scramble(s, kn[0], kn[1], std); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

// BenchmarkUnscramble16MB times Unscramble on the shard files of a 16 MB
// file, given just enough of them, and all of them.
func BenchmarkUnscramble16MB(b *testing.B) {
	s := benchSecret(b)
	for _, kn := range benchSettings {
		k, n := kn[0], kn[1]
		shards, err := Scramble(s, k, n, std)
		if err != nil {
			b.Fatal(err)
		}
		files := make([][]byte, n)
		for i, sh := range shards {
			if files[i], err = sh.MarshalBinary(); err != nil {
				b.Fatal(err)
			}
		}
		givens := []int{k, n}
		if k == n {
			givens = givens[:1]
		}
		for _, given := range givens {
			b.Run(fmt.Sprintf("%d-of-%d-given-%d", k, n, given), func(b *testing.B) {
				b.SetBytes(benchSize)
				for range b.N {
					res, err := Unscramble(files[:given], Options{})
					if err != nil || len(res.Secret.Content) != benchSize {
						b.Fatal(err)
					}
				}
			})
		}
	}
}
