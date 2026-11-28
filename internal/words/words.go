// SPDX-License-Identifier: Apache-2.0

// Package words provides the EFF long word list (7,776 words) for pickup codes
// and confirmation words, and picks words from it uniformly at random.
//
// Word list: Electronic Frontier Foundation, https://www.eff.org/dice,
// licensed under CC BY 3.0 US (https://creativecommons.org/licenses/by/3.0/us/).
package words

import (
	"bufio"
	"crypto/rand"
	_ "embed"
	"fmt"
	"math/big"
	"strings"
	"sync"
)

//go:embed eff_large_wordlist.txt
var raw string

var list = sync.OnceValue(func() []string {
	out := make([]string, 0, 7776)
	sc := bufio.NewScanner(strings.NewReader(raw))
	for sc.Scan() {
		_, word, ok := strings.Cut(sc.Text(), "\t")
		if ok {
			out = append(out, word)
		}
	}
	return out
})

// Count is the number of words in the list.
func Count() int {
	return len(list())
}

func pick(n int) (int, error) {
	v, err := rand.Int(rand.Reader, big.NewInt(int64(n)))
	if err != nil {
		return 0, err
	}
	return int(v.Int64()), nil
}

// Random returns n words chosen uniformly at random, separated by spaces.
func Random(n int) (string, error) {
	l := list()
	chosen := make([]string, n)
	for i := range chosen {
		j, err := pick(len(l))
		if err != nil {
			return "", err
		}
		chosen[i] = l[j]
	}
	return strings.Join(chosen, " "), nil
}

// PickupCode returns four random words and a number from 10 to 99, such as
// "maple orbit river stone 42": about 58 bits.
func PickupCode() (string, error) {
	w, err := Random(4)
	if err != nil {
		return "", err
	}
	n, err := pick(90)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%s %d", w, 10+n), nil
}

// Normalize puts a typed pickup code into the form it was made in: lower case,
// single spaces, no leading or trailing space.
func Normalize(code string) string {
	return strings.Join(strings.Fields(strings.ToLower(code)), " ")
}
