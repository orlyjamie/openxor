// SPDX-License-Identifier: Apache-2.0

package mac

import (
	"bytes"
	"testing"

	"openxor.com/internal/vectors"
)

// TestVectors checks the published MAC test vectors (white paper appendix A).
func TestVectors(t *testing.T) {
	f, err := vectors.Load()
	if err != nil {
		t.Fatal(err)
	}
	if len(f.MAC) == 0 {
		t.Fatal("there are no MAC test vectors")
	}
	for _, v := range f.MAC {
		if v.KeyPadOffset != nil {
			if want := vectors.TestPad(*v.KeyPadOffset, KeySize); !bytes.Equal(v.Key, want) {
				t.Errorf("%s: the key isn't the test pad's bytes at offset %d", v.Name, *v.KeyPadOffset)
			}
		}
		tag, err := Sum(v.Message, v.Key)
		if err != nil {
			t.Errorf("%s: %v", v.Name, err)
			continue
		}
		if !bytes.Equal(tag[:], v.Tag) {
			t.Errorf("%s: tag %x, want %x", v.Name, tag, []byte(v.Tag))
		}
		if !Verify(v.Message, v.Key, v.Tag) {
			t.Errorf("%s: Verify rejected the published tag", v.Name)
		}
		if ref := refSum(v.Message, v.Key); !bytes.Equal(ref[:], v.Tag) {
			t.Errorf("%s: the slow reference gives %x, want %x", v.Name, ref, []byte(v.Tag))
		}
	}
}
