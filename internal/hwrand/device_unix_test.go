// SPDX-License-Identifier: Apache-2.0

//go:build unix

package hwrand

import (
	"crypto/rand"
	"io"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

// TestDevicePipe reads a fake USB generator that is a named pipe, which
// another goroutine keeps writing random bytes into.
func TestDevicePipe(t *testing.T) {
	path := filepath.Join(t.TempDir(), "rng")
	if err := unix.Mkfifo(path, 0o600); err != nil {
		t.Skipf("can't make a named pipe here: %v", err)
	}
	stop := make(chan struct{})
	defer close(stop)
	go func() {
		buf := make([]byte, 4096)
		for {
			// Opening blocks until openxor opens the pipe to read. openxor
			// opens it once for its check and again to stream.
			w, err := os.OpenFile(path, os.O_WRONLY, 0)
			if err != nil {
				return
			}
			for {
				select {
				case <-stop:
					w.Close()
					return
				default:
				}
				rand.Read(buf)
				if _, err := w.Write(buf); err != nil {
					break // openxor closed its end
				}
			}
			w.Close()
		}
	}()
	s := Device(path)
	s.Check()
	if !s.OK() {
		t.Fatalf("a pipe of random bytes was refused: %v", s.Err)
	}
	st, err := s.Start(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if _, err := io.ReadFull(st, make([]byte, 16<<10)); err != nil {
		t.Fatal(err)
	}
}
