// SPDX-License-Identifier: Apache-2.0

//go:build unix

package hwrand

import (
	"crypto/rand"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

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

// TestDeviceNoWriter opens a fake USB generator that never answers: a named
// pipe that nothing writes to, which, like a Mac's /dev/tty port waiting for
// a signal from the device, doesn't even finish opening. openxor must give up
// within its time limit and say why, instead of waiting for good.
func TestDeviceNoWriter(t *testing.T) {
	path := filepath.Join(t.TempDir(), "rng")
	if err := unix.Mkfifo(path, 0o600); err != nil {
		t.Skipf("can't make a named pipe here: %v", err)
	}
	saved := openTimeout
	openTimeout = 200 * time.Millisecond
	t.Cleanup(func() { openTimeout = saved })

	s := Device(path)
	checked := make(chan struct{})
	go func() {
		s.Check()
		close(checked)
	}()
	select {
	case <-checked:
	case <-time.After(30 * time.Second):
		t.Fatal("openxor was still waiting for a named pipe that nothing writes to after 30 seconds")
	}
	if s.OK() || !errors.Is(s.Err, errNoOpen) || !strings.Contains(s.Err.Error(), "named pipe") {
		t.Fatalf("got %v, want openxor to say the generator didn't open in time", s.Err)
	}
	t.Logf("openxor says: can't be used, because %v", s.Err)

	// Let the open that was given up on finish, so that it closes the pipe.
	if w, err := os.OpenFile(path, os.O_WRONLY|unix.O_NONBLOCK, 0); err == nil {
		t.Cleanup(func() { w.Close() })
	}
}
