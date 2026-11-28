// SPDX-License-Identifier: Apache-2.0

package hwrand

import (
	"bytes"
	"os"
	"strconv"
	"testing"

	"golang.org/x/sys/unix"
)

// TestDeviceSerialPort reads a fake USB generator that, like a real one,
// looks like a serial port: a pseudo-terminal. A terminal left in its usual
// mode would turn carriage returns into line feeds, hold bytes back until a
// line ends, swallow the flow control bytes Ctrl-S and Ctrl-Q, and treat
// Ctrl-C as a signal, so every byte value must come through unchanged.
func TestDeviceSerialPort(t *testing.T) {
	typist, err := os.OpenFile("/dev/ptmx", os.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		t.Skipf("no pseudo-terminals here: %v", err)
	}
	defer typist.Close()
	if err := unix.IoctlSetPointerInt(int(typist.Fd()), unix.TIOCSPTLCK, 0); err != nil {
		t.Fatal(err)
	}
	n, err := unix.IoctlGetInt(int(typist.Fd()), unix.TIOCGPTN)
	if err != nil {
		t.Fatal(err)
	}
	c, err := openDevice("/dev/pts/" + strconv.Itoa(n))
	if err != nil {
		t.Fatal(err)
	}
	defer c.close()

	var want []byte
	for range 64 {
		for b := range 256 {
			want = append(want, byte(b))
		}
	}
	go typist.Write(want)
	got := make([]byte, len(want))
	if err := c.fill(got); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		for i := range got {
			if got[i] != want[i] {
				t.Fatalf("byte %d came through as 0x%02x, not 0x%02x", i, got[i], want[i])
			}
		}
	}
}
