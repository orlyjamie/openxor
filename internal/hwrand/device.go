// SPDX-License-Identifier: Apache-2.0

package hwrand

import (
	"errors"
	"io"
	"os"
	"sync"
	"time"
)

// Device returns a source that reads a USB hardware random number generator
// that appears as a device file or a serial port at path, such as
// /dev/ttyACM0, /dev/cu.usbmodem1101 or COM3. It needs no drivers: a serial
// port is switched to raw 8-bit bytes, and anything else is read as it is.
// An ordinary file is refused (see errSavedFile).
func Device(path string) *Source {
	s := newSource("the USB generator at "+path, "a USB hardware random number generator, read directly",
		deviceRate, deviceRate, 1, 2048, 16<<10)
	s.Path = path
	s.timeout = 30 * time.Second
	s.open = func() (collector, error) {
		c, err := openDevice(path)
		if err != nil {
			return nil, err
		}
		if d, ok := c.(*device); ok && !AllowFiles {
			if st, err := d.f.Stat(); err == nil && st.Mode().IsRegular() {
				d.close()
				return nil, errSavedFile
			}
		}
		return c, nil
	}
	return s
}

// errSavedFile means a USB generator's path names an ordinary file. A file
// gives the same bytes every time it is read, from the start, so two pairs of
// pads made from it would share their randomness, and so would a pair made
// after any other use of the file.
var errSavedFile = errors.New("it's an ordinary file, not a generator. A file gives the same bytes " +
	"every time openxor reads it, so two pairs of pads made from it would share their randomness")

// AllowFiles lets Device read an ordinary file as if it were a generator.
// Only tests set it, to stand in for a generator.
var AllowFiles bool

// device reads raw bytes from an open file or serial port.
type device struct {
	f       *os.File
	restore func()

	// waits is true for a Windows serial port, whose reads give up after a
	// second without bytes (see openDevice). An empty read then means only
	// that nothing came in that second, not that the generator has ended:
	// the stream's own time limits catch one that stops sending.
	waits bool

	once sync.Once
}

func (d *device) fill(b []byte) error {
	if d.waits {
		for len(b) > 0 {
			n, err := d.f.Read(b)
			b = b[n:]
			if err != nil && err != io.EOF {
				return err
			}
		}
		return nil
	}
	_, err := io.ReadFull(d.f, b)
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return errEnded
	}
	return err
}

func (d *device) close() error {
	var err error
	d.once.Do(func() {
		if d.restore != nil {
			d.restore()
		}
		err = d.f.Close()
	})
	return err
}
