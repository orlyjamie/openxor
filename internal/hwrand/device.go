// SPDX-License-Identifier: Apache-2.0

package hwrand

import (
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"
	"strings"
	"sync"
	"time"
)

// Device returns a source that reads a USB hardware random number generator
// that appears as a device file or a serial port at path, such as
// /dev/ttyACM0, /dev/cu.usbmodem1101 or COM3. It needs no drivers: a serial
// port is switched to raw 8-bit bytes, and anything else is read as it is.
// An ordinary file is refused (see errSavedFile), and so is a device that
// doesn't open within openTimeout (see openWithin).
func Device(path string) *Source {
	s := newSource("the USB generator at "+path, "a USB hardware random number generator, read directly",
		deviceRate, deviceRate, 1, 2048, 16<<10)
	s.Path = path
	s.timeout = 30 * time.Second
	s.open = func() (collector, error) {
		c, err := openWithin(path, openTimeout)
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

// openTimeout is the longest openxor waits for a USB generator to open. A
// generator opens at once, but opening some paths waits until something
// happens, perhaps for good: on a Mac, a serial port's /dev/tty name waits
// for a signal from the device that USB generators don't send, and a named
// pipe waits until a program opens it to write. Tests shorten it.
var openTimeout = 10 * time.Second

// errNoOpen means a USB generator didn't open within openTimeout.
var errNoOpen = errors.New("it didn't open")

// openWithin opens path as openDevice does, but gives up after limit, so
// that openxor says why it stopped instead of waiting with no word. An open
// that waits can't be interrupted, so it goes on in the background; if it
// ends after openWithin has given up, what it opened is closed at once.
func openWithin(path string, limit time.Duration) (collector, error) {
	type opened struct {
		c   collector
		err error
	}
	// done has no buffer, so the background open hands over what it opened
	// only while openWithin is still waiting for it.
	done := make(chan opened)
	late := make(chan struct{})
	go func() {
		c, err := openDevice(path)
		select {
		case done <- opened{c, err}:
		case <-late:
			if err == nil {
				c.close()
			}
		}
	}()
	timer := time.NewTimer(limit)
	defer timer.Stop()
	select {
	case o := <-done:
		return o.c, o.err
	case <-timer.C:
		close(late)
		return nil, fmt.Errorf("%w within %g seconds. %s", errNoOpen, limit.Seconds(), whyNoOpen(path, runtime.GOOS))
	}
}

// whyNoOpen says what can make opening path wait on the system goos, and
// what to use instead.
func whyNoOpen(path, goos string) string {
	switch goos {
	case "darwin":
		if port, ok := strings.CutPrefix(path, "/dev/tty."); ok && port != "" {
			return "On a Mac, opening a serial port by its /dev/tty name waits for a signal from the device " +
				"that USB generators don't send. Use the port's /dev/cu name instead, /dev/cu." + port +
				", which doesn't wait"
		}
		return "A serial port can wait like this for a signal that the generator never sends (on a Mac, use " +
			"the port's /dev/cu name, which doesn't wait), and a named pipe waits until a program starts " +
			"writing to it"
	case "windows":
		// Windows doesn't wait for a serial port's signals when it opens one,
		// and a named pipe there opens at once or fails, so neither of the
		// reasons above applies.
		return "Windows was still waiting for the generator to answer. Unplug it, plug it in again and " +
			"try once more"
	}
	return "A serial port can wait like this for a signal that the generator never sends, and a named pipe " +
		"waits until a program starts writing to it"
}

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
