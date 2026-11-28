// SPDX-License-Identifier: Apache-2.0

package hwrand

import (
	"bytes"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"testing/iotest"
	"time"

	"openxor.com/internal/entropy"
)

// platform names the test machine, as the CI job names do.
var platform = runtime.GOOS + "-" + runtime.GOARCH

// readFor reads from st for about the given number of clock seconds, and
// returns how many bytes it read and how many seconds that took.
func readFor(t *testing.T, st *Stream, secs float64) (int, float64) {
	t.Helper()
	buf := make([]byte, 4096)
	total := 0
	start := now()
	for float64(now()-start)/clockHz() < secs {
		if _, err := io.ReadFull(st, buf); err != nil {
			t.Fatalf("reading %s: %v", st.src.Name, err)
		}
		total += len(buf)
	}
	return total, float64(now()-start) / clockHz()
}

func speed(bytesPerSecond float64) string {
	switch {
	case bytesPerSecond >= 1<<20:
		return fmt.Sprintf("%.1f MB/s", bytesPerSecond/(1<<20))
	case bytesPerSecond >= 1<<10:
		return fmt.Sprintf("%.1f KB/s", bytesPerSecond/(1<<10))
	}
	return fmt.Sprintf("%.0f B/s", bytesPerSecond)
}

// longSample is how many raw bytes TestReport estimates the min-entropy of.
const longSample = 1 << 18

// TestReport finds every source on this test machine, checks it, runs it for
// a few seconds, and logs one REPORT line per source, so that the CI log
// shows which machines have which sources, the SP 800-90B estimates of their
// raw bytes, and their speed. Timing jitter must work on every machine. CI
// runs it on its own, so that nothing else slows the sources down.
func TestReport(t *testing.T) {
	found := Find(Options{})
	if why := NoInstruction(); why != "" {
		t.Logf("REPORT %s processor noise instruction: none (%s)", platform, why)
	}
	var streams []io.Reader
	for _, s := range found {
		if !s.OK() {
			t.Logf("REPORT %s %s: REFUSED: %v (%s)", platform, s.Name, s.Err, s.Detail)
			continue
		}
		st, err := s.Start(rand.Reader)
		if err != nil {
			t.Fatalf("%s: %v", s.Name, err)
		}
		defer st.Close()
		n, secs := readFor(t, st, 3)
		t.Logf("REPORT %s %s: passed; start-up check: most common value %.2f, lag prediction %.2f bits per raw byte "+
			"(credited %g, needed %g), raw %s, extracted %s; streamed %s over %.1f s; %d workers; %s",
			platform, s.Name, s.MCV, s.Lag, s.Assumed, s.Needed, speed(s.RawSpeed), speed(s.Speed),
			speed(float64(n)/secs), secs, s.Workers, s.Detail)
		streams = append(streams, st)

		// A longer sample from one worker, for steadier estimates.
		c, err := s.open()
		if err != nil {
			t.Fatal(err)
		}
		raw := make([]byte, longSample)
		start := now()
		err = c.fill(raw)
		took := float64(now()-start) / clockHz()
		c.close()
		if err != nil {
			t.Fatal(err)
		}
		mcv, lag := entropy.MostCommonValue(raw), entropy.LagPrediction(raw)
		t.Logf("REPORT %s %s: %d raw bytes from one worker in %.1f s: most common value %.2f, lag prediction %.2f bits per raw byte",
			platform, s.Name, len(raw), took, mcv, lag)
		if min(mcv, lag) < s.Assumed {
			t.Errorf("%s: the long sample's estimate, %.2f bits per raw byte, is below the %g openxor credits", s.Name, min(mcv, lag), s.Assumed)
		}
	}
	for _, s := range found {
		if s.Name == "timing jitter" && !s.OK() {
			t.Errorf("timing jitter was refused on %s: %v", platform, s.Err)
		}
	}
	// The extractor's own speed, on one core, for each kind of block: it
	// mustn't be what limits a source.
	for name, block := range map[string][2]int{"timing jitter": {jitterBlock, 0}, "noise instruction": {1024, 1}, "USB generator": {2048, 2}} {
		rate := []float64{jitterRate, instructionRate, deviceRate}[block[1]]
		n, m := blockBits(block[0], rate)
		tz, err := newToeplitz(randomBytes(seedBytes(n, m)), n, m)
		if err != nil {
			t.Fatal(err)
		}
		in, out := randomBytes(n/8), make([]byte, m/8)
		start, blocks := now(), 0
		for float64(now()-start)/clockHz() < 0.5 {
			tz.hash(out, in)
			blocks++
		}
		secs := float64(now()-start) / clockHz()
		t.Logf("REPORT %s extractor for %s blocks (%d to %d bits): takes in %s of raw noise on one core",
			platform, name, n, m, speed(float64(blocks*n/8)/secs))
	}
	if len(streams) > 1 {
		// All of them at once, mixed, as openxor generate uses them.
		buf := make([]byte, 64<<10)
		mix := Mix(append([]io.Reader{entropy.NewReader(rand.Reader)}, streams...)...)
		start, total := now(), 0
		for float64(now()-start)/clockHz() < 3 {
			if _, err := io.ReadFull(mix, buf); err != nil {
				t.Fatal(err)
			}
			total += len(buf)
		}
		secs := float64(now()-start) / clockHz()
		t.Logf("REPORT %s all sources mixed: %s", platform, speed(float64(total)/secs))
	}
}

// TestInstruction runs the processor's noise instruction for real wherever
// this machine has it.
func TestInstruction(t *testing.T) {
	ok, why := haveInstruction()
	t.Logf("%s: noise instruction %q available: %v %s", platform, instructionName, ok, why)
	if os.Getenv("OPENXOR_EXPECT_INSTRUCTION") != "" && !ok {
		t.Fatalf("this machine should have %s: %s", os.Getenv("OPENXOR_EXPECT_INSTRUCTION"), why)
	}
	if !ok {
		if instruction() != nil || NoInstruction() == "" {
			t.Fatal("instruction() offers a source the processor doesn't have")
		}
		t.Skip("no noise instruction here")
	}
	if _, err := seed64(); err != nil && os.Getenv("OPENXOR_EXPECT_INSTRUCTION") == "" {
		// The system reports the instruction, but it gives nothing, as on
		// some virtual machines. openxor must refuse it, not hang or crash.
		s := instruction()
		s.Check()
		if s.OK() {
			t.Fatalf("%s gives no values but passed its check", instructionName)
		}
		t.Logf("REPORT %s %s: reported by the system, but %v; refused", platform, instructionName, err)
		t.Skip("the noise instruction gives no values here")
	}
	seen := make(map[uint64]bool)
	for range 4096 {
		v, err := seed64()
		if err != nil {
			t.Fatal(err)
		}
		seen[v] = true
	}
	if len(seen) < 4090 {
		t.Fatalf("%s gave only %d different values in 4096", instructionName, len(seen))
	}
	s := instruction()
	s.Check()
	if !s.OK() {
		t.Fatalf("%s was refused: %v", s.Name, s.Err)
	}
	st, err := s.Start(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if n, secs := readFor(t, st, 1); n == 0 {
		t.Fatal("no bytes")
	} else {
		t.Logf("%s: %s extracted", s.Name, speed(float64(n)/secs))
	}
}

// TestClock checks that the clock timing jitter is measured with moves
// forward in steps well under a microsecond, and that its rate is right.
func TestClock(t *testing.T) {
	step := clockStep()
	t.Logf("%s: %s, %.0f ticks a second, steps of %.1f ns", platform, clockName, clockHz(), step)
	if step <= 0 || step > 1000 {
		t.Fatalf("the clock moves in steps of %.1f ns", step)
	}
	// On Windows, Go's own clock, which time.Sleep goes by, moves only at each
	// timer interrupt, up to 15.6 ms apart, so a sleep can end that much early
	// by a finer clock. Half the time still catches a clock rate that's wrong.
	a := now()
	time.Sleep(50 * time.Millisecond)
	if secs := float64(now()-a) / clockHz(); secs < 0.025 || secs > 1 {
		t.Fatalf("a 50 ms sleep measured %.4f seconds", secs)
	}
}

func TestJitter(t *testing.T) {
	s := timingJitter()
	s.Check()
	if !s.OK() {
		t.Fatalf("timing jitter was refused on %s: %v (%s)", platform, s.Err, s.Detail)
	}
	if s.Workers < 1 || s.Speed <= 0 || s.MCV < s.Needed || s.Lag < s.Needed {
		t.Fatalf("timing jitter: %+v", s)
	}
	st, err := s.Start(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	buf := make([]byte, 8<<10)
	if _, err := io.ReadFull(st, buf); err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(buf[:4096], buf[4096:]) {
		t.Fatal("two blocks of extracted jitter are the same")
	}
}

// stuckAfter gives n random bytes, then zeros.
type stuckAfter struct{ n int }

func (s *stuckAfter) Read(p []byte) (int, error) {
	if s.n <= 0 {
		clear(p)
		return len(p), nil
	}
	k := min(len(p), s.n)
	rand.Read(p[:k])
	clear(p[k:])
	s.n -= k
	return len(p), nil
}

func TestHealthTests(t *testing.T) {
	// A source stuck from the start is refused at once.
	s := FromReader("stuck", "", &stuckAfter{0}, 4)
	s.Check()
	if s.OK() || !errors.Is(s.Err, entropy.ErrHealth) {
		t.Fatalf("a stuck source passed its check: %v", s.Err)
	}
	if _, err := s.Start(rand.Reader); err == nil {
		t.Fatal("a refused source started")
	}

	// One that gets stuck later stops the stream with a health test failure,
	// and Read gives out nothing from then on.
	s = FromReader("stuck later", "", &stuckAfter{64 << 10}, 4)
	s.Check()
	if !s.OK() {
		t.Fatalf("a working source was refused: %v", s.Err)
	}
	st, err := s.Start(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	buf := make([]byte, 1024)
	var failed error
	for range 1000 {
		if _, failed = io.ReadFull(st, buf); failed != nil {
			break
		}
	}
	if !errors.Is(failed, entropy.ErrHealth) || !strings.HasPrefix(failed.Error(), "stuck later: ") {
		t.Fatalf("got %v, want a health test failure", failed)
	}
	for range 3 {
		if n, err := st.Read(buf); n != 0 || err == nil {
			t.Fatalf("after a failure, Read gave %d bytes and %v", n, err)
		}
	}

	// A source with too little randomness is refused, though it never
	// repeats itself: here, the bytes 0 to 3 in turn.
	var cycle []byte
	for i := range 64 << 10 {
		cycle = append(cycle, byte(i%4))
	}
	s = FromReader("four values", "", bytes.NewReader(cycle), 4)
	s.Check()
	if s.OK() || !errors.Is(s.Err, entropy.ErrHealth) {
		t.Fatalf("a source of four values in turn passed: %v", s.Err)
	}
}

func TestSeed(t *testing.T) {
	s := FromReader("test", "", rand.Reader, 4)
	s.Check()
	if _, err := s.Start(bytes.NewReader(make([]byte, 1<<20))); err == nil {
		t.Fatal("a seed of zeros was accepted")
	}
	if _, err := s.Start(bytes.NewReader(make([]byte, 10))); err == nil {
		t.Fatal("a short seed was accepted")
	}
	// Different seeds give different output from the same noise. (A seed
	// with a pattern, such as one byte repeated, makes a matrix with the same
	// pattern, whose output the health tests after extraction refuse.)
	noise := make([]byte, 1<<20)
	rand.Read(noise)
	out := func(seed byte) []byte {
		s := FromReader("test", "", bytes.NewReader(noise), 4)
		s.Check()
		st, err := s.Start(bytes.NewReader(expand(fmt.Sprint("seed ", seed), seedBytes(s.n, s.m))))
		if err != nil {
			t.Fatal(err)
		}
		defer st.Close()
		b := make([]byte, 512)
		if _, err := io.ReadFull(st, b); err != nil {
			t.Fatal(err)
		}
		return b
	}
	a, b, c := out(1), out(2), out(1)
	if bytes.Equal(a, b) || !bytes.Equal(a, c) {
		t.Fatal("the seed should decide the output, and only the seed and the noise")
	}
}

func TestMix(t *testing.T) {
	got := make([]byte, 4)
	m := Mix(bytes.NewReader([]byte{1, 2, 3, 4}), bytes.NewReader([]byte{0xf0, 0x0f, 0xff, 0}), bytes.NewReader([]byte{1, 1, 1, 1}))
	if _, err := io.ReadFull(m, got); err != nil || !bytes.Equal(got, []byte{0xf0, 0x0c, 0xfd, 0x05}) {
		t.Fatalf("got %x, %v", got, err)
	}
	boom := errors.New("boom")
	got = []byte{9, 9, 9}
	n, err := Mix(bytes.NewReader(make([]byte, 10)), iotest.ErrReader(boom)).Read(got)
	if n != 0 || !errors.Is(err, boom) || !bytes.Equal(got, []byte{0, 0, 0}) {
		t.Fatalf("a failing reader: got %d bytes, %v, %x", n, err, got)
	}
}

// lateCollector stands in for a USB generator whose read goes on after its
// stream is closed, as closing a device doesn't always end a read: fill waits
// until release is closed, then gives random bytes.
type lateCollector struct {
	reading chan struct{} // closed once fill is waiting
	release chan struct{}
	once    sync.Once
}

func (c *lateCollector) fill(b []byte) error {
	c.once.Do(func() { close(c.reading) })
	<-c.release
	rand.Read(b)
	return nil
}

func (*lateCollector) close() error { return nil }

// TestCloseClearsLateBlocks closes a stream while its worker waits in a read
// that closing doesn't end, so Close gives up waiting for it, then lets the
// read finish. The block the worker extracts from it must be cleared too,
// not left waiting where nothing will ever clear it. The worker either hands
// the block over or sees that the stream is closed, at random, so this runs
// many times to try both.
func TestCloseClearsLateBlocks(t *testing.T) {
	saved := closeWait
	closeWait = 10 * time.Millisecond
	t.Cleanup(func() { closeWait = saved })
	s := FromReader("late", "", rand.Reader, 4)
	s.Check()
	if !s.OK() {
		t.Fatalf("a source of random bytes was refused: %v", s.Err)
	}
	for i := range 40 {
		c := &lateCollector{reading: make(chan struct{}), release: make(chan struct{})}
		s.open = func() (collector, error) { return c, nil }
		st, err := s.Start(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		<-c.reading
		st.Close()
		close(c.release)
		st.wg.Wait()
		if n := len(st.blocks); n != 0 {
			t.Fatalf("try %d: %d extracted block(s) made after Close were left uncleared", i+1, n)
		}
	}
}

// TestWhyNoOpen checks what openxor says when a USB generator doesn't open in
// time: on a Mac, it names the /dev/cu version of a /dev/tty port, and on
// Windows, which waits for neither a port's signals nor a pipe's writer, it
// doesn't blame either.
func TestWhyNoOpen(t *testing.T) {
	if got := whyNoOpen("/dev/tty.usbmodem1101", "darwin"); !strings.Contains(got, " /dev/cu.usbmodem1101, ") {
		t.Errorf("a Mac's /dev/tty port: %q", got)
	}
	for _, goos := range []string{"darwin", "linux"} {
		if got := whyNoOpen("/tmp/rng", goos); !strings.Contains(got, "named pipe") {
			t.Errorf("%s: %q", goos, got)
		}
	}
	if got := whyNoOpen("COM3", "windows"); strings.Contains(got, "named pipe") || strings.Contains(got, "signal") {
		t.Errorf("windows: %q", got)
	}
}

func writeTemp(t *testing.T, data []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "rng")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// TestDeviceFile reads a fake USB generator: a file of random bytes. openxor
// itself refuses an ordinary file, whose bytes would be the same each time.
func TestDeviceFile(t *testing.T) {
	noise := make([]byte, 1<<20)
	rand.Read(noise)
	s := Device(writeTemp(t, noise))
	if s.Check(); !errors.Is(s.Err, errSavedFile) {
		t.Fatalf("an ordinary file was taken for a generator: %v", s.Err)
	}
	AllowFiles = true
	t.Cleanup(func() { AllowFiles = false })

	s = Device(writeTemp(t, noise))
	s.Check()
	if !s.OK() {
		t.Fatalf("a file of random bytes was refused: %v", s.Err)
	}
	st, err := s.Start(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 64<<10)
	if _, err := io.ReadFull(st, buf); err != nil {
		t.Fatal(err)
	}
	st.Close() // closes the file, which Windows needs before the folder is removed

	for _, c := range []struct {
		name string
		data []byte
		want error
	}{
		{"zeros", make([]byte, 1<<20), entropy.ErrHealth},
		{"too short", noise[:1000], errEnded},
		{"text", bytes.Repeat([]byte("I'll be back. "), 1<<16), entropy.ErrHealth},
	} {
		s := Device(writeTemp(t, c.data))
		s.Check()
		if !errors.Is(s.Err, c.want) {
			t.Errorf("%s: got %v, want %v", c.name, s.Err, c.want)
		}
	}
	s = Device(filepath.Join(t.TempDir(), "missing"))
	if s.Check(); !errors.Is(s.Err, os.ErrNotExist) {
		t.Errorf("a missing device: got %v", s.Err)
	}

	// A generator that stops sending ends the stream with an error.
	s = Device(writeTemp(t, noise[:100<<10]))
	s.Check()
	st, err = s.Start(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	var failed error
	for range 100 {
		if _, failed = io.ReadFull(st, buf); failed != nil {
			break
		}
	}
	if !errors.Is(failed, errEnded) {
		t.Fatalf("got %v, want the generator to have stopped", failed)
	}
}

// TestDeviceWaits reads a fake serial port whose reads, like a Windows serial
// port's, can return only some of the bytes asked for: a pipe written in
// pieces. Closing it while a read waits for bytes that never come must end
// that read, so that a generator that stops sending can't leave openxor stuck.
func TestDeviceWaits(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	d := &device{f: r, waits: true}
	want := randomBytes(8 << 10)
	go func() {
		for i := 0; i < len(want); i += 1000 {
			w.Write(want[i:min(i+1000, len(want))])
			time.Sleep(time.Millisecond)
		}
	}()
	got := make([]byte, len(want))
	if err := d.fill(got); err != nil || !bytes.Equal(got, want) {
		t.Fatalf("reading bytes that came in pieces: %v", err)
	}

	done := make(chan error, 1)
	go func() { done <- d.fill(make([]byte, 16)) }()
	time.Sleep(100 * time.Millisecond)
	go d.close()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("a read cut short by closing the device reported no error")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("closing the device didn't end a read waiting for bytes that never came")
	}
}

// TestJitterSurvey logs how the timings behave for several amounts of work
// and memory, to choose the jitter source's settings on every machine.
func TestJitterSurvey(t *testing.T) {
	if os.Getenv("OPENXOR_JITTER_SURVEY") == "" {
		t.Skip("set OPENXOR_JITTER_SURVEY=1 to run it")
	}
	t.Logf("SURVEY %s clock: %s, %.0f units per second, steps of %.1f ns; %d processors",
		platform, clockName, clockHz(), clockStep(), runtime.NumCPU())
	buf := make([]byte, 8192)
	for _, mem := range []int{256 << 10, 4 << 20} {
		for _, loops := range []int{16, 64, 256, 1024, 4096} {
			j := newJitter(mem, loops)
			j.fill(buf[:1024])
			start := now()
			j.fill(buf)
			nanos := float64(now()-start) / clockHz() * 1e9 / float64(len(buf))
			distinct := make(map[byte]bool)
			for _, b := range buf {
				distinct[b] = true
			}
			t.Logf("SURVEY %s memory %4d KiB, %4d steps: %8.0f ns per sample, most common value %.2f, lag prediction %.2f bits, %d values",
				platform, mem>>10, loops, nanos, entropy.MostCommonValue(buf), entropy.LagPrediction(buf), len(distinct))
		}
	}
}
