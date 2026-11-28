// SPDX-License-Identifier: Apache-2.0

// Package hwrand collects hardware randomness for openxor's pads and shards:
// physical noise that no algorithm can recompute, which is what makes a pad,
// or a set of shards, P = NP-proof (white paper sections 5 and 10). The
// operating system's generator stretches a short secret seed, so a fast
// P = NP method could solve for the seed from known plaintext and rebuild the
// pad; noise that was never computed from anything cannot be rebuilt that way.
//
// # Sources
//
//   - Timing jitter, on every computer. Each worker repeats a fixed piece of
//     work, a chain of dependent loads and stores across 4 MiB of memory
//     mixed with arithmetic, and reads the finest clock it can after each
//     repetition, counted in that clock's own ticks: Go's monotonic clock on
//     x86-64 Linux and Intel Macs; the processor's time-stamp counter on
//     x86-64 Windows, where Go's clock moves only at each timer interrupt;
//     the processor's generic timer on Arm Linux; the 24 MHz system counter
//     on Apple silicon Macs, read through Go's clock and turned back from
//     nanoseconds into ticks; and QueryPerformanceCounter (10 MHz) on Arm
//     Windows. (A clock that counts nanoseconds finer than its ticks adds a
//     nanosecond of rounding to some timings, which looks like noise but
//     isn't.) How long the same work takes varies unpredictably, with
//     cache and memory timing, interrupts, and the processor's clock and power
//     management. The low 8 bits of each time difference are one raw sample.
//     This follows the design of Stephan Müller's jitterentropy library, with
//     two differences: there is no hash-based conditioning (the Toeplitz
//     extractor below replaces it), and there is no "loop shuffle", which
//     varies the amount of work by earlier timings and so spreads the timings
//     out without adding randomness, inflating the estimates below. The
//     amount of work per sample is calibrated at start-up: it doubles until
//     16384 timings from one worker on its own have both a most common value
//     and a lag prediction estimate of at least 2 bits, so that the timings
//     spread over many ticks even of a coarse clock, such as the 24 MHz
//     (about 42 ns) counter of Apple silicon or the 10 MHz counter Windows
//     offers, and don't simply repeat the one before.
//   - The processor's noise instruction, where the processor has one and the
//     operating system tells programs so: RDSEED on Intel and AMD processors
//     (x86-64), found with golang.org/x/sys/cpu, and RNDRRS on Arm processors
//     with FEAT_RNG, found through Linux's "rng" hardware capability
//     (AT_HWCAP2) or, on Windows, the processor's ID register
//     ID_AA64ISAR0_EL1 as Windows records it. openxor never executes an
//     instruction it hasn't been told is there. Apple silicon Macs report
//     neither.
//   - A USB hardware random number generator that appears as a device file
//     or a serial port (/dev/ttyACM0, /dev/cu.usbmodem…, COM3), read raw,
//     with no drivers. A serial port is switched to raw 8-bit bytes first.
//     An ordinary file is refused: it would give the same bytes every time.
//     So is a device that doesn't open within 10 seconds, such as a Mac's
//     /dev/tty name for a port, which waits for a signal USB generators
//     don't send, rather than waiting for it for good.
//
// # Assumed min-entropy
//
// openxor credits each raw byte with a deliberately low, fixed min-entropy,
// and only ever extracts that much:
//
//   - timing jitter: 1/2 bit per sample. Published SP 800-90B assessments of
//     jitterentropy-style timings on ordinary processors typically measure
//     one to several bits per sample, and the estimators here look only at
//     the samples' own distribution, so they can overstate what an attacker
//     who knows the processor's state could predict. Crediting a fraction of
//     what is measured leaves room for that.
//   - processor noise instruction: 4 bits per byte, half of what the vendors
//     specify. Their output has passed through the vendor's own conditioning
//     (for Intel, AES-CBC-MAC), which openxor cannot inspect, so openxor
//     treats it as raw noise.
//   - USB generator: 2 bits per byte, a quarter. Some devices whiten their
//     output and some send raw noise; openxor can't tell which.
//
// # Health tests and estimates
//
// Every raw byte passes the NIST SP 800-90B repetition count and adaptive
// proportion tests, with cutoffs computed for the source's assumed
// min-entropy and a false alarm rate of 2^−64 (package entropy). Every block
// of raw bytes must also have a most common value estimate (SP 800-90B
// section 6.3.1) of at least the assumed rate. At start-up each source is
// checked over a first batch of raw bytes, which are then discarded: it is
// refused unless the smaller of its most common value and lag prediction
// estimates reaches Needed, which is twice the assumed rate for timing
// jitter, whose raw samples are the least well understood, and the assumed
// rate for the other sources. A failure at any point stops the stream for
// good, and the bytes that failed are never handed out.
//
// # Extraction
//
// Raw noise is not uniformly random, so it goes through a Toeplitz-matrix
// universal hash, which needs no computational assumption. Each block of n
// raw bits x becomes m output bits y = T·x over GF(2), where T is the m × n
// Toeplitz matrix T[i][j] = s[i − j + n − 1] made from n + m − 1 seed bits s
// (bit i of a byte string is bit i mod 8 of byte ⌊i/8⌋). Toeplitz matrices
// form a universal hash family, so by the leftover hash lemma, if a block
// has min-entropy at least k given everything before it, and the seed is
// independent of the noise, the output is within statistical distance
// 2^−((k−m)/2) of uniform even to someone who knows the seed. openxor sets
// m = k − 128, rounded down to a multiple of 64 bits, so each block is within
// 2^−64 of uniform, and a pad of B blocks within B · 2^−64: under 2^−40 for a
// gigabyte. The seed is drawn from the operating system's generator each
// time a stream starts. It needs no secrecy, only independence from the
// noise; physical noise can't depend on it, and a fresh seed means even a
// device built to defeat one particular matrix can't know which one is used.
// No hash function is used as the extractor. Every extracted byte also passes
// the full-entropy health tests, to catch a fault in openxor itself.
//
// # Mixing
//
// Mix XORs every hardware stream with the operating system's generator, so
// each pad byte depends on all of them. XOR with an independent value can't
// make uniform bytes less uniform, so the pad is as good as the best stream.
package hwrand

import (
	"crypto/subtle"
	"errors"
	"fmt"
	"io"
	"sync"
	"sync/atomic"
	"time"

	"openxor.com/internal/entropy"
)

// securityBits is the statistical distance per block, as −log2: 2^−64.
const securityBits = 64

// The min-entropy openxor credits each raw byte with, in bits.
const (
	jitterRate      = 0.5
	instructionRate = 4
	deviceRate      = 2
)

// blockTimeout is how long a stream waits for one block before giving up,
// for a USB generator that stops sending.
const blockTimeout = 60 * time.Second

// closeWait is how long Stream.Close waits for the workers to stop. Tests
// shorten it.
var closeWait = 5 * time.Second

// collector gathers raw noise. fill must fill all of b. close may be called
// while fill is running, to stop it.
type collector interface {
	fill(b []byte) error
	close() error
}

// Source is one kind of hardware randomness on this computer.
type Source struct {
	// Name is a short name, such as "timing jitter" or "RDSEED".
	Name string

	// About says what the noise is, in a few plain words.
	About string

	// Assumed is the min-entropy openxor credits each raw byte with, in bits.
	Assumed float64

	// Needed is the start-up estimate, in bits per raw byte, a source must reach.
	Needed float64

	// Workers is how many collect noise at the same time.
	Workers int

	// Path is the USB generator's path, for a USB generator.
	Path string

	// MCV, Lag, RawSpeed, Speed, Detail and Err are filled in by Check. MCV
	// and Lag are the most common value and lag prediction estimates, in bits
	// per raw byte, the smallest over the workers. RawSpeed and Speed are raw
	// and extracted bytes per second, all workers together. Detail says how
	// the source was set up. Err says why the source can't be used, or is nil.
	MCV      float64
	Lag      float64
	RawSpeed float64
	Speed    float64
	Detail   string
	Err      error

	checked  bool
	rawBlock int           // raw bytes per extracted block
	n, m     int           // Toeplitz input and output bits per block
	startup  int           // raw bytes each worker collects for the start-up check
	timeout  time.Duration // longest the start-up check may take
	prepare  func() error  // runs once before the start-up check; may be nil
	harder   func() bool   // makes each sample more work after a start-up check falls short; may be nil
	open     func() (collector, error)
}

func newSource(name, about string, rate, needed float64, workers, rawBlock, startup int) *Source {
	n, m := blockBits(rawBlock, rate)
	return &Source{
		Name:     name,
		About:    about,
		Assumed:  rate,
		Needed:   needed,
		Workers:  workers,
		rawBlock: rawBlock,
		n:        n,
		m:        m,
		startup:  startup,
		timeout:  time.Minute,
	}
}

// blockBits returns the Toeplitz input and output sizes, in bits, for blocks
// of rawBytes raw bytes with rate bits of min-entropy each: the output is the
// min-entropy less 2 · 64 bits, rounded down to a multiple of 64.
func blockBits(rawBytes int, rate float64) (n, m int) {
	k := int(float64(rawBytes) * rate)
	return 8 * rawBytes, (k - 2*securityBits) / 64 * 64
}

// OK reports whether the source passed its start-up check.
func (s *Source) OK() bool {
	return s.checked && s.Err == nil
}

// Options says where to look for hardware randomness.
type Options struct {
	// Device is the path of a USB hardware random number generator, or empty.
	Device string
}

// Find looks for every source of hardware randomness on this computer and
// checks each one (see Check). It returns every source it found, including
// those that failed their check.
func Find(o Options) []*Source {
	var found []*Source
	if s := instruction(); s != nil {
		found = append(found, s)
	}
	found = append(found, timingJitter())
	if o.Device != "" {
		found = append(found, Device(o.Device))
	}
	for _, s := range found {
		s.Check()
	}
	return found
}

// FromReader returns a source that reads raw noise from r, crediting each
// byte with bitsPerByte bits of min-entropy, between 1/4 and 8. It is for
// noise openxor doesn't find by itself, and for tests.
func FromReader(name, about string, r io.Reader, bitsPerByte float64) *Source {
	s := newSource(name, about, bitsPerByte, bitsPerByte, 1, 2048, 16<<10)
	s.open = func() (collector, error) { return readerCollector{r}, nil }
	return s
}

type readerCollector struct{ r io.Reader }

func (c readerCollector) fill(b []byte) error {
	_, err := io.ReadFull(c.r, b)
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return errEnded
	}
	return err
}

func (readerCollector) close() error { return nil }

var errEnded = errors.New("it stopped sending bytes")

// Check runs the source's start-up check, once: every worker collects a first
// batch of raw bytes, which must pass the health tests and reach the Needed
// estimate. It measures the source's speed at the same time. A source whose
// samples can be made more work, timing jitter, tries again with twice the
// work while the estimate falls short, up to its limit; every try uses new
// samples.
func (s *Source) Check() {
	if s.checked {
		return
	}
	s.checked = true
	if s.prepare != nil {
		if s.Err = s.prepare(); s.Err != nil {
			return
		}
	}
	for {
		if s.Err = s.startupCheck(); s.Err != nil {
			return
		}
		if min(s.MCV, s.Lag) >= s.Needed || s.harder == nil || !s.harder() {
			break
		}
	}
	s.Speed = s.RawSpeed * float64(s.m) / float64(s.n)
	if est := min(s.MCV, s.Lag); est < s.Needed {
		s.Err = fmt.Errorf("%w: its bytes measured only %.2f bits of randomness each (NIST SP 800-90B "+
			"most common value %.2f, lag prediction %.2f), below the %g openxor needs to use it",
			entropy.ErrHealth, est, s.MCV, s.Lag, s.Needed)
	}
}

// startupCheck has every worker collect a first batch of raw bytes, runs the
// health tests over them, and sets MCV, Lag and RawSpeed.
func (s *Source) startupCheck() error {
	cs := make([]collector, 0, s.Workers)
	for range s.Workers {
		c, err := s.open()
		if err != nil {
			for _, c := range cs {
				c.close()
			}
			return err
		}
		cs = append(cs, c)
	}

	type result struct {
		mcv, lag float64
		seconds  float64
		err      error
	}
	results := make([]result, len(cs))
	var wg sync.WaitGroup
	for i, c := range cs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			raw := make([]byte, s.startup)
			defer clear(raw)
			start := now()
			err := c.fill(raw)
			results[i].seconds = float64(now()-start) / clockHz()
			if err == nil {
				err = entropy.NewTester(s.Assumed).Check(raw)
			}
			if err != nil {
				results[i].err = err
				return
			}
			results[i].mcv = entropy.MostCommonValue(raw)
			results[i].lag = entropy.LagPrediction(raw)
		}()
	}
	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(s.timeout):
		for _, c := range cs {
			c.close()
		}
		return fmt.Errorf("it sent fewer than %d bytes in %.0f seconds", s.startup, s.timeout.Seconds())
	}
	for _, c := range cs {
		c.close()
	}

	s.MCV, s.Lag, s.RawSpeed = 8, 8, 0
	for _, r := range results {
		if r.err != nil {
			return r.err
		}
		s.MCV, s.Lag = min(s.MCV, r.mcv), min(s.Lag, r.lag)
		if r.seconds > 0 {
			s.RawSpeed += float64(s.startup) / r.seconds
		}
	}
	return nil
}

// Stream is the extracted output of one source, read with Read.
type Stream struct {
	src        *Source
	blocks     chan []byte
	errs       chan error
	stop       chan struct{}
	wg         sync.WaitGroup
	once       sync.Once
	collectors []collector
	cur, buf   []byte
	check      *entropy.Tester
	err        error
	made       atomic.Uint64
}

// Start starts the source's workers, with a Toeplitz matrix made from seed
// bytes read from seed, and returns the stream of extracted bytes. The
// source must have passed its check. Close the stream when done.
func (s *Source) Start(seed io.Reader) (*Stream, error) {
	if !s.OK() {
		if s.Err != nil {
			return nil, s.Err
		}
		return nil, errors.New("hwrand: Start called before Check")
	}
	sb := make([]byte, seedBytes(s.n, s.m))
	if _, err := io.ReadFull(seed, sb); err != nil {
		return nil, fmt.Errorf("couldn't read the extractor's seed: %w", err)
	}
	if allZero(sb) {
		return nil, errors.New("the extractor's seed came out all zeros")
	}
	t, err := newToeplitz(sb, s.n, s.m)
	clear(sb)
	if err != nil {
		return nil, err
	}
	st := &Stream{
		src:    s,
		blocks: make(chan []byte, 16*s.Workers),
		errs:   make(chan error, s.Workers),
		stop:   make(chan struct{}),
		check:  entropy.NewTester(8),
	}
	for range s.Workers {
		c, err := s.open()
		if err != nil {
			st.Close()
			return nil, err
		}
		st.collectors = append(st.collectors, c)
	}
	for _, c := range st.collectors {
		st.wg.Add(1)
		go st.work(c, t)
	}
	return st, nil
}

func allZero(b []byte) bool {
	for _, x := range b {
		if x != 0 {
			return false
		}
	}
	return true
}

// work collects raw blocks with c, checks them, extracts them with t and
// hands them to Read, until the stream stops or something fails.
func (st *Stream) work(c collector, t *toeplitz) {
	defer st.wg.Done()
	// Close waits only closeWait for the workers, because closing a USB
	// generator doesn't always end a read that is waiting for it. A worker
	// whose read ends later can still hand over one more block after Close
	// has cleared the ones waiting, so each worker also clears whatever is
	// waiting as it ends. Every block is then cleared: by Read once it is
	// used, or by whichever of Close and the workers looks last.
	defer st.drain()
	s := st.src
	tests := entropy.NewTester(s.Assumed)
	raw := make([]byte, s.rawBlock)
	defer clear(raw)
	for {
		select {
		case <-st.stop:
			return
		default:
		}
		err := c.fill(raw)
		if err == nil {
			err = tests.Check(raw)
		}
		if err == nil {
			err = blockEstimate(raw, s.Assumed)
		}
		if err != nil {
			select {
			case st.errs <- fmt.Errorf("%s: %w", s.Name, err):
			default:
			}
			return
		}
		out := make([]byte, s.m/8)
		t.hash(out, raw)
		select {
		case st.blocks <- out:
		case <-st.stop:
			clear(out)
			return
		}
	}
}

// blockEstimate checks that one block of raw bytes has a most common value
// estimate of at least rate bits per byte.
func blockEstimate(raw []byte, rate float64) error {
	est := entropy.MostCommonValue(raw)
	if est >= rate {
		return nil
	}
	var counts [256]int
	top := 0
	for _, x := range raw {
		counts[x]++
		top = max(top, counts[x])
	}
	return fmt.Errorf("%w: one byte value came %d times in %d bytes, so by NIST SP 800-90B's most "+
		"common value estimate they hold only %.2f bits of randomness each, less than the %g openxor counts on",
		entropy.ErrHealth, top, len(raw), est, rate)
}

// Read fills p with extracted bytes. After an error, every call returns it.
func (st *Stream) Read(p []byte) (int, error) {
	n := 0
	for n < len(p) {
		if st.err != nil {
			clear(p[:n])
			return 0, st.err
		}
		if len(st.cur) == 0 {
			clear(st.buf)
			st.buf = nil
			select {
			case err := <-st.errs:
				st.err = err
				continue
			default:
			}
			select {
			case b := <-st.blocks:
				st.buf, st.cur = b, b
			case err := <-st.errs:
				st.err = err
				continue
			case <-time.After(blockTimeout):
				st.err = fmt.Errorf("%s: %w for %.0f seconds", st.src.Name, errEnded, blockTimeout.Seconds())
				continue
			}
		}
		c := copy(p[n:], st.cur)
		st.cur = st.cur[c:]
		n += c
	}
	if err := st.check.Check(p); err != nil {
		st.err = fmt.Errorf("%s (after extraction): %w", st.src.Name, err)
		clear(p)
		return 0, st.err
	}
	st.made.Add(uint64(n))
	return n, nil
}

// Made returns how many bytes the stream has handed out.
func (st *Stream) Made() uint64 {
	return st.made.Load()
}

// Close stops the stream's workers and clears the bytes it still holds. A
// worker still reading from a USB generator after closeWait clears what it
// makes when its read ends (see work).
func (st *Stream) Close() {
	st.once.Do(func() {
		close(st.stop)
		for _, c := range st.collectors {
			c.close()
		}
		done := make(chan struct{})
		go func() {
			st.wg.Wait()
			close(done)
		}()
		select {
		case <-done:
		case <-time.After(closeWait):
			// A USB generator can leave a worker waiting in a read that
			// closing the device doesn't interrupt; it ends with the program.
		}
		st.drain()
		clear(st.buf)
		st.buf, st.cur = nil, nil
	})
}

// drain clears every extracted block waiting to be read.
func (st *Stream) drain() {
	for {
		select {
		case b := <-st.blocks:
			clear(b)
		default:
			return
		}
	}
}

// Mix returns a reader whose bytes are the XOR of the bytes of every reader
// in rs, read in step. If any of them fails, Read clears what it has and
// returns that error.
func Mix(rs ...io.Reader) io.Reader {
	return &mixer{rs: rs}
}

type mixer struct {
	rs  []io.Reader
	tmp []byte
}

func (m *mixer) Read(p []byte) (int, error) {
	if len(m.rs) == 0 {
		return 0, errors.New("hwrand: nothing to mix")
	}
	if _, err := io.ReadFull(m.rs[0], p); err != nil {
		clear(p)
		return 0, err
	}
	if cap(m.tmp) < len(p) {
		m.tmp = make([]byte, len(p))
	}
	tmp := m.tmp[:len(p)]
	defer clear(tmp)
	for _, r := range m.rs[1:] {
		if _, err := io.ReadFull(r, tmp); err != nil {
			clear(p)
			return 0, err
		}
		subtle.XORBytes(p, p, tmp)
	}
	return len(p), nil
}

// Speed returns the speed, in bytes per second, at which the sources that
// passed their checks can make mixed bytes together: that of the slowest.
func Speed(sources []*Source) float64 {
	speed := 0.0
	for _, s := range sources {
		if s.OK() && (speed == 0 || s.Speed < speed) {
			speed = s.Speed
		}
	}
	return speed
}
