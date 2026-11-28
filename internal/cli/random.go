// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"openxor.com/internal/entropy"
	"openxor.com/internal/hwrand"
	"openxor.com/message"
	"openxor.com/vault"
)

// findHardware finds this computer's sources of hardware randomness, and the
// USB generator at device if it isn't empty, and checks each one. Tests
// replace it.
var findHardware = func(device string) []*hwrand.Source {
	return hwrand.Find(hwrand.Options{Device: device})
}

// generateTime is how long openxor generate aims to take when no size is given.
const generateTime = 10 * time.Minute

// standardSpeed is roughly how fast openxor makes pads from the standard
// randomness alone, in bytes per second; writing to the drives limits it.
const standardSpeed = 50 << 20

// padRandomness is what openxor generate makes pads from: the hardware
// sources that passed their checks, mixed with the standard randomness.
type padRandomness struct {
	sources []*hwrand.Source
	speed   float64 // bytes per second
}

func (r padRandomness) hasHardware() bool {
	return len(r.sources) > 0
}

// findRandomness looks for hardware randomness, says what it found, and
// returns the sources that passed, with the speed they make pad bytes at
// together. If device isn't empty, that USB generator must pass too.
func findRandomness(device string, stderr io.Writer) (padRandomness, error) {
	sources, err := checkHardware(device, stderr)
	if err != nil {
		return padRandomness{}, err
	}
	r := padRandomness{sources: sources, speed: standardSpeed}
	if r.hasHardware() {
		r.speed = mixSpeed(r.sources)
		say(stderr, fmt.Sprintf("openxor mixes %s with this computer's standard randomness, at about %s per second, "+
			"so the pads are P = NP-proof, as long as the hardware noise is as unpredictable as openxor assumes.",
			pick(len(r.sources) == 1, "it", "them"), humanSize(uint64(r.speed))))
	}
	return r, nil
}

// checkHardware looks for hardware randomness, says what it found, and
// returns the sources that passed. If device isn't empty, that USB generator
// must pass too.
func checkHardware(device string, stderr io.Writer) ([]*hwrand.Source, error) {
	fmt.Fprintln(stderr, "Checking this computer's hardware randomness…")
	var passed []*hwrand.Source
	for _, s := range findHardware(device) {
		for i, line := range wrap(describeSource(s), 76) {
			if i == 0 {
				fmt.Fprintln(stderr, line)
			} else {
				fmt.Fprintln(stderr, "  "+line)
			}
		}
		if s.OK() {
			passed = append(passed, s)
		} else if s.Path != "" {
			return nil, friendly{fmt.Sprintf("%s can't be used, so openxor stopped before making anything. "+
				"Check that it's plugged in and that the path is right, or leave out --rng", s.Name), s.Err}
		}
	}
	return passed, nil
}

// mixSpeed measures how fast openxor makes pad bytes from sources mixed with
// the standard randomness, in bytes per second, by running them all together
// for about a second, as openxor generate does. Each source's own speed says
// little about this: they all share the processor. Tests replace it.
var mixSpeed = func(sources []*hwrand.Source) float64 {
	guess := max(0.5*hwrand.Speed(sources), 1)
	src, _, stop, err := padRandomness{sources: sources}.start()
	if err != nil {
		return guess
	}
	defer stop()
	buf := make([]byte, 1<<10)
	defer clear(buf)
	start, n := time.Now(), 0
	for time.Since(start) < time.Second {
		if _, err := io.ReadFull(src, buf); err != nil {
			return guess
		}
		n += len(buf)
	}
	// Encrypting and writing the pads takes a little more time.
	return 0.9 * float64(n) / time.Since(start).Seconds()
}

// say writes text to w, wrapped to fit in 78 columns.
func say(w io.Writer, text string) {
	for _, line := range wrap(text, 78) {
		fmt.Fprintln(w, line)
	}
}

// describeSource says in a line or two what a source is and how it did.
func describeSource(s *hwrand.Source) string {
	if !s.OK() {
		return fmt.Sprintf("✗ %s, %s: can't be used, because %s.", s.Name, s.About, explainSource(s.Err))
	}
	return fmt.Sprintf("✓ %s, %s: passed the health tests, and makes about %s of random bytes per second.",
		s.Name, s.About, humanSize(uint64(s.Speed)))
}

// explainSource puts a source's error into words, without the package name
// that health test errors start with.
func explainSource(err error) string {
	switch {
	case errors.Is(err, os.ErrNotExist):
		return "there's nothing at that path. Check it, and that the generator is plugged in"
	case errors.Is(err, os.ErrPermission) && runtime.GOOS == "windows":
		// Windows opens a serial port for one program at a time.
		return "Windows wouldn't open it. That usually means another program, such as the generator's own " +
			"software or a serial port monitor, has it open: close that program and try again"
	case errors.Is(err, os.ErrPermission) && runtime.GOOS == "linux":
		return "this account isn't allowed to read it. On Linux, serial ports usually need the dialout group: " +
			"run sudo usermod -aG dialout $USER, then log out and in again"
	case errors.Is(err, os.ErrPermission):
		return "this account isn't allowed to read it"
	}
	health := entropy.ErrHealth.Error() + ": "
	msg := strings.Replace(err.Error(), ": "+health, " failed a health test: ", 1)
	msg = strings.Replace(msg, health, "it failed a health test: ", 1)
	return strings.TrimSuffix(msg, ".")
}

// needHardware explains why openxor won't make pads without hardware
// randomness unless asked to.
func needHardware(device string) error {
	extra := " Or plug in a USB random number generator and give its path with --rng."
	if device != "" {
		extra = ""
	}
	return friendly{"openxor found no hardware randomness here that it can use, so it made nothing.\n" +
		"  Pads made from this computer's standard randomness alone aren't P = NP-proof:\n" +
		"  it stretches a short secret seed, and a fast P = NP method could work the seed\n" +
		"  out from one message you send and rebuild the whole pad (white paper section 5).\n" +
		"  To make them anyway, labelled \"standard randomness: not P = NP-proof\", run the\n" +
		"  same command again with --standard-randomness." + extra, nil}
}

// shortMessage is how much pad a text message of up to 100 characters uses.
func shortMessage() uint64 {
	n, err := message.Need(message.Plain{Kind: message.KindText, Content: make([]byte, 100)})
	if err != nil {
		return 144
	}
	return uint64(n)
}

// defaultSize is the pad size for each direction that takes about
// generateTime to make at speed bytes per second: whole megabytes, or whole
// 16 KB below 1 MB, from 64 KB to 1 GB.
func defaultSize(speed float64) uint64 {
	each := speed * generateTime.Seconds() / 2
	switch {
	case each >= 1<<30:
		return 1 << 30
	case each >= 1<<20:
		return uint64(each) &^ (1<<20 - 1)
	case each >= 64<<10:
		return uint64(each) &^ (16<<10 - 1)
	}
	return 64 << 10
}

// sizeText writes a size the way --size reads it, such as 37MB.
func sizeText(n uint64) string {
	switch {
	case n%(1<<30) == 0:
		return fmt.Sprintf("%dGB", n>>30)
	case n%(1<<20) == 0:
		return fmt.Sprintf("%dMB", n>>20)
	case n%(1<<10) == 0:
		return fmt.Sprintf("%dKB", n>>10)
	}
	return strconv.FormatUint(n, 10)
}

// takes estimates how long making both pads of size bytes takes.
func (r padRandomness) takes(size uint64) time.Duration {
	return r.makes(2 * size)
}

// makes estimates how long making n random bytes takes.
func (r padRandomness) makes(n uint64) time.Duration {
	return time.Duration(float64(n) / max(r.speed, 1) * float64(time.Second))
}

// planSize returns the pad size for each direction: size if it was given,
// after saying how long it will take, or otherwise a size that takes about
// generateTime here, after saying what it covers.
func planSize(size uint64, r padRandomness, stderr io.Writer) uint64 {
	if size == 0 {
		size = defaultSize(r.speed)
		say(stderr, fmt.Sprintf("No --size given, so each pad will be %s: enough for about %s short messages "+
			"each way, of up to 100 characters each. Making both pads takes %s here.",
			humanSize(size), approx(size/shortMessage()), roughly(r.takes(size))))
		return size
	}
	say(stderr, fmt.Sprintf("Making %s of pad in each direction takes %s here, at %s per second.",
		humanSize(size), roughly(r.takes(size)), humanSize(uint64(r.speed))))
	if r.takes(size) > 2*generateTime {
		say(stderr, fmt.Sprintf("To finish sooner, choose a smaller --size: %s takes about 10 minutes.", sizeText(defaultSize(r.speed))))
	}
	return size
}

// approx rounds n to two significant figures and writes it with commas, such
// as 270,000.
func approx(n uint64) string {
	for scale := uint64(1); ; scale *= 10 {
		if n < 100*scale {
			n = (n + scale/2) / scale * scale
			break
		}
	}
	s := strconv.FormatUint(n, 10)
	for i := len(s) - 3; i > 0; i -= 3 {
		s = s[:i] + "," + s[i:]
	}
	return s
}

// roughly writes a duration the way a person would say it, such as "about
// 10 minutes".
func roughly(d time.Duration) string {
	switch {
	case d < time.Minute:
		return "less than a minute"
	case d < 90*time.Second:
		return "about a minute"
	case d < 90*time.Minute:
		return fmt.Sprintf("about %d minutes", int(d.Round(time.Minute).Minutes()))
	case d < 48*time.Hour:
		h := d.Round(10 * time.Minute)
		if m := int(h.Minutes()) % 60; m != 0 {
			return "about " + count(int(h.Hours()), "hour") + " " + count(m, "minute")
		}
		return "about " + count(int(h.Hours()), "hour")
	}
	return fmt.Sprintf("about %d days", int(d.Round(24*time.Hour).Hours()/24))
}

// took writes how long something took, such as "3 minutes 20 seconds".
func took(d time.Duration) string {
	if d < time.Minute {
		return seconds(d)
	}
	d = d.Round(time.Second)
	return count(int(d.Minutes()), "minute") + " " + count(int(d.Seconds())%60, "second")
}

// count writes n things, such as "1 minute" or "3 minutes".
func count(n int, thing string) string {
	if n == 1 {
		return "1 " + thing
	}
	return strconv.Itoa(n) + " " + thing + "s"
}

// start starts every hardware stream and returns the reader pads are made
// from, the flags to record for them, and a function that stops the streams.
// Each pad byte is the XOR of every hardware stream and the standard
// randomness, all read through their health tests.
func (r padRandomness) start() (io.Reader, vault.Flags, func(), error) {
	readers := []io.Reader{named{"this computer's standard randomness", entropy.NewReader(systemRandom)}}
	var streams []*hwrand.Stream
	stop := func() {
		for _, st := range streams {
			st.Close()
		}
	}
	for _, s := range r.sources {
		// The extractor's seed needs no secrecy, only independence from the
		// noise, so the operating system's generator is a fine place for it.
		st, err := s.Start(entropy.NewReader(rand.Reader))
		if err != nil {
			stop()
			return nil, 0, nil, fmt.Errorf("couldn't start %s: %w", s.Name, err)
		}
		streams = append(streams, st)
		readers = append(readers, st)
	}
	var flags vault.Flags
	if len(streams) > 0 {
		// Every pad byte includes every stream, and making the pads stops at
		// the first failure, so every byte has a hardware stream in it.
		flags = vault.HardwareRandom
	}
	return hwrand.Mix(readers...), flags, stop, nil
}

// words says where a pair of vaults' randomness came from, on lines that
// follow two spaces.
func (r padRandomness) words() string {
	return strings.Join(wrap(r.about("pads"), 76), "\n  ")
}

// about says where the randomness of what openxor made came from: "pads" or
// "shards".
func (r padRandomness) about(what string) string {
	if !r.hasHardware() {
		return fmt.Sprintf("Randomness: this computer's standard generator only, so these %s are labelled "+
			"\"standard randomness: not P = NP-proof\".", what)
	}
	names := make([]string, len(r.sources))
	for i, s := range r.sources {
		names[i] = s.Name
	}
	return fmt.Sprintf("Randomness: %s, mixed with this computer's standard generator, so these %s are P = NP-proof.", joinAnd(names), what)
}

// joinAnd joins names as a person would list them: "a", "a and b", "a, b and c".
func joinAnd(names []string) string {
	switch len(names) {
	case 0:
		return ""
	case 1:
		return names[0]
	}
	return strings.Join(names[:len(names)-1], ", ") + " and " + names[len(names)-1]
}

// named puts a name in front of a reader's errors.
type named struct {
	name string
	r    io.Reader
}

func (n named) Read(p []byte) (int, error) {
	c, err := n.r.Read(p)
	if err != nil {
		err = fmt.Errorf("%s: %w", n.name, err)
	}
	return c, err
}

// padsFailed explains that making the pads stopped with err, after
// removing the vault files this run created. The user's vault, if it was
// there before, is as it was: vault.MakePair records nothing and puts its
// file back to its old size when it fails.
func (p pairPlan) padsFailed(theirs *vault.Vault, err error) error {
	if errors.Is(err, entropy.ErrHealth) {
		why := "stopped: the randomness failed a health test, so openxor didn't finish the pads. " + explainSource(err)
		return friendly{p.undo(theirs, false, why, nil).Error() +
			" Try again. If it happens again, run openxor selftest to check this computer's randomness.", err}
	}
	return p.undo(theirs, false, "stopped before the pads were finished", err)
}

// progress shows how much pad, or other randomness, has been made, how fast,
// and how long is left. On a terminal it keeps one line up to date; otherwise
// it writes a line every 30 seconds.
type progress struct {
	w     io.Writer
	total uint64
	what  string
	live  bool
	start time.Time
	done  atomic.Uint64
	quit  chan struct{}
	wg    sync.WaitGroup
}

// startProgress starts showing how much of total bytes of what, such as
// "pad", has been made.
func startProgress(w io.Writer, total uint64, what string) *progress {
	p := &progress{w: w, total: total, what: what, live: writesToTerminal(w), start: time.Now(), quit: make(chan struct{})}
	every := 30 * time.Second
	if p.live {
		every = time.Second
	}
	p.wg.Add(1)
	go func() {
		defer p.wg.Done()
		tick := time.NewTicker(every)
		defer tick.Stop()
		for {
			select {
			case <-p.quit:
				return
			case <-tick.C:
				if p.live {
					fmt.Fprintf(p.w, "\r%-78s", p.line())
				} else {
					fmt.Fprintln(p.w, p.line())
				}
			}
		}
	}()
	return p
}

func (p *progress) line() string {
	done := min(p.done.Load(), p.total)
	speed := float64(done) / time.Since(p.start).Seconds()
	s := fmt.Sprintf("  %s of %s made (%d%%) · %s per second", humanSize(done), humanSize(p.total), done*100/p.total, humanSize(uint64(speed)))
	if speed > 0 && done < p.total {
		left := time.Duration(float64(p.total-done) / speed * float64(time.Second))
		s += " · " + roughly(left) + " left"
	}
	return s
}

// reader counts the bytes read from r as made.
func (p *progress) reader(r io.Reader) io.Reader {
	return progressReader{r, p}
}

type progressReader struct {
	r io.Reader
	p *progress
}

func (pr progressReader) Read(b []byte) (int, error) {
	n, err := pr.r.Read(b)
	pr.p.done.Add(uint64(n))
	return n, err
}

// finish stops the display and, if making the randomness worked, says how long it took.
func (p *progress) finish(ok bool) {
	close(p.quit)
	p.wg.Wait()
	if p.live {
		fmt.Fprintf(p.w, "\r%78s\r", "")
	}
	if ok {
		d := time.Since(p.start)
		fmt.Fprintf(p.w, "✓ Made %s of %s in %s, %s per second.\n", humanSize(p.total), p.what, took(d), humanSize(uint64(float64(p.total)/d.Seconds())))
	}
}

// writesToTerminal reports whether w is a terminal.
func writesToTerminal(w io.Writer) bool {
	f, ok := w.(*os.File)
	return ok && isTerminal(f)
}
