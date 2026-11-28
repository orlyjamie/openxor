// SPDX-License-Identifier: Apache-2.0

package hwrand

import (
	"fmt"
	"math/bits"
	"runtime"
	"slices"

	"openxor.com/internal/entropy"
)

const (
	// jitterMemory is how much memory each jitter worker walks through, in
	// bytes: more than most processors' per-core caches, so that loads miss
	// now and then. It must be a power of two.
	jitterMemory = 4 << 20

	// jitterMinLoops and jitterMaxLoops bound the work per sample, in steps
	// of the memory walk.
	jitterMinLoops = 64
	jitterMaxLoops = 1 << 14

	// jitterTarget is the estimate, in bits per sample, that calibration
	// looks for over calibrationSamples timings from one worker on its own:
	// the smaller of the most common value and lag prediction estimates. The
	// lag prediction estimate matters: on a quiet Apple silicon Mac, short
	// tasks can take the same time several samples in a row.
	jitterTarget       = 4 * jitterRate
	calibrationSamples = 16384

	// jitterBlock is the number of samples in each extracted block, and
	// jitterStartup the number each worker collects for the start-up check.
	jitterBlock   = 4096
	jitterStartup = 16384

	// maxJitterWorkers is the most jitter workers openxor runs at once.
	maxJitterWorkers = 8
)

// timingJitter returns the timing jitter source, with one worker per
// processor core but one, up to maxJitterWorkers. The core left over runs
// the rest of openxor generate: extracting, mixing, encrypting and writing.
func timingJitter() *Source {
	workers := max(1, min(runtime.NumCPU()-1, maxJitterWorkers))
	s := newSource("timing jitter",
		"tiny, unpredictable differences in how long the processor takes to do the same task over and over",
		jitterRate, 2*jitterRate, workers, jitterBlock, jitterStartup)
	loops, nanos, step := jitterMinLoops, 0.0, 0.0
	detail := func() {
		s.Detail = fmt.Sprintf("%s, steps of %.0f ns; %d memory steps per sample, about %.2f µs each; %d workers",
			clockName, step, loops, nanos/1000, workers)
	}
	s.prepare = func() error {
		loops, nanos = calibrate(jitterMemory)
		step = clockStep()
		detail()
		return nil
	}
	// With every worker running, timings can vary less than with one alone,
	// which is how calibration measures them. Then twice the work helps.
	s.harder = func() bool {
		if loops >= jitterMaxLoops {
			return false
		}
		loops, nanos = 2*loops, 2*nanos
		detail()
		return true
	}
	s.open = func() (collector, error) {
		return newJitter(jitterMemory, loops), nil
	}
	return s
}

// jitter times a fixed piece of work over and over. Each sample is the low 8
// bits of how long one repetition took, in clock units.
type jitter struct {
	mem   []uint64
	pos   uint64
	acc   uint64
	loops int
}

func newJitter(memBytes, loops int) *jitter {
	j := &jitter{mem: make([]uint64, memBytes/8), loops: loops, pos: 1}
	for i := range j.mem {
		j.mem[i] = uint64(i) * 0x9e3779b97f4a7c15 // touch every page before timing anything
	}
	return j
}

func (j *jitter) fill(b []byte) error {
	prev := now()
	for i := range b {
		j.work()
		t := now()
		b[i] = byte(t - prev)
		prev = t
	}
	return nil
}

// close does nothing: the garbage collector frees the memory once fill has
// returned, and fill must be able to keep running while close is called.
func (j *jitter) close() error {
	return nil
}

// work walks loops steps through memory. Each step's address depends on the
// value the step before it loaded, so the loads can't overlap, and each
// store changes what later steps will load.
func (j *jitter) work() {
	mem := j.mem
	mask := uint64(len(mem) - 1)
	pos, acc := j.pos, j.acc
	for range j.loops {
		pos = pos*6364136223846793005 + 1442695040888963407
		i := (pos>>32 ^ acc) & mask
		v := mem[i] + pos
		mem[i] = v ^ acc
		acc = bits.RotateLeft64(acc, 17) + v
	}
	j.pos, j.acc = pos, acc
}

// calibrate finds the least work per sample, doubling from jitterMinLoops,
// whose timings reach an estimate of jitterTarget bits per sample over
// calibrationSamples samples, or jitterMaxLoops. It returns the number of
// memory steps and the nanoseconds each sample took.
func calibrate(memBytes int) (loops int, nanos float64) {
	j := newJitter(memBytes, jitterMinLoops)
	buf := make([]byte, calibrationSamples)
	for {
		j.fill(buf[:calibrationSamples/8]) // settle at the new amount of work
		start := now()
		j.fill(buf)
		nanos = float64(now()-start) / clockHz() * 1e9 / float64(len(buf))
		if j.loops >= jitterMaxLoops || entropy.Estimate(buf) >= jitterTarget {
			return j.loops, nanos
		}
		j.loops *= 2
	}
}

// clockStep returns the typical step of the clock, in nanoseconds: the
// median of the differences between back-to-back readings that changed.
func clockStep() float64 {
	steps := make([]int64, 0, 1000)
	for tries := 0; len(steps) < cap(steps) && tries < 1000000; tries++ {
		a := now()
		b := now()
		for b == a && tries < 1000000 {
			b = now()
			tries++
		}
		if b > a {
			steps = append(steps, b-a)
		}
	}
	if len(steps) == 0 {
		return 0
	}
	slices.Sort(steps)
	return float64(steps[len(steps)/2]) / clockHz() * 1e9
}
