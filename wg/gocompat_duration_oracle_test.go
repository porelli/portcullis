package main

// gocompat::gotime's additions for wg (G-W7): Go 1.27.4's
// time.Duration.String and Duration.Round over hand-picked and seeded
// durations (every unit boundary, the int64 edges, negatives; multiples
// that round half away from zero and overflow to the extremes). Written
// to rust-shared/gocompat/tests/vectors/duration_string.json (owner wg)
// and replayed by rust-shared/gocompat/tests/gotime.rs
// (duration_string_vectors).

import (
	"math"
	"math/rand/v2"
	"testing"
	"time"

	"github.com/portcullis/wg/internal/oracle"
)

type durationString struct {
	D int64  `json:"d"`
	S string `json:"s"`
}

type durationRound struct {
	D int64 `json:"d"`
	M int64 `json:"m"`
	R int64 `json:"r"`
}

func durationRand(r *rand.Rand) int64 {
	v := r.Int64N(int64(math.Pow10(r.IntN(19))))
	if r.IntN(3) == 0 {
		v = -v
	}
	return v
}

func generateDurationString(t *testing.T, ctx *oracle.Context) {
	r := ctx.Rand("gocompat_duration_string")
	hand := []int64{
		0, 1, -1, 9, 10, 999, 1000, 1001, 1500, 999999, 1000000, 1000001, 1500000,
		999999999, 1000000000, 1000000001, 1500000000, 59999999999, 60000000000,
		61000000000, 3599999999999, 3600000000000, 3661000000001, 86400000000000,
		int64(5 * time.Second), int64(10 * time.Second), int64(30 * time.Second),
		int64(2 * time.Minute), int64(90 * time.Minute), int64(25 * time.Hour),
		math.MaxInt64, math.MinInt64, math.MinInt64 + 1, -1000, -1000000, -1000000000,
		-3661000000001,
	}
	var strs []durationString
	for _, d := range hand {
		strs = append(strs, durationString{D: d, S: time.Duration(d).String()})
	}
	for range 1500 {
		d := durationRand(r)
		strs = append(strs, durationString{D: d, S: time.Duration(d).String()})
	}

	mults := []int64{
		0, -1, -int64(time.Second), 1, 2, 3, 7, 10, 1000, 1000000, 1000000000,
		60000000000, 3600000000000, math.MaxInt64, math.MaxInt64 - 1, 1 << 62,
	}
	var rounds []durationRound
	for _, d := range hand {
		for _, m := range mults {
			rounds = append(rounds, durationRound{D: d, M: m, R: int64(time.Duration(d).Round(time.Duration(m)))})
		}
	}
	for range 1500 {
		d, m := durationRand(r), durationRand(r)
		if m < 0 && r.IntN(4) != 0 {
			m = -m
		}
		rounds = append(rounds, durationRound{D: d, M: m, R: int64(time.Duration(d).Round(time.Duration(m)))})
	}
	ctx.WriteVectors(t, "gocompat/duration_string", map[string]any{
		"go":      goMinor(),
		"strings": strs,
		"rounds":  rounds,
	})
}
