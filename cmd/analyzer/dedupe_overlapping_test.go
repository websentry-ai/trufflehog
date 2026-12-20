package main

import (
	"math/rand"
	"sort"
	"testing"
	"time"
)

// dedupeOverlappingRef is the quadratic definition the sweep must match.
func dedupeOverlappingRef(in []analyzeResult) []analyzeResult {
	ranked := make([]analyzeResult, len(in))
	copy(ranked, in)
	sort.SliceStable(ranked, func(i, j int) bool {
		a, b := ranked[i], ranked[j]
		if a.Score != b.Score {
			return a.Score > b.Score
		}
		if ra, rb := entityRank(a.EntityType), entityRank(b.EntityType); ra != rb {
			return ra < rb
		}
		if wa, wb := a.End-a.Start, b.End-b.Start; wa != wb {
			return wa > wb
		}
		return a.Start < b.Start
	})
	var kept []analyzeResult
	for _, f := range ranked {
		overlaps := false
		for _, k := range kept {
			if f.Start < k.End && k.Start < f.End {
				overlaps = true
				break
			}
		}
		if !overlaps {
			kept = append(kept, f)
		}
	}
	sort.SliceStable(kept, func(i, j int) bool { return kept[i].Start < kept[j].Start })
	return kept
}

func TestDedupeOverlappingMatchesQuadraticDefinition(t *testing.T) {
	rng := rand.New(rand.NewSource(1))
	entities := []string{"AWS", "Generic Secret", "Entropy", "Slack"}
	for round := 0; round < 300; round++ {
		n := 1 + rng.Intn(60)
		in := make([]analyzeResult, n)
		for i := range in {
			start := rng.Intn(120)
			in[i] = analyzeResult{
				EntityType: entities[rng.Intn(len(entities))],
				Start:      start,
				End:        start + rng.Intn(30), // includes empty spans; starts repeat so spans abut
				Score:      float64(rng.Intn(3)),
			}
		}
		got, want := dedupeOverlapping(in), dedupeOverlappingRef(in)
		if len(got) != len(want) {
			t.Fatalf("round %d: kept %d, want %d", round, len(got), len(want))
		}
		for i := range got {
			if got[i].Start != want[i].Start || got[i].End != want[i].End || got[i].EntityType != want[i].EntityType || got[i].Score != want[i].Score {
				t.Fatalf("round %d: kept[%d] = %+v, want %+v", round, i, got[i], want[i])
			}
		}
	}
}

func manyDisjointSpans(n int) []analyzeResult {
	in := make([]analyzeResult, n)
	for i := range in {
		in[i] = analyzeResult{EntityType: "AWS", Start: i * 10, End: i*10 + 5, Score: 1}
	}
	return in
}

func TestDedupeOverlappingKeepsEveryDisjointCopy(t *testing.T) {
	const n = 200000
	start := time.Now()
	kept := dedupeOverlapping(manyDisjointSpans(n))
	if len(kept) != n {
		t.Fatalf("kept %d of %d disjoint spans", len(kept), n)
	}
	// The quadratic form took minutes here; the sweep takes well under a second.
	if d := time.Since(start); d > 5*time.Second {
		t.Fatalf("resolving %d spans took %v", n, d)
	}
}

func BenchmarkDedupeOverlapping(b *testing.B) {
	in := manyDisjointSpans(50000)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		dedupeOverlapping(in)
	}
}
