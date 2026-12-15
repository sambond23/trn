package test

import (
	"bytes"
	"testing"
	"trn/internal"
)

func TestFragment(t *testing.T) {
	data := []byte("test data")
	parts, err := internal.SplitData(data, 3, 2)
	if err != nil {
		t.Fatal(err)
	}
	restored, err := internal.CombineData(parts)
	if err != nil {
		t.Fatal(err)
	}
	if string(restored) != string(data) {
		t.Errorf("restored data mismatch")
	}
}

// TestFragmentThreshold проверяет восстановление по любым FragThreshold
// частям из FragTotal с правильными позиционными индексами.
func TestFragmentThreshold(t *testing.T) {
	data := []byte("hello trn network, fragmentation check")
	parts, err := internal.SplitData(data, internal.FragTotal, internal.FragThreshold)
	if err != nil {
		t.Fatal(err)
	}
	// Все combinations по 2 из 3 частей
	combos := [][2]byte{{0, 1}, {0, 2}, {1, 2}}
	for _, combo := range combos {
		sub := [][]byte{parts[combo[0]], parts[combo[1]]}
		restored, err := internal.CombineFragments(sub, combo[:])
		if err != nil {
			t.Fatalf("combo %v: %v", combo, err)
		}
		if !bytes.Equal(restored, data) {
			t.Errorf("combo %v: restored data mismatch", combo)
		}
	}
}
