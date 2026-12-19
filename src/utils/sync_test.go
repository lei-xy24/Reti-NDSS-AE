package utils

import (
	"sync"
	"testing"
)

func TestGenericSyncContainers(t *testing.T) {
	var ai AtomicInt
	if ai.Increment() != 1 || ai.Get() != 1 {
		t.Fatalf("AtomicInt increment failed")
	}
	if !ai.CompareAndSwap(1, 5) || ai.Get() != 5 {
		t.Fatalf("AtomicInt CAS failed")
	}

	m := NewSyncMap[int, string]()
	s := NewSyncSet[int64]()
	v := NewVec(8)

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		idx := i
		wg.Add(1)
		go func() {
			defer wg.Done()
			m.Set(idx, IntToString(idx))
			s.Add(int64(idx % 4))
			v.Set(idx, 1)
		}()
	}
	wg.Wait()

	if m.Len() != 8 {
		t.Fatalf("expected SyncMap len 8, got %d", m.Len())
	}
	if s.Len() != 4 {
		t.Fatalf("expected SyncSet len 4, got %d", s.Len())
	}
	snap := v.Get()
	for i, bit := range snap {
		if bit != 1 {
			t.Fatalf("expected Vec[%d]=1, got %d", i, bit)
		}
	}
}
