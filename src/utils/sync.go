package utils

import "sync"

// AtomicValue is a concurrency-safe box for a single value of type T.
type AtomicValue[T any] struct {
	mu sync.RWMutex
	v  T
}

func (a *AtomicValue[T]) Get() T {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.v
}

func (a *AtomicValue[T]) Set(val T) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.v = val
}

// AtomicInt is a concurrency-safe integer counter.
type AtomicInt struct {
	mu sync.RWMutex
	v  int
}

func (a *AtomicInt) Get() int {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.v
}

func (a *AtomicInt) Set(val int) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.v = val
}

func (a *AtomicInt) Increment() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.v++
	return a.v
}

func (a *AtomicInt) CompareAndSwap(oldVal, newVal int) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.v != oldVal {
		return false
	}
	a.v = newVal
	return true
}

// SyncMap is a generic concurrency-safe map using RWMutex.
type SyncMap[K comparable, V any] struct {
	mu sync.RWMutex
	m  map[K]V
}

func NewSyncMap[K comparable, V any]() *SyncMap[K, V] {
	return &SyncMap[K, V]{m: make(map[K]V)}
}

func (s *SyncMap[K, V]) Get(key K) (V, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.m == nil {
		var zero V
		return zero, false
	}
	v, ok := s.m[key]
	return v, ok
}

func (s *SyncMap[K, V]) Has(key K) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.m == nil {
		return false
	}
	_, ok := s.m[key]
	return ok
}

func (s *SyncMap[K, V]) Set(key K, val V) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.m == nil {
		s.m = make(map[K]V)
	}
	s.m[key] = val
}

// GetOrCreate returns the existing value for key, or creates, stores, and returns newFn() atomically.
func (s *SyncMap[K, V]) GetOrCreate(key K, newFn func() V) V {
	s.mu.RLock()
	if s.m != nil {
		if v, ok := s.m[key]; ok {
			s.mu.RUnlock()
			return v
		}
	}
	s.mu.RUnlock()

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.m == nil {
		s.m = make(map[K]V)
	}
	if v, ok := s.m[key]; ok {
		return v
	}
	v := newFn()
	s.m[key] = v
	return v
}

func (s *SyncMap[K, V]) Delete(key K) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.m != nil {
		delete(s.m, key)
	}
}

func (s *SyncMap[K, V]) GetAndDelete(key K) (V, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.m == nil {
		var zero V
		return zero, false
	}
	v, ok := s.m[key]
	if ok {
		delete(s.m, key)
	}
	return v, ok
}

func (s *SyncMap[K, V]) Len() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.m)
}

func (s *SyncMap[K, V]) Clear() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.m = make(map[K]V)
}

func (s *SyncMap[K, V]) Snapshot() map[K]V {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make(map[K]V, len(s.m))
	for k, v := range s.m {
		out[k] = v
	}
	return out
}

// SyncSet is a generic concurrency-safe set.
type SyncSet[T comparable] struct {
	mu sync.RWMutex
	m  map[T]struct{}
}

func NewSyncSet[T comparable]() *SyncSet[T] {
	return &SyncSet[T]{m: make(map[T]struct{})}
}

// Add inserts item into the set and returns true iff item was not already present.
func (s *SyncSet[T]) Add(item T) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.m == nil {
		s.m = make(map[T]struct{})
	}
	if _, exists := s.m[item]; exists {
		return false
	}
	s.m[item] = struct{}{}
	return true
}

func (s *SyncSet[T]) Has(item T) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.m == nil {
		return false
	}
	_, ok := s.m[item]
	return ok
}

func (s *SyncSet[T]) Remove(item T) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.m != nil {
		delete(s.m, item)
	}
}

func (s *SyncSet[T]) Len() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.m)
}

func (s *SyncSet[T]) Items() []T {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]T, 0, len(s.m))
	for item := range s.m {
		out = append(out, item)
	}
	return out
}

func (s *SyncSet[T]) Clear() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.m = make(map[T]struct{})
}

// Vec is a concurrency-safe fixed-length integer vector that returns defensive copies.
type Vec struct {
	mu sync.RWMutex
	v  []int
}

func NewVec(size int) *Vec {
	return &Vec{v: make([]int, size)}
}

func (s *Vec) Init(size int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.v = make([]int, size)
}

func (s *Vec) Set(idx int, val int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if idx >= 0 && idx < len(s.v) {
		s.v[idx] = val
	}
}

func (s *Vec) Get() []int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	cp := make([]int, len(s.v))
	copy(cp, s.v)
	return cp
}
