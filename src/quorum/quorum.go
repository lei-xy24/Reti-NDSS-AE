package quorum

import "sync"

type Step int32

const (
	PP Step = 0
	CM Step = 1
)

// Params computes and holds BFT quorum thresholds for a given cluster size n = 3f + 1.
type Params struct {
	n       int
	f       int
	quorum  int
	squorum int
}

func NewParams(num int) Params {
	f := (num - 1) / 3
	q := (num + f + 1) / 2
	if (num+f+1)%2 > 0 {
		q++
	}
	return Params{
		n:       num,
		f:       f,
		quorum:  q,
		squorum: f + 1,
	}
}

func (p Params) NSize() int       { return p.n }
func (p Params) FSize() int       { return p.f }
func (p Params) QuorumSize() int  { return p.quorum }
func (p Params) SQuorumSize() int { return p.squorum }

// Quorum tracks unique sender sets per (step, key) for an individual protocol engine.
type Quorum struct {
	Params
	mu      sync.RWMutex
	prepare map[string]map[int64]struct{}
	commit  map[string]map[int64]struct{}
}

func NewQuorum(num int) *Quorum {
	return &Quorum{
		Params:  NewParams(num),
		prepare: make(map[string]map[int64]struct{}),
		commit:  make(map[string]map[int64]struct{}),
	}
}

func (q *Quorum) tableFor(step Step) map[string]map[int64]struct{} {
	if step == PP {
		return q.prepare
	}
	return q.commit
}

// Add records sender id for (step, key) and returns the new distinct sender count.
func (q *Quorum) Add(id int64, key string, step Step) int {
	q.mu.Lock()
	defer q.mu.Unlock()
	tbl := q.tableFor(step)
	s, ok := tbl[key]
	if !ok {
		s = make(map[int64]struct{})
		tbl[key] = s
	}
	s[id] = struct{}{}
	return len(s)
}

func (q *Quorum) Count(key string, step Step) int {
	q.mu.RLock()
	defer q.mu.RUnlock()
	return len(q.tableFor(step)[key])
}

func (q *Quorum) CheckQuorum(key string, step Step) bool {
	return q.Count(key, step) >= q.quorum
}

func (q *Quorum) CheckSmallQuorum(key string, step Step) bool {
	return q.Count(key, step) >= q.squorum
}

func (q *Quorum) Clear(key string) {
	q.mu.Lock()
	defer q.mu.Unlock()
	delete(q.prepare, key)
	delete(q.commit, key)
}
