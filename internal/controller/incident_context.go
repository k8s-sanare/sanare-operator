package controller

import (
	"sync"
	"time"

	"k8s.io/apimachinery/pkg/types"
)

// FragmentKind mirrors the fragment kinds of the sanitizer contract
// (sanare.sanitizer.v1alpha1). Only the kinds the operator produces are listed.
// Secrets and ConfigMaps TODO
type FragmentKind string

const (
	FragmentKindLog      FragmentKind = "LOG"
	FragmentKindEvent    FragmentKind = "EVENT"
	FragmentKindManifest FragmentKind = "MANIFEST"
	FragmentKindStatus   FragmentKind = "STATUS"
)

// Fragment is one piece of failure context. Content is raw data and must
// never be written to status, Events or operator logs.
type Fragment struct {
	Kind    FragmentKind
	ID      string
	Content []byte
}

// IncidentContext is the data passed between phases of one attempt.
// It lives in operator memory only and is lost on restart; phases that
// need it fall back to Collecting when it is missing.
type IncidentContext struct {
	UID         types.UID
	Attempt     int32
	Fragments   []Fragment
	CollectedAt time.Time
}

// ContextStore keeps IncidentContext per Incident. The key is the
// Incident's NamespacedName so that the entry can be removed when
// Reconcile gets NotFound and the UID is no longer known.
type ContextStore struct {
	mu    sync.Mutex
	items map[types.NamespacedName]IncidentContext
}

func NewContextStore() *ContextStore {
	return &ContextStore{items: make(map[types.NamespacedName]IncidentContext)}
}

// Put stores or replaces the context of an Incident.
func (s *ContextStore) Put(key types.NamespacedName, c IncidentContext) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.items[key] = c
}

// Get returns the context only if it belongs to the same Incident object
// and the same attempt; a stale entry is treated as missing.
func (s *ContextStore) Get(key types.NamespacedName, uid types.UID, attempt int32) (IncidentContext, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	c, ok := s.items[key]
	if !ok || c.UID != uid || c.Attempt != attempt {
		return IncidentContext{}, false
	}
	return c, true
}

// Delete removes the context of an Incident. Deleting a missing key is a no-op.
func (s *ContextStore) Delete(key types.NamespacedName) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.items, key)
}

// Len returns the number of stored contexts.
func (s *ContextStore) Len() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.items)
}
