package controller

import (
	"sync"
	"time"

	"k8s.io/apimachinery/pkg/types"

	"github.com/k8s-sanare/sanare-operator/internal/analyzer"
	"github.com/k8s-sanare/sanare-operator/internal/sanitizer"
)

// IncidentContext is the data passed between phases of one attempt.
// It lives in operator memory only and is lost on restart; phases that
// need it fall back to Collecting when it is missing.
type IncidentContext struct {
	UID     types.UID
	Attempt int32
	// Raw is the collected context. It is dropped as soon as Sanitized is set:
	// raw data must not live longer than needed.
	Raw []sanitizer.Fragment
	// Sanitized is the only form of the context the analyzer may receive.
	Sanitized []sanitizer.SanitizedFragment
	// Tokens lists the tokens issued for Sanitized; a fix may use only these.
	Tokens []sanitizer.TokenInfo
	// Proposal is the fix suggested by the analyzer, still in tokens. It is
	// kept in memory only: in MVP it is not written to the Incident status.
	Proposal *analyzer.Proposal
	// InvalidResponses counts analyzer answers rejected by validation in
	// this attempt; it resets with the context on an operator restart.
	InvalidResponses int
	// TargetGeneration is the generation of the target Deployment when the
	// context was collected. Applying compares it with the live object to
	// detect changes made by someone else since the analysis.
	TargetGeneration int64
	CollectedAt      time.Time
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
