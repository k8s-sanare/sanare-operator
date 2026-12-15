// Package analyzer defines how the Incident state machine obtains a proposed
// fix for a failure.
//
// An Analyzer sees only sanitized context and has no access to the cluster:
// it is a function of its Input. Its output is untrusted and is checked
// before anything is applied.
package analyzer

import (
	"context"
	"errors"
	"time"

	"github.com/k8s-sanare/sanare-operator/api/v1alpha1"
	"github.com/k8s-sanare/sanare-operator/internal/sanitizer"
)

// Analyzer proposes a fix for a failed Deployment.
//
// Implementations must not call the Kubernetes API and must be safe for
// concurrent use. Errors are reported as the sentinel errors below, wrapped
// with context; callers check them with errors.Is.
type Analyzer interface {
	Analyze(ctx context.Context, in Input) (Proposal, error)
}

// Input is everything an Analyzer may know about a failure.
type Input struct {
	// Reason is the failure class detected by the operator.
	Reason v1alpha1.Reason
	// AllowedPaths are the JSON Pointer prefixes of the policy that a fix
	// may touch, all within /spec/template.
	AllowedPaths []string
	// Fragments is the sanitized failure context. The type admits only data
	// returned by the sanitizer.
	Fragments []sanitizer.SanitizedFragment
	// Tokens lists the tokens the sanitizer issued for Fragments. A fix may
	// use only these tokens; any other token-like value is invented.
	Tokens []sanitizer.TokenInfo
}

// Op is a JSON Patch operation (RFC 6902) allowed in a proposed fix.
type Op string

const (
	OpReplace Op = "replace"
	OpAdd     Op = "add"
)

// PatchOp is one JSON Patch operation of a proposed fix. Value may contain
// tokens; it is restored through the sanitizer before the fix is applied.
//
// In v1alpha1 of the operator values are strings only: images, commands,
// environment values and resource quantities are all strings, and the
// sanitizer restores tokens in strings.
type PatchOp struct {
	Op    Op     `json:"op"`
	Path  string `json:"path"`
	Value string `json:"value"`
}

// Proposal is a fix suggested by an Analyzer, still in tokens.
type Proposal struct {
	// Patch is applied to the target Deployment in order.
	Patch []PatchOp
	// Explanation is the analyzer's reasoning for people. It may contain
	// tokens and, with a passthrough sanitizer, raw data, so it must not be
	// logged or stored in the API.
	Explanation string
	// Call describes how the proposal was produced; it is safe to log.
	Call CallInfo
}

// CallInfo describes one analyzer call for logs and experiments.
type CallInfo struct {
	// Analyzer names the implementation, for example "ollama".
	Analyzer string
	// Model is the model name with its tag, empty for non-LLM analyzers.
	Model string
	// PromptVersion identifies the prompt template, so results can be tied
	// to the prompt that produced them.
	PromptVersion string
	Duration      time.Duration
	PromptTokens  int
	OutputTokens  int
}

var (
	// ErrNoProposal means the analyzer found no fix. It is a valid outcome,
	// not a failure of the analyzer.
	ErrNoProposal = errors.New("analyzer: no proposal")
	// ErrInvalidResponse means the analyzer produced output that breaks the
	// response schema or the rules for a fix. A retry may succeed.
	ErrInvalidResponse = errors.New("analyzer: invalid response")
	// ErrUnavailable means the analyzer could not be reached or did not
	// answer in time.
	ErrUnavailable = errors.New("analyzer: unavailable")
)
