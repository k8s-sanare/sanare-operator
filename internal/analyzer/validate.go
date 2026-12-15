package analyzer

import (
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/k8s-sanare/sanare-operator/internal/sanitizer"
)

// MaxPatchOps limits the size of a proposed fix.
const MaxPatchOps = 5

// templatePrefix bounds every fix to the pod template of the Deployment,
// independently of the policy.
const templatePrefix = "/spec/template/"

// errNoManifest means the input has no Deployment manifest to check a fix
// against. It is a defect of the input, not of the analyzer's response.
var errNoManifest = errors.New("analyzer: no deployment manifest in input")

// ValidateProposal checks a proposal against the input it was produced from.
// The analyzer is untrusted, so every rule is checked here, whatever the
// implementation promises. Error messages name operations by index and never
// quote paths or values: those come from the analyzer and may carry data.
//
// Paths are checked against the original manifest, not against the result
// of earlier operations of the same patch.
func ValidateProposal(in Input, p Proposal) error {
	if len(p.Patch) == 0 {
		return fmt.Errorf("%w: empty patch", ErrInvalidResponse)
	}
	if len(p.Patch) > MaxPatchOps {
		return fmt.Errorf("%w: %d operations, at most %d allowed", ErrInvalidResponse, len(p.Patch), MaxPatchOps)
	}

	manifest, err := deploymentManifest(in.Fragments)
	if err != nil {
		return err
	}

	known := make(map[string]struct{}, len(in.Tokens))
	for _, tok := range in.Tokens {
		known[tok.Token] = struct{}{}
	}

	for i, op := range p.Patch {
		if err := validateOp(op, in.AllowedPaths, known, manifest); err != nil {
			return fmt.Errorf("%w: operation %d: %w", ErrInvalidResponse, i, err)
		}
	}
	return nil
}

func validateOp(op PatchOp, allowedPaths []string, known map[string]struct{}, manifest any) error {
	if op.Op != OpReplace && op.Op != OpAdd {
		return errors.New("operation type is not allowed")
	}
	segments, err := parsePointer(op.Path)
	if err != nil {
		return err
	}
	if !strings.HasPrefix(op.Path, templatePrefix) {
		return errors.New("path is outside /spec/template")
	}
	if len(sanitizer.FindTokens(op.Path)) > 0 {
		return errors.New("path contains a token")
	}
	if !pathAllowed(op.Path, allowedPaths) {
		return errors.New("path is outside allowedPaths")
	}
	for _, tok := range sanitizer.FindTokens(op.Value) {
		if _, ok := known[tok]; !ok {
			return errors.New("value contains an unknown token")
		}
	}

	switch op.Op {
	case OpReplace:
		if _, ok := resolve(manifest, segments); !ok {
			return errors.New("path does not exist in the manifest")
		}
	case OpAdd:
		if !canAdd(manifest, segments) {
			return errors.New("parent of the path does not exist in the manifest")
		}
	}
	return nil
}

// pathAllowed reports whether path equals one of the prefixes or lies under
// it. Matching is by whole segments: /spec/template/spec/containers/1 is not
// under /spec/template/spec/containers/10.
func pathAllowed(path string, prefixes []string) bool {
	for _, prefix := range prefixes {
		prefix = strings.TrimSuffix(prefix, "/")
		if path == prefix || strings.HasPrefix(path, prefix+"/") {
			return true
		}
	}
	return false
}

// parsePointer splits a JSON Pointer (RFC 6901) into unescaped segments.
func parsePointer(path string) ([]string, error) {
	if !strings.HasPrefix(path, "/") {
		return nil, errors.New("path is not a JSON Pointer")
	}
	raw := strings.Split(path[1:], "/")
	segments := make([]string, len(raw))
	for i, s := range raw {
		if strings.Contains(strings.NewReplacer("~0", "", "~1", "").Replace(s), "~") {
			return nil, errors.New("path has an invalid escape sequence")
		}
		segments[i] = strings.NewReplacer("~1", "/", "~0", "~").Replace(s)
	}
	return segments, nil
}

// resolve follows segments through a decoded JSON document.
func resolve(doc any, segments []string) (any, bool) {
	cur := doc
	for _, seg := range segments {
		switch node := cur.(type) {
		case map[string]any:
			next, ok := node[seg]
			if !ok {
				return nil, false
			}
			cur = next
		case []any:
			i, ok := arrayIndex(seg, len(node))
			if !ok || i == len(node) {
				return nil, false
			}
			cur = node[i]
		default:
			return nil, false
		}
	}
	return cur, true
}

// canAdd reports whether an add operation at segments has an existing
// parent: an object, or an array with an index up to its length or "-".
func canAdd(doc any, segments []string) bool {
	if len(segments) == 0 {
		return false
	}
	parent, ok := resolve(doc, segments[:len(segments)-1])
	if !ok {
		return false
	}
	last := segments[len(segments)-1]
	switch node := parent.(type) {
	case map[string]any:
		return true
	case []any:
		if last == "-" {
			return true
		}
		_, ok := arrayIndex(last, len(node))
		return ok
	default:
		return false
	}
}

// arrayIndex parses an array index of RFC 6901: decimal without leading
// zeros, at most n.
func arrayIndex(seg string, n int) (int, bool) {
	if seg == "" || (len(seg) > 1 && seg[0] == '0') {
		return 0, false
	}
	i, err := strconv.Atoi(seg)
	if err != nil || i < 0 || i > n {
		return 0, false
	}
	return i, true
}

func deploymentManifest(fragments []sanitizer.SanitizedFragment) (any, error) {
	for _, f := range fragments {
		if f.Kind != sanitizer.FragmentKindManifest {
			continue
		}
		var doc any
		if err := json.Unmarshal(f.Content, &doc); err != nil {
			return nil, fmt.Errorf("decode deployment manifest: %w", err)
		}
		return doc, nil
	}
	return nil, errNoManifest
}
