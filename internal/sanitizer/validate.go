package sanitizer

import (
	"fmt"
	"regexp"
	"time"
)

// Limits of the contract.
const (
	MaxFragments    = 64
	MaxRestoreItems = 256
	MinTTL          = time.Second
	MaxTTL          = time.Hour
)

var (
	idPattern        = regexp.MustCompile(`^[a-z0-9._/-]{1,128}$`)
	tokenPattern     = regexp.MustCompile(`^<[A-Z]+_[1-9][0-9]*>$`)
	sessionIDPattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
)

// ValidateID reports whether id is a valid fragment or restore item ID.
func ValidateID(id string) error {
	if !idPattern.MatchString(id) {
		return fmt.Errorf("%w: id %q must be 1-128 bytes of [a-z0-9._/-]", ErrInvalidArgument, id)
	}
	return nil
}

// ValidateSanitizeRequest checks a request against the contract.
func ValidateSanitizeRequest(req SanitizeRequest) error {
	if err := validateSessionID(req.SessionID); err != nil {
		return err
	}
	if req.CreateSession && (req.TTL < MinTTL || req.TTL > MaxTTL) {
		return fmt.Errorf("%w: ttl %s is out of [%s, %s]", ErrInvalidArgument, req.TTL, MinTTL, MaxTTL)
	}
	if n := len(req.Fragments); n < 1 || n > MaxFragments {
		return fmt.Errorf("%w: %d fragments, want 1-%d", ErrInvalidArgument, n, MaxFragments)
	}
	seen := make(map[string]struct{}, len(req.Fragments))
	for _, f := range req.Fragments {
		if err := ValidateID(f.ID); err != nil {
			return err
		}
		if _, dup := seen[f.ID]; dup {
			return fmt.Errorf("%w: duplicate fragment id %q", ErrInvalidArgument, f.ID)
		}
		seen[f.ID] = struct{}{}
		if f.Kind == FragmentKindUnspecified {
			return fmt.Errorf("%w: fragment %q has no kind", ErrInvalidArgument, f.ID)
		}
	}
	return nil
}

// ValidateSanitizeResponse checks that a response matches its request.
// The sanitizer is outside the operator's trust boundary, so a response that
// breaks the contract is treated as a sanitizer failure and is not used.
func ValidateSanitizeResponse(req SanitizeRequest, resp SanitizeResponse) error {
	if len(resp.Fragments) != len(req.Fragments) {
		return fmt.Errorf("%w: %d fragments in response, %d in request", ErrInternal, len(resp.Fragments), len(req.Fragments))
	}
	for i, f := range resp.Fragments {
		want := req.Fragments[i]
		if f.ID != want.ID || f.Kind != want.Kind {
			return fmt.Errorf("%w: fragment %d is %s/%q, want %s/%q", ErrInternal, i, f.Kind, f.ID, want.Kind, want.ID)
		}
	}
	for _, tok := range resp.Tokens {
		if tok.Type == TokenTypeUnspecified {
			return fmt.Errorf("%w: token %q has no type", ErrInternal, tok.Token)
		}
		if !tokenPattern.MatchString(tok.Token) {
			return fmt.Errorf("%w: malformed token %q", ErrInternal, tok.Token)
		}
	}
	return nil
}

// ValidateRestoreRequest checks a request against the contract.
func ValidateRestoreRequest(req RestoreRequest) error {
	if err := validateSessionID(req.SessionID); err != nil {
		return err
	}
	if n := len(req.Items); n < 1 || n > MaxRestoreItems {
		return fmt.Errorf("%w: %d items, want 1-%d", ErrInvalidArgument, n, MaxRestoreItems)
	}
	seen := make(map[string]struct{}, len(req.Items))
	for _, item := range req.Items {
		if err := ValidateID(item.ID); err != nil {
			return err
		}
		if _, dup := seen[item.ID]; dup {
			return fmt.Errorf("%w: duplicate item id %q", ErrInvalidArgument, item.ID)
		}
		seen[item.ID] = struct{}{}
	}
	return nil
}

// ValidateRestoreResponse checks that a response matches its request: either
// unknown tokens and no items, or the same items in the same order.
func ValidateRestoreResponse(req RestoreRequest, resp RestoreResponse) error {
	if len(resp.UnknownTokens) > 0 {
		if len(resp.Items) > 0 {
			return fmt.Errorf("%w: both items and unknown tokens in response", ErrInternal)
		}
		return nil
	}
	if len(resp.Items) != len(req.Items) {
		return fmt.Errorf("%w: %d items in response, %d in request", ErrInternal, len(resp.Items), len(req.Items))
	}
	for i, item := range resp.Items {
		if item.ID != req.Items[i].ID {
			return fmt.Errorf("%w: item %d is %q, want %q", ErrInternal, i, item.ID, req.Items[i].ID)
		}
	}
	return nil
}

func validateSessionID(id string) error {
	if !sessionIDPattern.MatchString(id) {
		return fmt.Errorf("%w: session id %q is not a canonical UUID v4", ErrInvalidArgument, id)
	}
	return nil
}

// tokenSearchPattern finds tokens inside arbitrary text.
var tokenSearchPattern = regexp.MustCompile(`<[A-Z]+_[1-9][0-9]*>`)

// FindTokens returns the token-like substrings of s in order of appearance.
func FindTokens(s string) []string {
	return tokenSearchPattern.FindAllString(s, -1)
}
