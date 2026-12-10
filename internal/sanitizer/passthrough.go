package sanitizer

import (
	"context"
	"fmt"
	"time"
)

// Passthrough is a Client that returns data unchanged. It validates requests
// as the real sanitizer would, so contract violations show up before LogVeil
// is connected, but it keeps no sessions and finds no tokens.
//
// It must never be used where real secrets can reach the analyzer.
type Passthrough struct {
	// Now returns the current time; nil means time.Now.
	Now func() time.Time
}

var _ Client = (*Passthrough)(nil)

// PassthroughVersion is reported as SanitizerVersion, so that results produced without
// sanitization can be told apart in experiments.
const PassthroughVersion = "passthrough"

// Sanitize returns the fragments unchanged.
func (p *Passthrough) Sanitize(ctx context.Context, req SanitizeRequest) (SanitizeResponse, error) {
	if err := contextErr(ctx); err != nil {
		return SanitizeResponse{}, err
	}
	if err := ValidateSanitizeRequest(req); err != nil {
		return SanitizeResponse{}, err
	}

	fragments := make([]SanitizedFragment, len(req.Fragments))
	for i, f := range req.Fragments {
		fragments[i] = SanitizedFragment{ID: f.ID, Kind: f.Kind, Content: f.Content}
	}
	return SanitizeResponse{
		Fragments:        fragments,
		ExpireTime:       p.now().Add(req.TTL),
		SanitizerVersion: PassthroughVersion,
	}, nil
}

// Restore returns the items unchanged, with no replacements.
func (p *Passthrough) Restore(ctx context.Context, req RestoreRequest) (RestoreResponse, error) {
	if err := contextErr(ctx); err != nil {
		return RestoreResponse{}, err
	}
	if err := ValidateRestoreRequest(req); err != nil {
		return RestoreResponse{}, err
	}

	items := make([]RestoredItem, len(req.Items))
	for i, item := range req.Items {
		items[i] = RestoredItem{ID: item.ID, Text: item.Text}
	}
	return RestoreResponse{Items: items}, nil
}

// EndSession does nothing: Passthrough keeps no sessions.
func (p *Passthrough) EndSession(ctx context.Context, _ EndSessionRequest) (EndSessionResponse, error) {
	if err := contextErr(ctx); err != nil {
		return EndSessionResponse{}, err
	}
	return EndSessionResponse{}, nil
}

func (p *Passthrough) now() time.Time {
	if p.Now == nil {
		return time.Now()
	}
	return p.Now()
}

// contextErr maps a cancelled or expired context to ErrUnavailable, as the
// gRPC client maps DEADLINE_EXCEEDED.
func contextErr(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("%w: %w", ErrUnavailable, err)
	}
	return nil
}
