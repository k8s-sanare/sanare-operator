package sanitizer

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

const testSessionID = "3f1c2a7e-9b4d-4c1a-8e2f-5a6b7c8d9e0f"

func validSanitizeRequest() SanitizeRequest {
	return SanitizeRequest{
		SessionID:     testSessionID,
		CreateSession: true,
		TTL:           10 * time.Minute,
		IncidentID:    "default/web-7k2xq",
		Fragments: []Fragment{
			{ID: "deployment", Kind: FragmentKindManifest, Content: []byte(`{"kind":"Deployment"}`)},
			{ID: "pod/0/container/0/log/previous", Kind: FragmentKindLog, Content: []byte("password=hunter2\xff")},
		},
	}
}

func TestValidateSanitizeRequest(t *testing.T) {
	tests := []struct {
		name    string
		mutate  func(*SanitizeRequest)
		wantErr bool
	}{
		{name: "valid", mutate: func(*SanitizeRequest) {}},
		{name: "ttl ignored without create_session", mutate: func(r *SanitizeRequest) { r.CreateSession, r.TTL = false, 0 }},
		{name: "session id not uuid", mutate: func(r *SanitizeRequest) { r.SessionID = "abc" }, wantErr: true},
		{name: "session id uppercase", mutate: func(r *SanitizeRequest) { r.SessionID = strings.ToUpper(testSessionID) }, wantErr: true},
		{name: "ttl too short", mutate: func(r *SanitizeRequest) { r.TTL = time.Millisecond }, wantErr: true},
		{name: "ttl too long", mutate: func(r *SanitizeRequest) { r.TTL = 2 * time.Hour }, wantErr: true},
		{name: "no fragments", mutate: func(r *SanitizeRequest) { r.Fragments = nil }, wantErr: true},
		{name: "too many fragments", mutate: func(r *SanitizeRequest) {
			r.Fragments = make([]Fragment, MaxFragments+1)
		}, wantErr: true},
		{name: "duplicate id", mutate: func(r *SanitizeRequest) { r.Fragments[1].ID = r.Fragments[0].ID }, wantErr: true},
		{name: "id with uppercase", mutate: func(r *SanitizeRequest) { r.Fragments[0].ID = "Deployment" }, wantErr: true},
		{name: "id too long", mutate: func(r *SanitizeRequest) { r.Fragments[0].ID = strings.Repeat("a", 129) }, wantErr: true},
		{name: "unspecified kind", mutate: func(r *SanitizeRequest) { r.Fragments[0].Kind = FragmentKindUnspecified }, wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := validSanitizeRequest()
			tt.mutate(&req)
			err := ValidateSanitizeRequest(req)
			if (err != nil) != tt.wantErr {
				t.Fatalf("ValidateSanitizeRequest() error = %v, wantErr %v", err, tt.wantErr)
			}
			if err != nil && !errors.Is(err, ErrInvalidArgument) {
				t.Errorf("error = %v, want ErrInvalidArgument", err)
			}
		})
	}
}

func TestValidateSanitizeResponse(t *testing.T) {
	req := validSanitizeRequest()
	valid := func() SanitizeResponse {
		return SanitizeResponse{
			Fragments: []SanitizedFragment{
				{ID: "deployment", Kind: FragmentKindManifest},
				{ID: "pod/0/container/0/log/previous", Kind: FragmentKindLog},
			},
			Tokens: []TokenInfo{{Token: "<SECRET_1>", Type: TokenTypeSecret}},
		}
	}

	tests := []struct {
		name    string
		mutate  func(*SanitizeResponse)
		wantErr bool
	}{
		{name: "valid", mutate: func(*SanitizeResponse) {}},
		{name: "fragment missing", mutate: func(r *SanitizeResponse) { r.Fragments = r.Fragments[:1] }, wantErr: true},
		{name: "fragments reordered", mutate: func(r *SanitizeResponse) {
			r.Fragments[0], r.Fragments[1] = r.Fragments[1], r.Fragments[0]
		}, wantErr: true},
		{name: "kind changed", mutate: func(r *SanitizeResponse) { r.Fragments[0].Kind = FragmentKindJSON }, wantErr: true},
		{name: "token without type", mutate: func(r *SanitizeResponse) { r.Tokens[0].Type = TokenTypeUnspecified }, wantErr: true},
		{name: "malformed token", mutate: func(r *SanitizeResponse) { r.Tokens[0].Token = "<secret_0>" }, wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			resp := valid()
			tt.mutate(&resp)
			err := ValidateSanitizeResponse(req, resp)
			if (err != nil) != tt.wantErr {
				t.Fatalf("ValidateSanitizeResponse() error = %v, wantErr %v", err, tt.wantErr)
			}
			if err != nil && !errors.Is(err, ErrInternal) {
				t.Errorf("error = %v, want ErrInternal", err)
			}
		})
	}
}

func TestValidateRestore(t *testing.T) {
	req := RestoreRequest{
		SessionID: testSessionID,
		Items:     []RestoreItem{{ID: "op/0/value", Text: []byte("<HOST_1>:5432")}},
	}
	if err := ValidateRestoreRequest(req); err != nil {
		t.Fatalf("ValidateRestoreRequest() error = %v", err)
	}

	dup := req
	dup.Items = append([]RestoreItem{}, req.Items[0], req.Items[0])
	if err := ValidateRestoreRequest(dup); !errors.Is(err, ErrInvalidArgument) {
		t.Errorf("duplicate items: error = %v, want ErrInvalidArgument", err)
	}

	tests := []struct {
		name    string
		resp    RestoreResponse
		wantErr bool
	}{
		{name: "restored", resp: RestoreResponse{Items: []RestoredItem{{ID: "op/0/value"}}}},
		{name: "unknown tokens only", resp: RestoreResponse{UnknownTokens: []string{"<HOST_9>"}}},
		{name: "both items and unknown tokens", resp: RestoreResponse{
			Items:         []RestoredItem{{ID: "op/0/value"}},
			UnknownTokens: []string{"<HOST_9>"},
		}, wantErr: true},
		{name: "wrong item id", resp: RestoreResponse{Items: []RestoredItem{{ID: "op/1/value"}}}, wantErr: true},
		{name: "items missing", resp: RestoreResponse{}, wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := ValidateRestoreResponse(req, tt.resp)
			if (err != nil) != tt.wantErr {
				t.Fatalf("ValidateRestoreResponse() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

func TestPassthrough(t *testing.T) {
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	p := &Passthrough{Now: func() time.Time { return now }}
	req := validSanitizeRequest()

	resp, err := p.Sanitize(context.Background(), req)
	if err != nil {
		t.Fatalf("Sanitize() error = %v", err)
	}
	if err := ValidateSanitizeResponse(req, resp); err != nil {
		t.Fatalf("response breaks the contract: %v", err)
	}
	for i, f := range resp.Fragments {
		if !bytes.Equal(f.Content, req.Fragments[i].Content) {
			t.Errorf("fragment %q content changed", f.ID)
		}
	}
	if !resp.ExpireTime.Equal(now.Add(req.TTL)) {
		t.Errorf("ExpireTime = %v, want %v", resp.ExpireTime, now.Add(req.TTL))
	}
	if resp.SanitizerVersion != PassthroughVersion {
		t.Errorf("SanitizerVersion = %q, want %q", resp.SanitizerVersion, PassthroughVersion)
	}

	bad := req
	bad.Fragments = nil
	if _, err := p.Sanitize(context.Background(), bad); !errors.Is(err, ErrInvalidArgument) {
		t.Errorf("invalid request: error = %v, want ErrInvalidArgument", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := p.Sanitize(ctx, req); !errors.Is(err, ErrUnavailable) || !errors.Is(err, context.Canceled) {
		t.Errorf("cancelled context: error = %v, want ErrUnavailable wrapping context.Canceled", err)
	}

	restored, err := p.Restore(context.Background(), RestoreRequest{
		SessionID: testSessionID,
		Items:     []RestoreItem{{ID: "op/0/value", Text: []byte("nginx:1.27")}},
	})
	if err != nil {
		t.Fatalf("Restore() error = %v", err)
	}
	if len(restored.Items) != 1 || string(restored.Items[0].Text) != "nginx:1.27" || restored.Items[0].Replacements != 0 {
		t.Errorf("Restore() = %+v, want the item unchanged", restored)
	}

	if _, err := p.EndSession(context.Background(), EndSessionRequest{SessionID: testSessionID}); err != nil {
		t.Errorf("EndSession() error = %v", err)
	}
}

func TestErrorClass(t *testing.T) {
	const secret = "password=hunter2"
	tests := []struct {
		name string
		err  error
		want error
	}{
		{name: "nil"},
		{name: "invalid argument", err: fmt.Errorf("%w: %s", ErrInvalidArgument, secret), want: ErrInvalidArgument},
		{name: "session not found", err: fmt.Errorf("%w: %s", ErrSessionNotFound, secret), want: ErrSessionNotFound},
		{name: "resource exhausted", err: fmt.Errorf("%w: %s", ErrResourceExhausted, secret), want: ErrResourceExhausted},
		{name: "unavailable", err: fmt.Errorf("%w: %s", ErrUnavailable, secret), want: ErrUnavailable},
		{name: "internal", err: fmt.Errorf("%w: %s", ErrInternal, secret), want: ErrInternal},
		{name: "deadline", err: fmt.Errorf("%s: %w", secret, context.DeadlineExceeded), want: ErrUnavailable},
		{name: "canceled", err: fmt.Errorf("%s: %w", secret, context.Canceled), want: ErrUnavailable},
		{name: "unknown", err: errors.New(secret), want: ErrInternal},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Identity, not errors.Is: a wrapped error would keep the text.
			if got := ErrorClass(tt.err); !errors.Is(got, tt.want) {
				t.Errorf("ErrorClass() = %v, want %v", got, tt.want)
			}
		})
	}
}
