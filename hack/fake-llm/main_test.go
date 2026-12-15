package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/k8s-sanare/sanare-operator/internal/analyzer"
	"github.com/k8s-sanare/sanare-operator/internal/analyzer/openai"
	"github.com/k8s-sanare/sanare-operator/internal/sanitizer"
)

const testImagePath = "/spec/template/spec/containers/0/image"

func defaultConfig() config {
	return config{Action: "patch", Path: testImagePath, Value: "nginx:1.27"}
}

func newTestServer(t *testing.T, cfg config) (*httptest.Server, *bytes.Buffer) {
	t.Helper()
	var logs bytes.Buffer
	srv := httptest.NewServer(newHandler(cfg, log.New(&logs, "", 0)))
	t.Cleanup(srv.Close)
	return srv, &logs
}

func TestChatCompletions(t *testing.T) {
	srv, logs := newTestServer(t, defaultConfig())

	body := `{"model":"m","messages":[{"role":"user","content":"password=hunter2"}],"response_format":{"type":"json_schema"}}`
	resp, err := http.Post(srv.URL+"/v1/chat/completions", "application/json", strings.NewReader(body))
	if err != nil {
		t.Fatalf("POST error = %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}

	var got chatResponse
	if err := json.NewDecoder(resp.Body).Decode(&got); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if len(got.Choices) != 1 || got.Choices[0].FinishReason != "stop" || got.Model != "m" {
		t.Fatalf("response = %+v", got)
	}

	var a answer
	if err := json.Unmarshal([]byte(got.Choices[0].Message.Content), &a); err != nil {
		t.Fatalf("content is not an answer: %v", err)
	}
	want := patchOp{Op: "replace", Path: testImagePath, Value: "nginx:1.27"}
	if a.Action != "patch" || len(a.Patch) != 1 || a.Patch[0] != want {
		t.Errorf("answer = %+v, want one %+v", a, want)
	}
	if strings.Contains(logs.String(), "hunter2") {
		t.Errorf("prompt content leaked into logs: %s", logs.String())
	}
}

func TestChatCompletionsFailures(t *testing.T) {
	tests := []struct {
		name       string
		cfg        config
		method     string
		path       string
		body       string
		wantStatus int
	}{
		{
			name:       "configured failure",
			cfg:        config{Action: "patch", FailStatus: http.StatusServiceUnavailable},
			method:     http.MethodPost,
			path:       "/v1/chat/completions",
			body:       `{"model":"m","messages":[]}`,
			wantStatus: http.StatusServiceUnavailable,
		},
		{
			name:       "broken body",
			cfg:        defaultConfig(),
			method:     http.MethodPost,
			path:       "/v1/chat/completions",
			body:       `{`,
			wantStatus: http.StatusBadRequest,
		},
		{
			name:       "wrong method",
			cfg:        defaultConfig(),
			method:     http.MethodGet,
			path:       "/v1/chat/completions",
			wantStatus: http.StatusMethodNotAllowed,
		},
		{
			name:       "models",
			cfg:        defaultConfig(),
			method:     http.MethodGet,
			path:       "/v1/models",
			wantStatus: http.StatusOK,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv, _ := newTestServer(t, tt.cfg)
			req, err := http.NewRequest(tt.method, srv.URL+tt.path, strings.NewReader(tt.body))
			if err != nil {
				t.Fatal(err)
			}
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatalf("request error = %v", err)
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode != tt.wantStatus {
				t.Errorf("status = %d, want %d", resp.StatusCode, tt.wantStatus)
			}
		})
	}
}

// The operator's analyzer must accept what fake-llm returns: this keeps the
// fake and the real client in sync.
func TestAnalyzerAgainstFakeLLM(t *testing.T) {
	manifest := `{"apiVersion":"apps/v1","kind":"Deployment","spec":{"template":{"spec":{"containers":[{"name":"app","image":"nginx:no-such-tag"}]}}}}`
	in := analyzer.Input{
		Reason:       "ImagePullBackOff",
		AllowedPaths: []string{testImagePath},
		Fragments: []sanitizer.SanitizedFragment{
			{ID: "deployment", Kind: sanitizer.FragmentKindManifest, Content: []byte(manifest)},
		},
	}

	tests := []struct {
		name    string
		cfg     config
		wantErr error
	}{
		{name: "patch", cfg: defaultConfig()},
		{name: "no fix", cfg: config{Action: "none"}, wantErr: analyzer.ErrNoProposal},
		{name: "path outside allowedPaths", cfg: config{Action: "patch", Path: "/spec/template/spec/containers/0/name", Value: "x"},
			wantErr: analyzer.ErrInvalidResponse},
		{name: "unavailable", cfg: config{Action: "patch", FailStatus: http.StatusServiceUnavailable}, wantErr: analyzer.ErrUnavailable},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv, _ := newTestServer(t, tt.cfg)
			a, err := openai.New(openai.Config{BaseURL: srv.URL + "/v1", Model: "fake-llm"})
			if err != nil {
				t.Fatalf("openai.New() error = %v", err)
			}

			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			p, err := a.Analyze(ctx, in)

			if tt.wantErr != nil {
				if !errors.Is(err, tt.wantErr) {
					t.Fatalf("Analyze() error = %v, want %v", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("Analyze() error = %v", err)
			}
			want := analyzer.PatchOp{Op: analyzer.OpReplace, Path: testImagePath, Value: "nginx:1.27"}
			if len(p.Patch) != 1 || p.Patch[0] != want {
				t.Errorf("Patch = %+v, want [%+v]", p.Patch, want)
			}
			if p.Call.PromptTokens == 0 {
				t.Errorf("PromptTokens = 0, want an estimate")
			}
		})
	}
}

func TestDelayRespectsCancellation(t *testing.T) {
	cfg := defaultConfig()
	cfg.Delay = time.Minute
	srv, _ := newTestServer(t, cfg)
	a, err := openai.New(openai.Config{BaseURL: srv.URL + "/v1", Model: "fake-llm"})
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err = a.Analyze(ctx, analyzer.Input{})
	if !errors.Is(err, analyzer.ErrUnavailable) {
		t.Errorf("error = %v, want ErrUnavailable", err)
	}
	if time.Since(start) > 5*time.Second {
		t.Errorf("Analyze took %v, the delay must stop on cancellation", time.Since(start))
	}
}
