// Command fake-llm serves a minimal OpenAI-compatible chat completions API
// that answers every request with the same fix. It replaces a real model on
// the test bench, so the Incident state machine can be run end to end and
// e2e tests get a deterministic analyzer.
//
// It never logs prompt content: with a passthrough sanitizer the prompt
// carries raw data.
//
// Usage:
//
//	go run ./hack/fake-llm -image nginx:1.27
//	go run ./hack/fake-llm -action none
//	go run ./hack/fake-llm -fail-status 503
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"
)

// config defines what the fake model answers.
type config struct {
	// Action is "patch" or "none".
	Action string
	// Path and Value form the single replace operation of a patch.
	Path  string
	Value string
	// Delay simulates model latency.
	Delay time.Duration
	// FailStatus, when non-zero, is returned instead of an answer.
	FailStatus int
}

type chatMessage struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

type chatRequest struct {
	Model          string        `json:"model"`
	Messages       []chatMessage `json:"messages"`
	ResponseFormat struct {
		Type string `json:"type"`
	} `json:"response_format"`
}

type patchOp struct {
	Op    string `json:"op"`
	Path  string `json:"path"`
	Value string `json:"value"`
}

type answer struct {
	Action      string    `json:"action"`
	Explanation string    `json:"explanation"`
	Patch       []patchOp `json:"patch"`
}

type choice struct {
	Index        int         `json:"index"`
	Message      chatMessage `json:"message"`
	FinishReason string      `json:"finish_reason"`
}

type usage struct {
	PromptTokens     int `json:"prompt_tokens"`
	CompletionTokens int `json:"completion_tokens"`
	TotalTokens      int `json:"total_tokens"`
}

type chatResponse struct {
	ID      string   `json:"id"`
	Object  string   `json:"object"`
	Created int64    `json:"created"`
	Model   string   `json:"model"`
	Choices []choice `json:"choices"`
	Usage   usage    `json:"usage"`
}

// answerFor renders the configured answer as the model's message content.
func answerFor(cfg config) (string, error) {
	a := answer{Action: cfg.Action, Patch: []patchOp{}}
	if cfg.Action == "patch" {
		a.Explanation = "fake-llm: fixed answer"
		a.Patch = []patchOp{{Op: "replace", Path: cfg.Path, Value: cfg.Value}}
	} else {
		a.Explanation = "fake-llm: no fix"
	}
	b, err := json.Marshal(a)
	return string(b), err
}

func newHandler(cfg config, logger *log.Logger) http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("GET /v1/models", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{
			"object": "list",
			"data":   []map[string]string{{"id": "fake-llm", "object": "model"}},
		})
	})

	mux.HandleFunc("POST /v1/chat/completions", func(w http.ResponseWriter, r *http.Request) {
		var req chatRequest
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8<<20)).Decode(&req); err != nil {
			http.Error(w, "invalid request body", http.StatusBadRequest)
			return
		}
		promptBytes := 0
		for _, m := range req.Messages {
			promptBytes += len(m.Content)
		}
		logger.Printf("request: model=%q messages=%d promptBytes=%d responseFormat=%q",
			req.Model, len(req.Messages), promptBytes, req.ResponseFormat.Type)

		if cfg.Delay > 0 {
			select {
			case <-time.After(cfg.Delay):
			case <-r.Context().Done():
				return
			}
		}
		if cfg.FailStatus != 0 {
			http.Error(w, "fake-llm: configured failure", cfg.FailStatus)
			return
		}

		content, err := answerFor(cfg)
		if err != nil {
			http.Error(w, "render answer", http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusOK, chatResponse{
			ID:      "chatcmpl-fake",
			Object:  "chat.completion",
			Created: time.Now().Unix(),
			Model:   req.Model,
			Choices: []choice{{
				Message:      chatMessage{Role: "assistant", Content: content},
				FinishReason: "stop",
			}},
			// Rough token counts, about four bytes per token.
			Usage: usage{
				PromptTokens:     promptBytes / 4,
				CompletionTokens: len(content) / 4,
				TotalTokens:      (promptBytes + len(content)) / 4,
			},
		})
	})

	return mux
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func main() {
	var (
		addr string
		cfg  config
	)
	flag.StringVar(&addr, "addr", "127.0.0.1:11434", "listen address")
	flag.StringVar(&cfg.Action, "action", "patch", `answer action: "patch" or "none"`)
	flag.StringVar(&cfg.Path, "path", "/spec/template/spec/containers/0/image", "JSON Pointer of the replace operation")
	flag.StringVar(&cfg.Value, "image", "nginx:1.27", "value of the replace operation")
	flag.DurationVar(&cfg.Delay, "delay", 0, "simulated model latency")
	flag.IntVar(&cfg.FailStatus, "fail-status", 0, "HTTP status to return instead of an answer")
	flag.Parse()

	logger := log.New(os.Stderr, "fake-llm ", log.LstdFlags)
	if cfg.Action != "patch" && cfg.Action != "none" {
		logger.Fatalf("invalid -action %q", cfg.Action)
	}

	srv := &http.Server{
		Addr:              addr,
		Handler:           newHandler(cfg, logger),
		ReadHeaderTimeout: 5 * time.Second,
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdownCtx)
	}()

	logger.Printf("listening on %s, action=%s", addr, cfg.Action)
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		logger.Fatal(err)
	}
}
