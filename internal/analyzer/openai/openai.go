// Package openai implements analyzer.Analyzer over an OpenAI-compatible chat
// completions API with structured output. The same client works with Ollama,
// vLLM and hosted providers; only the base URL, the model and the key differ.
package openai

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/k8s-sanare/sanare-operator/internal/analyzer"
)

// AnalyzerName is reported in analyzer.CallInfo.
const AnalyzerName = "openai-compatible"

const (
	defaultMaxContextBytes = 24 << 10
	maxResponseBytes       = 1 << 20
)

// Config configures the client.
type Config struct {
	// BaseURL is the API root, for example "http://localhost:11434/v1".
	BaseURL string
	// Model is the model name with its tag.
	Model string
	// APIKey is sent as a bearer token when set. Ollama needs none.
	APIKey string
	// Seed makes sampling repeatable where the backend supports it.
	Seed int
	// MaxContextBytes limits fragment content in the prompt; zero means 24 KiB.
	// The model's context window must fit it with the rest of the prompt.
	MaxContextBytes int
	// HTTPClient is used for requests; nil means a client without a timeout,
	// so the caller's context bounds every call.
	HTTPClient *http.Client
}

// Analyzer asks an LLM for a fix.
type Analyzer struct {
	cfg  Config
	http *http.Client
}

// New checks the configuration and returns an Analyzer.
func New(cfg Config) (*Analyzer, error) {
	if cfg.BaseURL == "" {
		return nil, errors.New("openai: base URL is required")
	}
	if cfg.Model == "" {
		return nil, errors.New("openai: model is required")
	}
	if cfg.MaxContextBytes == 0 {
		cfg.MaxContextBytes = defaultMaxContextBytes
	}
	httpClient := cfg.HTTPClient
	if httpClient == nil {
		httpClient = &http.Client{}
	}
	return &Analyzer{cfg: cfg, http: httpClient}, nil
}

type chatMessage struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

type jsonSchemaFormat struct {
	Name   string          `json:"name"`
	Strict bool            `json:"strict"`
	Schema json.RawMessage `json:"schema"`
}

type responseFormat struct {
	Type       string           `json:"type"`
	JSONSchema jsonSchemaFormat `json:"json_schema"`
}

type chatRequest struct {
	Model          string         `json:"model"`
	Messages       []chatMessage  `json:"messages"`
	Temperature    float64        `json:"temperature"`
	Seed           int            `json:"seed"`
	ResponseFormat responseFormat `json:"response_format"`
}

type Choices struct {
	Message      chatMessage `json:"message"`
	FinishReason string      `json:"finish_reason"`
}

type Usage struct {
	PromptTokens     int `json:"prompt_tokens"`
	CompletionTokens int `json:"completion_tokens"`
}

type chatResponse struct {
	Choices []Choices `json:"choices"`
	Usage   Usage     `json:"usage"`
}

// modelAnswer is the structured output defined by responseSchema.
type modelAnswer struct {
	Action      string             `json:"action"`
	Explanation string             `json:"explanation"`
	Patch       []analyzer.PatchOp `json:"patch"`
}

// Analyze asks the model for a fix and validates the answer.
func (a *Analyzer) Analyze(ctx context.Context, in analyzer.Input) (analyzer.Proposal, error) {
	req := chatRequest{
		Model: a.cfg.Model,
		Messages: []chatMessage{
			{Role: "system", Content: systemPrompt},
			{Role: "user", Content: buildUserPrompt(in, a.cfg.MaxContextBytes)},
		},
		Temperature: 0,
		Seed:        a.cfg.Seed,
		ResponseFormat: responseFormat{
			Type: "json_schema",
			JSONSchema: jsonSchemaFormat{
				Name:   "remediation",
				Strict: true,
				Schema: json.RawMessage(responseSchema),
			},
		},
	}

	start := time.Now()
	resp, err := a.complete(ctx, req)
	call := analyzer.CallInfo{
		Analyzer:      AnalyzerName,
		Model:         a.cfg.Model,
		PromptVersion: PromptVersion,
		Duration:      time.Since(start),
		PromptTokens:  resp.Usage.PromptTokens,
		OutputTokens:  resp.Usage.CompletionTokens,
	}
	if err != nil {
		return analyzer.Proposal{Call: call}, err
	}

	answer, err := decodeAnswer(resp)
	if err != nil {
		return analyzer.Proposal{Call: call}, err
	}
	if answer.Action == "none" {
		return analyzer.Proposal{Call: call}, analyzer.ErrNoProposal
	}

	proposal := analyzer.Proposal{
		Patch:       answer.Patch,
		Explanation: answer.Explanation,
		Call:        call,
	}
	if err := analyzer.ValidateProposal(in, proposal); err != nil {
		return analyzer.Proposal{Call: call}, err
	}
	return proposal, nil
}

// complete performs one chat completion call. Transport failures, timeouts,
// rate limiting and server errors are ErrUnavailable; other HTTP errors mean
// the request or the configuration is wrong and are returned as is. Response
// bodies of errors are not included: a server may echo the prompt.
func (a *Analyzer) complete(ctx context.Context, req chatRequest) (chatResponse, error) {
	body, err := json.Marshal(req)
	if err != nil {
		return chatResponse{}, fmt.Errorf("openai: encode request: %w", err)
	}
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost,
		strings.TrimSuffix(a.cfg.BaseURL, "/")+"/chat/completions", bytes.NewReader(body))
	if err != nil {
		return chatResponse{}, fmt.Errorf("openai: build request: %w", err)
	}
	httpReq.Header.Set("Content-Type", "application/json")
	if a.cfg.APIKey != "" {
		httpReq.Header.Set("Authorization", "Bearer "+a.cfg.APIKey)
	}

	httpResp, err := a.http.Do(httpReq)
	if err != nil {
		return chatResponse{}, fmt.Errorf("%w: %w", analyzer.ErrUnavailable, err)
	}
	defer func() { _ = httpResp.Body.Close() }()

	switch {
	case httpResp.StatusCode == http.StatusTooManyRequests || httpResp.StatusCode >= 500:
		return chatResponse{}, fmt.Errorf("%w: http status %d", analyzer.ErrUnavailable, httpResp.StatusCode)
	case httpResp.StatusCode != http.StatusOK:
		return chatResponse{}, fmt.Errorf("openai: http status %d", httpResp.StatusCode)
	}

	raw, err := io.ReadAll(io.LimitReader(httpResp.Body, maxResponseBytes+1))
	if err != nil {
		return chatResponse{}, fmt.Errorf("%w: read response: %w", analyzer.ErrUnavailable, err)
	}
	if len(raw) > maxResponseBytes {
		return chatResponse{}, fmt.Errorf("%w: response exceeds %d bytes", analyzer.ErrInvalidResponse, maxResponseBytes)
	}

	var resp chatResponse
	if err := json.Unmarshal(raw, &resp); err != nil {
		return chatResponse{}, fmt.Errorf("%w: decode response envelope", analyzer.ErrInvalidResponse)
	}
	return resp, nil
}

func decodeAnswer(resp chatResponse) (modelAnswer, error) {
	if len(resp.Choices) == 0 {
		return modelAnswer{}, fmt.Errorf("%w: no choices", analyzer.ErrInvalidResponse)
	}
	choice := resp.Choices[0]
	if choice.FinishReason == "length" {
		return modelAnswer{}, fmt.Errorf("%w: answer truncated by the token limit", analyzer.ErrInvalidResponse)
	}

	dec := json.NewDecoder(strings.NewReader(choice.Message.Content))
	dec.DisallowUnknownFields()
	var answer modelAnswer
	if err := dec.Decode(&answer); err != nil {
		return modelAnswer{}, fmt.Errorf("%w: answer does not match the schema", analyzer.ErrInvalidResponse)
	}
	switch answer.Action {
	case "none":
		return answer, nil
	case "patch":
		if len(answer.Patch) == 0 {
			return modelAnswer{}, fmt.Errorf("%w: action patch without operations", analyzer.ErrInvalidResponse)
		}
		return answer, nil
	default:
		return modelAnswer{}, fmt.Errorf("%w: unknown action", analyzer.ErrInvalidResponse)
	}
}
