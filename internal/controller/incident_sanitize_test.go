package controller

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/tools/events"
	clocktesting "k8s.io/utils/clock/testing"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/log/zap"

	remediationv1alpha1 "github.com/k8s-sanare/sanare-operator/api/v1alpha1"
	"github.com/k8s-sanare/sanare-operator/internal/sanitizer"
)

// testLeak stands for collected data that a sanitizer quotes in its answer.
const testLeak = "hunter2"

// leakySanitizer answers Sanitize as defined by the test, without the
// guarantees of the contract.
type leakySanitizer struct {
	sanitizer.Passthrough
	sanitize func(sanitizer.SanitizeRequest) (sanitizer.SanitizeResponse, error)
}

func (s *leakySanitizer) Sanitize(_ context.Context, req sanitizer.SanitizeRequest) (sanitizer.SanitizeResponse, error) {
	return s.sanitize(req)
}

func sanitizeError(err error) func(sanitizer.SanitizeRequest) (sanitizer.SanitizeResponse, error) {
	return func(sanitizer.SanitizeRequest) (sanitizer.SanitizeResponse, error) {
		return sanitizer.SanitizeResponse{}, err
	}
}

// malformedToken returns a response whose token is a raw value.
func malformedToken(req sanitizer.SanitizeRequest) (sanitizer.SanitizeResponse, error) {
	resp := sanitizer.SanitizeResponse{
		Tokens: []sanitizer.TokenInfo{{Token: testLeak, Type: sanitizer.TokenTypeHost}},
	}
	for _, f := range req.Fragments {
		resp.Fragments = append(resp.Fragments, sanitizer.SanitizedFragment(f))
	}
	return resp, nil
}

func newSanitizeIncident() *remediationv1alpha1.Incident {
	inc := newTestIncident(remediationv1alpha1.PhaseSanitizing)
	entered := metav1.NewMicroTime(t0)
	inc.Status.Attempt = testInitialAttempt
	inc.Status.SessionID = testSessionID
	inc.Status.PhaseTransitionTime = &entered
	return inc
}

func newSanitizeContext() IncidentContext {
	return IncidentContext{
		UID:     testIncidentUID,
		Attempt: testInitialAttempt,
		Raw: []sanitizer.Fragment{
			{ID: "deployment", Kind: sanitizer.FragmentKindManifest, Content: []byte(`{"value":"` + testLeak + `"}`)},
		},
	}
}

// sanitizeErrorCase describes one Reconcile in Sanitizing with a failing
// sanitizer.
type sanitizeErrorCase struct {
	name         string
	sanitize     func(sanitizer.SanitizeRequest) (sanitizer.SanitizeResponse, error)
	sinceEntered time.Duration

	wantPhase   remediationv1alpha1.IncidentPhase
	wantReason  string
	wantRequeue time.Duration
	// wantLogged is the class of the error expected in the operator log.
	wantLogged error
}

func TestIncidentReconcile_SanitizingHidesErrorText(t *testing.T) {
	tests := []sanitizeErrorCase{
		{
			name:       "request rejected",
			sanitize:   sanitizeError(fmt.Errorf("%w: bad value %s", sanitizer.ErrInvalidArgument, testLeak)),
			wantPhase:  remediationv1alpha1.PhaseFailed,
			wantReason: ReasonSanitizerRejected,
			wantLogged: sanitizer.ErrInvalidArgument,
		},
		{
			name:        "unavailable within deadline",
			sanitize:    sanitizeError(fmt.Errorf("%w: %s", sanitizer.ErrUnavailable, testLeak)),
			wantPhase:   remediationv1alpha1.PhaseSanitizing,
			wantRequeue: sanitizeRetryInterval,
			wantLogged:  sanitizer.ErrUnavailable,
		},
		{
			name:         "unavailable past deadline",
			sanitize:     sanitizeError(fmt.Errorf("%w: %s", sanitizer.ErrUnavailable, testLeak)),
			sinceEntered: sanitizeDeadline,
			wantPhase:    remediationv1alpha1.PhaseFailed,
			wantReason:   ReasonSanitizerUnavailable,
			wantLogged:   sanitizer.ErrUnavailable,
		},
		{
			name:         "error outside the contract",
			sanitize:     sanitizeError(errors.New("panic at " + testLeak)),
			sinceEntered: sanitizeDeadline,
			wantPhase:    remediationv1alpha1.PhaseFailed,
			wantReason:   ReasonSanitizerUnavailable,
			wantLogged:   sanitizer.ErrInternal,
		},
		{
			name:         "raw value in place of a token",
			sanitize:     malformedToken,
			sinceEntered: sanitizeDeadline,
			wantPhase:    remediationv1alpha1.PhaseFailed,
			wantReason:   ReasonSanitizerUnavailable,
			wantLogged:   sanitizer.ErrInternal,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			runSanitizeErrorCase(t, tt)
		})
	}
}

func runSanitizeErrorCase(t *testing.T, tt sanitizeErrorCase) {
	t.Helper()

	r := newTestIncidentReconciler(t, interceptor.Funcs{},
		newSanitizeIncident(), newTestPolicy(remediationv1alpha1.ModeAuto))
	recorder := events.NewFakeRecorder(testEventBuffer)
	r.Sanitizer = &leakySanitizer{sanitize: tt.sanitize}
	r.Recorder = recorder
	r.Clock = clocktesting.NewFakePassiveClock(t0.Add(tt.sinceEntered))
	r.Contexts.Put(testIncidentKey, newSanitizeContext())

	var logs bytes.Buffer
	ctx := logf.IntoContext(context.Background(), zap.New(zap.WriteTo(&logs), zap.UseDevMode(true)))
	res, err := r.Reconcile(ctx, ctrl.Request{NamespacedName: testIncidentKey})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if res.RequeueAfter != tt.wantRequeue {
		t.Errorf("requeueAfter = %v, want %v", res.RequeueAfter, tt.wantRequeue)
	}

	after := getIncident(t, r)
	if after.Status.Phase != tt.wantPhase {
		t.Errorf("phase = %q, want %q", after.Status.Phase, tt.wantPhase)
	}
	if got := failedReason(after); got != tt.wantReason {
		t.Errorf("Failed condition reason = %q, want %q", got, tt.wantReason)
	}

	status, err := json.Marshal(after.Status)
	if err != nil {
		t.Fatalf("encode status: %v", err)
	}
	if strings.Contains(string(status), testLeak) {
		t.Errorf("status quotes the sanitizer: %s", status)
	}
	for len(recorder.Events) > 0 {
		if event := <-recorder.Events; strings.Contains(event, testLeak) {
			t.Errorf("event quotes the sanitizer: %q", event)
		}
	}
	if strings.Contains(logs.String(), testLeak) {
		t.Errorf("log quotes the sanitizer: %s", logs.String())
	}
	if !strings.Contains(logs.String(), tt.wantLogged.Error()) {
		t.Errorf("log = %s, want the error class %q", logs.String(), tt.wantLogged)
	}
}
