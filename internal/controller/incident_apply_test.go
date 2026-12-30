package controller

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/util/validation/field"
	"k8s.io/client-go/tools/events"
	clocktesting "k8s.io/utils/clock/testing"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	remediationv1alpha1 "github.com/k8s-sanare/sanare-operator/api/v1alpha1"
	"github.com/k8s-sanare/sanare-operator/internal/analyzer"
	"github.com/k8s-sanare/sanare-operator/internal/sanitizer"
)

const (
	testSessionID        = "6f1c0d0e-3c3a-4b7e-9f2d-1a2b3c4d5e6f"
	testImagePath        = "/spec/template/spec/containers/0/image"
	testAllowedPath      = "/spec/template/spec/containers"
	testHostToken        = "<HOST_1>"
	testUnknownToken     = "<HOST_7>"
	testHost             = "registry.local"
	testApplyBrokenImage = testHost + "/nginx:no-such-tag"
	testFixedImage       = testHost + "/nginx:1.27"
	testFixedImageTok    = testHostToken + "/nginx:1.27"
	testCollectedGen     = int64(2)
	testEventBuffer      = 10
)

// fakeSanitizer is a passthrough sanitizer whose Restore is defined by the
// test. Requests are still checked against the contract.
type fakeSanitizer struct {
	sanitizer.Passthrough
	restore      func(sanitizer.RestoreRequest) (sanitizer.RestoreResponse, error)
	restoreCalls int
}

func (f *fakeSanitizer) Restore(_ context.Context, req sanitizer.RestoreRequest) (sanitizer.RestoreResponse, error) {
	f.restoreCalls++
	if err := sanitizer.ValidateRestoreRequest(req); err != nil {
		return sanitizer.RestoreResponse{}, err
	}
	return f.restore(req)
}

// restoreValues substitutes values for known tokens, as a session would.
// If any token is unknown, nothing is restored.
func restoreValues(values map[string]string) func(sanitizer.RestoreRequest) (sanitizer.RestoreResponse, error) {
	return func(req sanitizer.RestoreRequest) (sanitizer.RestoreResponse, error) {
		var resp sanitizer.RestoreResponse
		for _, item := range req.Items {
			text := string(item.Text)
			for _, tok := range sanitizer.FindTokens(text) {
				value, ok := values[tok]
				if !ok {
					if !slices.Contains(resp.UnknownTokens, tok) {
						resp.UnknownTokens = append(resp.UnknownTokens, tok)
					}
					continue
				}
				text = strings.ReplaceAll(text, tok, value)
			}
			resp.Items = append(resp.Items, sanitizer.RestoredItem{ID: item.ID, Text: []byte(text)})
		}
		if len(resp.UnknownTokens) > 0 {
			resp.Items = nil
		}
		return resp, nil
	}
}

func restoreError(err error) func(sanitizer.RestoreRequest) (sanitizer.RestoreResponse, error) {
	return func(sanitizer.RestoreRequest) (sanitizer.RestoreResponse, error) {
		return sanitizer.RestoreResponse{}, err
	}
}

func newApplyDeployment(image string, generation int64) *appsv1.Deployment {
	return &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{
			Name:       testDeploymentName,
			Namespace:  testNamespace,
			Generation: generation,
		},
		Spec: appsv1.DeploymentSpec{
			Template: corev1.PodTemplateSpec{
				Spec: corev1.PodSpec{
					Containers: []corev1.Container{{Name: "web", Image: image}},
				},
			},
		},
	}
}

func newApplyPolicy(mode remediationv1alpha1.Mode, allowedPath string) *remediationv1alpha1.RemediationPolicy {
	policy := newTestPolicy(mode)
	policy.Spec.AllowedPaths = []string{allowedPath}
	return policy
}

func newApplyIncident() *remediationv1alpha1.Incident {
	inc := newTestIncident(remediationv1alpha1.PhaseApplying)
	entered := metav1.NewMicroTime(t0)
	inc.Status.Attempt = testInitialAttempt
	inc.Status.SessionID = testSessionID
	inc.Status.PhaseTransitionTime = &entered
	return inc
}

// newApplyContext returns the context Analyzing leaves behind: the manifest
// as the sanitizer returned it and a proposal in tokens.
func newApplyContext(t *testing.T, value string) IncidentContext {
	t.Helper()
	manifest, err := json.Marshal(newApplyDeployment(testHostToken+"/nginx:no-such-tag", testCollectedGen))
	if err != nil {
		t.Fatalf("encode manifest: %v", err)
	}
	return IncidentContext{
		UID:     testIncidentUID,
		Attempt: testInitialAttempt,
		Sanitized: []sanitizer.SanitizedFragment{
			{ID: "deployment", Kind: sanitizer.FragmentKindManifest, Content: manifest},
		},
		Tokens: []sanitizer.TokenInfo{{Token: testHostToken, Type: sanitizer.TokenTypeHost}},
		Proposal: &analyzer.Proposal{
			Patch: []analyzer.PatchOp{{Op: analyzer.OpReplace, Path: testImagePath, Value: value}},
		},
		TargetGeneration: testCollectedGen,
	}
}

// deploymentUpdates counts updates of Deployments through the interceptor.
type deploymentUpdates struct {
	dryRun int
	real   int
}

// trackDeploymentUpdates makes funcs count Deployment updates, fail them
// with fail (if set) and bump generation on real updates, as the API server
// does and the fake client does not.
func trackDeploymentUpdates(funcs *interceptor.Funcs, fail func(dryRun bool) error) *deploymentUpdates {
	var u deploymentUpdates
	funcs.Update = func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.UpdateOption) error {
		if _, ok := obj.(*appsv1.Deployment); !ok {
			return c.Update(ctx, obj, opts...)
		}
		o := &client.UpdateOptions{}
		o.ApplyOptions(opts)
		dryRun := slices.Contains(o.DryRun, metav1.DryRunAll)
		if dryRun {
			u.dryRun++
		} else {
			u.real++
		}
		if fail != nil {
			if err := fail(dryRun); err != nil {
				return err
			}
		}
		if !dryRun {
			obj.SetGeneration(obj.GetGeneration() + 1)
		}
		return c.Update(ctx, obj, opts...)
	}
	return &u
}

// applyingCase describes one Reconcile of an incident in Applying.
type applyingCase struct {
	name string
	// policy and deployment are created when not nil.
	policy     *remediationv1alpha1.RemediationPolicy
	deployment *appsv1.Deployment
	// noContext drops the context, as after an operator restart.
	noContext bool
	// proposalValue is the value of the only patch operation.
	proposalValue string
	restore       func(sanitizer.RestoreRequest) (sanitizer.RestoreResponse, error)
	failUpdate    func(dryRun bool) error
	// sinceEntered moves the clock past the moment the phase was entered.
	sinceEntered time.Duration

	wantErr          error
	wantPhase        remediationv1alpha1.IncidentPhase
	wantReason       string
	wantRequeue      time.Duration
	wantWrites       int
	wantRestoreCalls int
	wantUpdates      deploymentUpdates
	wantTargetGen    int64
	wantImage        string
}

func validRestore() func(sanitizer.RestoreRequest) (sanitizer.RestoreResponse, error) {
	return restoreValues(map[string]string{testHostToken: testHost})
}

func TestIncidentReconcile_Applying(t *testing.T) {
	deploymentsGR := schema.GroupResource{Group: appsv1.GroupName, Resource: "deployments"}
	invalidImage := apierrors.NewInvalid(
		schema.GroupKind{Group: appsv1.GroupName, Kind: "Deployment"}, testDeploymentName,
		field.ErrorList{field.Invalid(field.NewPath("spec", "template", "spec", "containers").Index(0).Child("image"),
			testFixedImage, "rejected by admission")},
	)
	errBoom := errors.New("boom")

	tests := []applyingCase{
		{
			name:             "fix is applied",
			policy:           newApplyPolicy(remediationv1alpha1.ModeAuto, testAllowedPath),
			deployment:       newApplyDeployment(testApplyBrokenImage, testCollectedGen),
			proposalValue:    testFixedImageTok,
			restore:          validRestore(),
			wantPhase:        remediationv1alpha1.PhaseVerifying,
			wantWrites:       1,
			wantRestoreCalls: 1,
			wantUpdates:      deploymentUpdates{dryRun: 1, real: 1},
			wantTargetGen:    testCollectedGen + 1,
			wantImage:        testFixedImage,
		},
		{
			name:          "context lost",
			policy:        newApplyPolicy(remediationv1alpha1.ModeAuto, testAllowedPath),
			deployment:    newApplyDeployment(testApplyBrokenImage, testCollectedGen),
			noContext:     true,
			proposalValue: testFixedImageTok,
			restore:       validRestore(),
			wantPhase:     remediationv1alpha1.PhaseCollecting,
			wantWrites:    1,
			wantImage:     testApplyBrokenImage,
		},
		{
			name:          "policy not found",
			deployment:    newApplyDeployment(testApplyBrokenImage, testCollectedGen),
			proposalValue: testFixedImageTok,
			restore:       validRestore(),
			wantPhase:     remediationv1alpha1.PhaseFailed,
			wantReason:    ReasonPolicyNotFound,
			wantWrites:    1,
			wantImage:     testApplyBrokenImage,
		},
		{
			name:          "policy switched to DryRun",
			policy:        newApplyPolicy(remediationv1alpha1.ModeDryRun, testAllowedPath),
			deployment:    newApplyDeployment(testApplyBrokenImage, testCollectedGen),
			proposalValue: testFixedImageTok,
			restore:       validRestore(),
			wantPhase:     remediationv1alpha1.PhaseFailed,
			wantReason:    ReasonModeNotSupported,
			wantWrites:    1,
			wantImage:     testApplyBrokenImage,
		},
		{
			name:          "allowedPaths narrowed after analysis",
			policy:        newApplyPolicy(remediationv1alpha1.ModeAuto, "/spec/template/metadata"),
			deployment:    newApplyDeployment(testApplyBrokenImage, testCollectedGen),
			proposalValue: testFixedImageTok,
			restore:       validRestore(),
			wantPhase:     remediationv1alpha1.PhaseFailed,
			wantReason:    ReasonInvalidProposal,
			wantWrites:    1,
			wantImage:     testApplyBrokenImage,
		},
		{
			// The token is listed in the context but missing from the session.
			name:             "token unknown to the session",
			policy:           newApplyPolicy(remediationv1alpha1.ModeAuto, testAllowedPath),
			deployment:       newApplyDeployment(testApplyBrokenImage, testCollectedGen),
			proposalValue:    testFixedImageTok,
			restore:          restoreValues(map[string]string{testUnknownToken: testHost}),
			wantPhase:        remediationv1alpha1.PhaseFailed,
			wantReason:       ReasonUnknownTokens,
			wantWrites:       1,
			wantRestoreCalls: 1,
			wantImage:        testApplyBrokenImage,
		},
		{
			name:             "sanitizer rejects the request",
			policy:           newApplyPolicy(remediationv1alpha1.ModeAuto, testAllowedPath),
			deployment:       newApplyDeployment(testApplyBrokenImage, testCollectedGen),
			proposalValue:    testFixedImageTok,
			restore:          restoreError(sanitizer.ErrInvalidArgument),
			wantPhase:        remediationv1alpha1.PhaseFailed,
			wantReason:       ReasonSanitizerRejected,
			wantWrites:       1,
			wantRestoreCalls: 1,
			wantImage:        testApplyBrokenImage,
		},
		{
			name:             "session lost",
			policy:           newApplyPolicy(remediationv1alpha1.ModeAuto, testAllowedPath),
			deployment:       newApplyDeployment(testApplyBrokenImage, testCollectedGen),
			proposalValue:    testFixedImageTok,
			restore:          restoreError(sanitizer.ErrSessionNotFound),
			wantPhase:        remediationv1alpha1.PhaseCollecting,
			wantWrites:       1,
			wantRestoreCalls: 1,
			wantImage:        testApplyBrokenImage,
		},
		{
			name:             "sanitizer unavailable within deadline",
			policy:           newApplyPolicy(remediationv1alpha1.ModeAuto, testAllowedPath),
			deployment:       newApplyDeployment(testApplyBrokenImage, testCollectedGen),
			proposalValue:    testFixedImageTok,
			restore:          restoreError(sanitizer.ErrUnavailable),
			sinceEntered:     applyDeadline - time.Second,
			wantPhase:        remediationv1alpha1.PhaseApplying,
			wantRequeue:      restoreRetryInterval,
			wantRestoreCalls: 1,
			wantImage:        testApplyBrokenImage,
		},
		{
			name:             "sanitizer unavailable past deadline",
			policy:           newApplyPolicy(remediationv1alpha1.ModeAuto, testAllowedPath),
			deployment:       newApplyDeployment(testApplyBrokenImage, testCollectedGen),
			proposalValue:    testFixedImageTok,
			restore:          restoreError(sanitizer.ErrUnavailable),
			sinceEntered:     applyDeadline,
			wantPhase:        remediationv1alpha1.PhaseFailed,
			wantReason:       ReasonSanitizerUnavailable,
			wantWrites:       1,
			wantRestoreCalls: 1,
			wantImage:        testApplyBrokenImage,
		},
		{
			name:             "target deployment deleted",
			policy:           newApplyPolicy(remediationv1alpha1.ModeAuto, testAllowedPath),
			proposalValue:    testFixedImageTok,
			restore:          validRestore(),
			wantPhase:        remediationv1alpha1.PhaseFailed,
			wantReason:       ReasonTargetNotFound,
			wantWrites:       1,
			wantRestoreCalls: 1,
		},
		{
			name:             "already applied on an earlier pass",
			policy:           newApplyPolicy(remediationv1alpha1.ModeAuto, testAllowedPath),
			deployment:       newApplyDeployment(testFixedImage, testCollectedGen+1),
			proposalValue:    testFixedImageTok,
			restore:          validRestore(),
			wantPhase:        remediationv1alpha1.PhaseVerifying,
			wantWrites:       1,
			wantRestoreCalls: 1,
			wantTargetGen:    testCollectedGen + 1,
			wantImage:        testFixedImage,
		},
		{
			name:             "fix changes nothing",
			policy:           newApplyPolicy(remediationv1alpha1.ModeAuto, testAllowedPath),
			deployment:       newApplyDeployment(testApplyBrokenImage, testCollectedGen),
			proposalValue:    testHostToken + "/nginx:no-such-tag",
			restore:          validRestore(),
			wantPhase:        remediationv1alpha1.PhaseFailed,
			wantReason:       ReasonInvalidProposal,
			wantWrites:       1,
			wantRestoreCalls: 1,
			wantImage:        testApplyBrokenImage,
		},
		{
			name:             "deployment changed by someone else",
			policy:           newApplyPolicy(remediationv1alpha1.ModeAuto, testAllowedPath),
			deployment:       newApplyDeployment(testApplyBrokenImage, testCollectedGen+1),
			proposalValue:    testFixedImageTok,
			restore:          validRestore(),
			wantPhase:        remediationv1alpha1.PhaseCollecting,
			wantWrites:       1,
			wantRestoreCalls: 1,
			wantImage:        testApplyBrokenImage,
		},
		{
			name:          "dry-run rejected",
			policy:        newApplyPolicy(remediationv1alpha1.ModeAuto, testAllowedPath),
			deployment:    newApplyDeployment(testApplyBrokenImage, testCollectedGen),
			proposalValue: testFixedImageTok,
			restore:       validRestore(),
			failUpdate: func(dryRun bool) error {
				if dryRun {
					return invalidImage
				}
				return nil
			},
			wantPhase:        remediationv1alpha1.PhaseFailed,
			wantReason:       ReasonPatchRejected,
			wantWrites:       1,
			wantRestoreCalls: 1,
			wantUpdates:      deploymentUpdates{dryRun: 1},
			wantImage:        testApplyBrokenImage,
		},
		{
			name:          "conflict on update",
			policy:        newApplyPolicy(remediationv1alpha1.ModeAuto, testAllowedPath),
			deployment:    newApplyDeployment(testApplyBrokenImage, testCollectedGen),
			proposalValue: testFixedImageTok,
			restore:       validRestore(),
			failUpdate: func(dryRun bool) error {
				if dryRun {
					return nil
				}
				return apierrors.NewConflict(deploymentsGR, testDeploymentName, errors.New("stale resourceVersion"))
			},
			wantPhase:        remediationv1alpha1.PhaseApplying,
			wantRequeue:      conflictRetryInterval,
			wantRestoreCalls: 1,
			wantUpdates:      deploymentUpdates{dryRun: 1, real: 1},
			wantImage:        testApplyBrokenImage,
		},
		{
			name:          "unexpected update error",
			policy:        newApplyPolicy(remediationv1alpha1.ModeAuto, testAllowedPath),
			deployment:    newApplyDeployment(testApplyBrokenImage, testCollectedGen),
			proposalValue: testFixedImageTok,
			restore:       validRestore(),
			failUpdate: func(bool) error {
				return errBoom
			},
			wantErr:          errBoom,
			wantPhase:        remediationv1alpha1.PhaseApplying,
			wantRestoreCalls: 1,
			wantUpdates:      deploymentUpdates{dryRun: 1},
			wantImage:        testApplyBrokenImage,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			runApplyingCase(t, tt)
		})
	}
}

func runApplyingCase(t *testing.T, tt applyingCase) {
	t.Helper()

	objs := []client.Object{newApplyIncident()}
	if tt.policy != nil {
		objs = append(objs, tt.policy)
	}
	if tt.deployment != nil {
		objs = append(objs, tt.deployment)
	}

	var funcs interceptor.Funcs
	writes := countStatusWrites(&funcs)
	updates := trackDeploymentUpdates(&funcs, tt.failUpdate)
	r := newTestIncidentReconciler(t, funcs, objs...)

	san := &fakeSanitizer{restore: tt.restore}
	recorder := events.NewFakeRecorder(testEventBuffer)
	r.Sanitizer = san
	r.Recorder = recorder
	r.Clock = clocktesting.NewFakePassiveClock(t0.Add(tt.sinceEntered))
	if !tt.noContext {
		r.Contexts.Put(testIncidentKey, newApplyContext(t, tt.proposalValue))
	}

	res, err := reconcileIncident(t, r)
	if !errors.Is(err, tt.wantErr) {
		t.Fatalf("err = %v, want %v", err, tt.wantErr)
	}
	if res.RequeueAfter != tt.wantRequeue {
		t.Errorf("requeueAfter = %v, want %v", res.RequeueAfter, tt.wantRequeue)
	}
	if *writes != tt.wantWrites {
		t.Errorf("status writes = %d, want %d", *writes, tt.wantWrites)
	}
	if san.restoreCalls != tt.wantRestoreCalls {
		t.Errorf("restore calls = %d, want %d", san.restoreCalls, tt.wantRestoreCalls)
	}
	if *updates != tt.wantUpdates {
		t.Errorf("deployment updates = %+v, want %+v", *updates, tt.wantUpdates)
	}

	after := getIncident(t, r)
	if after.Status.Phase != tt.wantPhase {
		t.Errorf("phase = %q, want %q", after.Status.Phase, tt.wantPhase)
	}
	if got := failedReason(after); got != tt.wantReason {
		t.Errorf("Failed condition reason = %q, want %q", got, tt.wantReason)
	}
	if after.Status.TargetGeneration != tt.wantTargetGen {
		t.Errorf("targetGeneration = %d, want %d", after.Status.TargetGeneration, tt.wantTargetGen)
	}
	assertNoRestoredValues(t, after)

	if tt.wantImage != "" {
		var dep appsv1.Deployment
		key := client.ObjectKey{Namespace: testNamespace, Name: testDeploymentName}
		if err := r.Get(context.Background(), key, &dep); err != nil {
			t.Fatalf("get deployment: %v", err)
		}
		if got := dep.Spec.Template.Spec.Containers[0].Image; got != tt.wantImage {
			t.Errorf("image = %q, want %q", got, tt.wantImage)
		}
	}
}

// assertNoRestoredValues checks that nothing restored by the sanitizer
// reached the status.
func assertNoRestoredValues(t *testing.T, inc *remediationv1alpha1.Incident) {
	t.Helper()
	status, err := json.Marshal(inc.Status)
	if err != nil {
		t.Fatalf("encode status: %v", err)
	}
	if strings.Contains(string(status), testHost) {
		t.Errorf("status contains a restored value: %s", status)
	}
}

func TestIncidentReconcile_ApplyingEvent(t *testing.T) {
	var funcs interceptor.Funcs
	trackDeploymentUpdates(&funcs, nil)
	r := newTestIncidentReconciler(t, funcs,
		newApplyIncident(),
		newApplyPolicy(remediationv1alpha1.ModeAuto, testAllowedPath),
		newApplyDeployment(testApplyBrokenImage, testCollectedGen),
	)
	recorder := events.NewFakeRecorder(testEventBuffer)
	recorder.Verbose = true
	r.Sanitizer = &fakeSanitizer{restore: validRestore()}
	r.Recorder = recorder
	r.Clock = clocktesting.NewFakePassiveClock(t0)
	r.Contexts.Put(testIncidentKey, newApplyContext(t, testFixedImageTok))

	if _, err := reconcileIncident(t, r); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	select {
	case event := <-recorder.Events:
		if !strings.Contains(event, EventReasonRemediationApplied) {
			t.Errorf("event = %q, want reason %q", event, EventReasonRemediationApplied)
		}
		for _, leak := range []string{testHost, testImagePath, testHostToken} {
			if strings.Contains(event, leak) {
				t.Errorf("event %q contains %q", event, leak)
			}
		}
	default:
		t.Fatal("no event recorded")
	}

	// The context keeps the proposal in tokens: restored values live only
	// inside handleApplying.
	ic, ok := r.Contexts.Get(testIncidentKey, testIncidentUID, testInitialAttempt)
	if !ok {
		t.Fatal("context dropped after apply")
	}
	if got := ic.Proposal.Patch[0].Value; got != testFixedImageTok {
		t.Errorf("proposal value in context = %q, want %q", got, testFixedImageTok)
	}
}

func TestIncidentReconcile_ApplyingSessionLostRotatesSession(t *testing.T) {
	r := newTestIncidentReconciler(t, interceptor.Funcs{},
		newApplyIncident(),
		newApplyPolicy(remediationv1alpha1.ModeAuto, testAllowedPath),
		newApplyDeployment(testApplyBrokenImage, testCollectedGen),
	)
	r.Sanitizer = &fakeSanitizer{restore: restoreError(sanitizer.ErrSessionNotFound)}
	r.Recorder = events.NewFakeRecorder(testEventBuffer)
	r.Clock = clocktesting.NewFakePassiveClock(t0)
	r.Contexts.Put(testIncidentKey, newApplyContext(t, testFixedImageTok))

	if _, err := reconcileIncident(t, r); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	after := getIncident(t, r)
	if after.Status.SessionID == testSessionID || after.Status.SessionID == "" {
		t.Errorf("sessionID = %q, want a new one", after.Status.SessionID)
	}
	if r.Contexts.Len() != 0 {
		t.Errorf("contexts = %d, want 0", r.Contexts.Len())
	}
}

func TestIncidentReconcile_PatchRejectedHidesAPIMessage(t *testing.T) {
	invalid := apierrors.NewInvalid(
		schema.GroupKind{Group: appsv1.GroupName, Kind: "Deployment"}, testDeploymentName,
		field.ErrorList{field.Invalid(field.NewPath("spec"), testFixedImage, "rejected")},
	)
	var funcs interceptor.Funcs
	trackDeploymentUpdates(&funcs, func(bool) error { return invalid })
	r := newTestIncidentReconciler(t, funcs,
		newApplyIncident(),
		newApplyPolicy(remediationv1alpha1.ModeAuto, testAllowedPath),
		newApplyDeployment(testApplyBrokenImage, testCollectedGen),
	)
	r.Sanitizer = &fakeSanitizer{restore: validRestore()}
	r.Recorder = events.NewFakeRecorder(testEventBuffer)
	r.Clock = clocktesting.NewFakePassiveClock(t0)
	r.Contexts.Put(testIncidentKey, newApplyContext(t, testFixedImageTok))

	if _, err := reconcileIncident(t, r); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	cond := meta.FindStatusCondition(getIncident(t, r).Status.Conditions, ConditionFailed)
	if cond == nil {
		t.Fatal("no Failed condition")
	}
	if !strings.Contains(cond.Message, string(metav1.StatusReasonInvalid)) {
		t.Errorf("message = %q, want the API reason %q", cond.Message, metav1.StatusReasonInvalid)
	}
	if strings.Contains(cond.Message, testHost) {
		t.Errorf("message %q quotes the API server message", cond.Message)
	}
}

func TestRedactAPIError(t *testing.T) {
	invalid := apierrors.NewInvalid(
		schema.GroupKind{Group: appsv1.GroupName, Kind: "Deployment"}, testDeploymentName,
		field.ErrorList{field.Invalid(field.NewPath("spec"), testFixedImage, "rejected")},
	)
	if msg := redactAPIError("update", invalid).Error(); strings.Contains(msg, testHost) {
		t.Errorf("redacted error %q quotes the value", msg)
	}

	errNet := errors.New("connection refused")
	if err := redactAPIError("update", errNet); !errors.Is(err, errNet) {
		t.Errorf("err = %v, want it to wrap %v", err, errNet)
	}
}

// Restored values are JSON strings in the patch: quotes and braces in them
// cannot add operations.
func TestApplyPatchEscapesValues(t *testing.T) {
	const hostile = `x"}, {"op": "remove", "path": "/spec/template/spec/containers/0"}, {"a": "`
	live := newApplyDeployment(testApplyBrokenImage, testCollectedGen)

	patched, err := applyPatch(live, []analyzer.PatchOp{{Op: analyzer.OpReplace, Path: testImagePath, Value: hostile}})
	if err != nil {
		t.Fatalf("applyPatch: %v", err)
	}
	containers := patched.Spec.Template.Spec.Containers
	if len(containers) != 1 || containers[0].Image != hostile {
		t.Errorf("containers = %+v, want one container with the value as its image", containers)
	}
	if live.Spec.Template.Spec.Containers[0].Image != testApplyBrokenImage {
		t.Error("applyPatch changed the live object")
	}
}

func TestIncidentReconcilerCheckDependencies(t *testing.T) {
	r := newTestIncidentReconciler(t, interceptor.Funcs{})
	r.Analyzer = nil
	r.Recorder = nil

	err := r.checkDependencies()
	if err == nil {
		t.Fatal("want an error for missing Analyzer and Recorder")
	}
	for _, name := range []string{"Analyzer", "Recorder"} {
		if !strings.Contains(err.Error(), name) {
			t.Errorf("error %q does not name %s", err, name)
		}
	}

	r.Analyzer = stubAnalyzer{}
	r.Recorder = events.NewFakeRecorder(testEventBuffer)
	if err := r.checkDependencies(); err != nil {
		t.Errorf("unexpected error: %v", err)
	}
}

// stubAnalyzer satisfies analyzer.Analyzer for wiring tests.
type stubAnalyzer struct{}

func (stubAnalyzer) Analyze(context.Context, analyzer.Input) (analyzer.Proposal, error) {
	return analyzer.Proposal{}, analyzer.ErrNoProposal
}
