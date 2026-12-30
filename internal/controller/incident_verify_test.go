package controller

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/tools/events"
	clocktesting "k8s.io/utils/clock/testing"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	remediationv1alpha1 "github.com/k8s-sanare/sanare-operator/api/v1alpha1"
)

const (
	testTargetGen      = int64(3)
	testReplicas       = int32(2)
	testDetectionDelay = time.Minute
)

// rollout is the status a Deployment reports during a rollout.
type rollout struct {
	observedGeneration int64
	replicas           int32
	updated            int32
	available          int32
	progressReason     string
}

// finishedRollout is a rollout of the fix that has completed.
var finishedRollout = rollout{
	observedGeneration: testTargetGen,
	replicas:           testReplicas,
	updated:            testReplicas,
	available:          testReplicas,
}

func newVerifyDeployment(r rollout) *appsv1.Deployment {
	dep := newCollectDeployment()
	dep.Generation = testTargetGen
	dep.Spec.Replicas = new(testReplicas)
	dep.Status = appsv1.DeploymentStatus{
		ObservedGeneration: r.observedGeneration,
		Replicas:           r.replicas,
		UpdatedReplicas:    r.updated,
		AvailableReplicas:  r.available,
	}
	if r.progressReason != "" {
		dep.Status.Conditions = []appsv1.DeploymentCondition{{
			Type:   appsv1.DeploymentProgressing,
			Status: corev1.ConditionFalse,
			Reason: r.progressReason,
		}}
	}
	return dep
}

func newVerifyIncident(targetGeneration int64) *remediationv1alpha1.Incident {
	inc := newTestIncident(remediationv1alpha1.PhaseVerifying)
	entered := metav1.NewMicroTime(t0)
	inc.Labels = map[string]string{LabelTarget: testDeploymentName}
	inc.Spec.DetectedAt = metav1.NewMicroTime(t0.Add(-testDetectionDelay))
	inc.Status.Attempt = testInitialAttempt
	inc.Status.SessionID = testSessionID
	inc.Status.TargetGeneration = targetGeneration
	inc.Status.PhaseTransitionTime = &entered
	return inc
}

// newVerifyIncidentDetectedAt returns an incident in Verifying that was
// detected at the given time.
func newVerifyIncidentDetectedAt(detected time.Time) *remediationv1alpha1.Incident {
	inc := newVerifyIncident(testTargetGen)
	inc.Spec.DetectedAt = metav1.NewMicroTime(detected)
	return inc
}

func newPolicyWithVerifyTimeout(timeout time.Duration) *remediationv1alpha1.RemediationPolicy {
	policy := newTestPolicy(remediationv1alpha1.ModeAuto)
	policy.Spec.VerifyTimeout = &metav1.Duration{Duration: timeout}
	return policy
}

// crashingPod returns a pod of the new ReplicaSet of dep that is waiting in
// CrashLoopBackOff, as a pod between two crashes looks to the operator.
func crashingPod(dep *appsv1.Deployment) []client.Object {
	rs := newCollectReplicaSet(dep, testNewRSName, testNewRSUID, "2", testOldImage)
	pod := newCollectPod(rs, corev1.ContainerState{
		Waiting: &corev1.ContainerStateWaiting{Reason: "CrashLoopBackOff"},
	}, 3)
	return []client.Object{rs, pod}
}

func TestDeploymentRolloutPending(t *testing.T) {
	tests := []struct {
		name    string
		rollout rollout
		want    string
	}{
		{name: "finished", rollout: finishedRollout, want: ""},
		{
			name:    "fix not observed yet",
			rollout: rollout{observedGeneration: testTargetGen - 1, replicas: 2, updated: 2, available: 2},
			want:    pendingGenerationNotObserved,
		},
		{
			name: "progress deadline exceeded",
			rollout: rollout{observedGeneration: testTargetGen, replicas: 3, updated: 1, available: 2,
				progressReason: reasonProgressDeadlineExceeded},
			want: pendingProgressDeadline,
		},
		{
			name:    "new replicas not created",
			rollout: rollout{observedGeneration: testTargetGen, replicas: 3, updated: 1, available: 2},
			want:    pendingReplicasNotUpdated,
		},
		{
			name:    "old replicas still running",
			rollout: rollout{observedGeneration: testTargetGen, replicas: 3, updated: 2, available: 2},
			want:    pendingOldReplicas,
		},
		{
			name:    "new replicas not available",
			rollout: rollout{observedGeneration: testTargetGen, replicas: 2, updated: 2, available: 1},
			want:    pendingReplicasNotAvailable,
		},
		{
			name:    "generation observed past the fix",
			rollout: rollout{observedGeneration: testTargetGen + 1, replicas: 2, updated: 2, available: 2},
			want:    "",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := deploymentRolloutPending(newVerifyDeployment(tt.rollout), testTargetGen); got != tt.want {
				t.Errorf("pending = %q, want %q", got, tt.want)
			}
		})
	}
}

// verifyingCase describes one Reconcile of an incident in Verifying.
type verifyingCase struct {
	name string
	// deployment and policy are created when not nil.
	deployment *appsv1.Deployment
	policy     *remediationv1alpha1.RemediationPolicy
	extra      []client.Object
	// targetGeneration is status.targetGeneration of the incident.
	targetGeneration int64
	// sinceEntered moves the clock past the moment the phase was entered.
	sinceEntered time.Duration

	wantPhase   remediationv1alpha1.IncidentPhase
	wantReason  string
	wantResult  remediationv1alpha1.Result
	wantRequeue time.Duration
	wantWrites  int
}

func TestIncidentReconcile_Verifying(t *testing.T) {
	notAvailable := rollout{observedGeneration: testTargetGen, replicas: 2, updated: 2, available: 1}
	ready := newVerifyDeployment(finishedRollout)

	tests := []verifyingCase{
		{
			name:             "rollout finished",
			deployment:       newVerifyDeployment(finishedRollout),
			policy:           newTestPolicy(remediationv1alpha1.ModeAuto),
			targetGeneration: testTargetGen,
			sinceEntered:     30 * time.Second,
			wantPhase:        remediationv1alpha1.PhaseResolved,
			wantResult:       remediationv1alpha1.ResultResolved,
			wantWrites:       1,
		},
		{
			name:             "rollout finished within a second",
			deployment:       newVerifyDeployment(finishedRollout),
			policy:           newTestPolicy(remediationv1alpha1.ModeAuto),
			targetGeneration: testTargetGen,
			sinceEntered:     300 * time.Millisecond,
			wantPhase:        remediationv1alpha1.PhaseResolved,
			wantResult:       remediationv1alpha1.ResultResolved,
			wantWrites:       1,
		},
		{
			name:             "rollout in progress",
			deployment:       newVerifyDeployment(notAvailable),
			policy:           newTestPolicy(remediationv1alpha1.ModeAuto),
			targetGeneration: testTargetGen,
			sinceEntered:     defaultVerifyTimeout - time.Second,
			wantPhase:        remediationv1alpha1.PhaseVerifying,
			wantRequeue:      verifyPollInterval,
		},
		{
			name:             "default verify timeout",
			deployment:       newVerifyDeployment(notAvailable),
			policy:           newTestPolicy(remediationv1alpha1.ModeAuto),
			targetGeneration: testTargetGen,
			sinceEntered:     defaultVerifyTimeout,
			wantPhase:        remediationv1alpha1.PhaseFailed,
			wantReason:       ReasonVerifyTimeout,
			wantWrites:       1,
		},
		{
			name:             "verify timeout from policy",
			deployment:       newVerifyDeployment(notAvailable),
			policy:           newPolicyWithVerifyTimeout(time.Minute),
			targetGeneration: testTargetGen,
			sinceEntered:     time.Minute,
			wantPhase:        remediationv1alpha1.PhaseFailed,
			wantReason:       ReasonVerifyTimeout,
			wantWrites:       1,
		},
		{
			name:             "deleted policy does not fail an applied fix",
			deployment:       newVerifyDeployment(notAvailable),
			targetGeneration: testTargetGen,
			sinceEntered:     time.Minute,
			wantPhase:        remediationv1alpha1.PhaseVerifying,
			wantRequeue:      verifyPollInterval,
		},
		{
			name:             "pod crashes behind a finished rollout",
			deployment:       ready,
			policy:           newTestPolicy(remediationv1alpha1.ModeAuto),
			extra:            crashingPod(ready),
			targetGeneration: testTargetGen,
			wantPhase:        remediationv1alpha1.PhaseVerifying,
			wantRequeue:      verifyPollInterval,
		},
		{
			name:             "target deployment deleted",
			policy:           newTestPolicy(remediationv1alpha1.ModeAuto),
			targetGeneration: testTargetGen,
			wantPhase:        remediationv1alpha1.PhaseFailed,
			wantReason:       ReasonTargetNotFound,
			wantWrites:       1,
		},
		{
			name:             "target generation unknown",
			deployment:       newVerifyDeployment(finishedRollout),
			policy:           newTestPolicy(remediationv1alpha1.ModeAuto),
			targetGeneration: 0,
			wantPhase:        remediationv1alpha1.PhaseCollecting,
			wantWrites:       1,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			runVerifyingCase(t, tt)
		})
	}
}

func runVerifyingCase(t *testing.T, tt verifyingCase) {
	t.Helper()

	objs := append([]client.Object{newVerifyIncident(tt.targetGeneration)}, tt.extra...)
	if tt.deployment != nil {
		objs = append(objs, tt.deployment)
	}
	if tt.policy != nil {
		objs = append(objs, tt.policy)
	}

	var funcs interceptor.Funcs
	writes := countStatusWrites(&funcs)
	r := newTestIncidentReconciler(t, funcs, objs...)
	now := t0.Add(tt.sinceEntered)
	r.Clock = clocktesting.NewFakePassiveClock(now)

	res, err := reconcileIncident(t, r)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if res.RequeueAfter != tt.wantRequeue {
		t.Errorf("requeueAfter = %v, want %v", res.RequeueAfter, tt.wantRequeue)
	}
	if *writes != tt.wantWrites {
		t.Errorf("status writes = %d, want %d", *writes, tt.wantWrites)
	}

	after := getIncident(t, r)
	if after.Status.Phase != tt.wantPhase {
		t.Errorf("phase = %q, want %q", after.Status.Phase, tt.wantPhase)
	}
	if got := failedReason(after); got != tt.wantReason {
		t.Errorf("Failed condition reason = %q, want %q", got, tt.wantReason)
	}
	if after.Status.Result != tt.wantResult {
		t.Errorf("result = %q, want %q", after.Status.Result, tt.wantResult)
	}

	if tt.wantPhase != remediationv1alpha1.PhaseResolved {
		if after.Status.ResolvedAt != nil {
			t.Errorf("resolvedAt = %v, want nil", after.Status.ResolvedAt)
		}
		return
	}
	resolved, completed := after.Status.ResolvedAt, after.Status.CompletedAt
	if resolved == nil || !resolved.Time.Equal(now) {
		t.Fatalf("resolvedAt = %v, want %v", resolved, now)
	}
	// completedAt is metav1.Time and keeps whole seconds only.
	wantCompleted := now.Truncate(time.Second)
	if completed == nil || !completed.Time.Equal(wantCompleted) {
		t.Errorf("completedAt = %v, want %v", completed, wantCompleted)
	}
	wantMTTR := testDetectionDelay + tt.sinceEntered
	if mttr := resolved.Sub(after.Spec.DetectedAt.Time); mttr != wantMTTR {
		t.Errorf("MTTR = %v, want %v", mttr, wantMTTR)
	}
}

func TestVerifyingIncidents(t *testing.T) {
	verifying := newVerifyIncident(testTargetGen)

	applying := newVerifyIncident(testTargetGen)
	applying.Name = "web-applying"
	applying.UID = types.UID("applying-uid")
	applying.Status.Phase = remediationv1alpha1.PhaseApplying

	other := newVerifyIncident(testTargetGen)
	other.Name = "api-verifying"
	other.UID = types.UID("other-uid")
	other.Labels = map[string]string{LabelTarget: "api"}

	r := newTestIncidentReconciler(t, interceptor.Funcs{}, verifying, applying, other)

	got := r.verifyingIncidents(context.Background(), newVerifyDeployment(finishedRollout))
	if len(got) != 1 || got[0].NamespacedName != testIncidentKey {
		t.Errorf("requests = %v, want only %v", got, testIncidentKey)
	}
}

// outcomeCase describes one Reconcile that may end an incident.
type outcomeCase struct {
	name     string
	incident *remediationv1alpha1.Incident
	objs     []client.Object
	// conflict makes the status write fail with Conflict.
	conflict bool
	// wantEvent is the expected event as the fake recorder formats it; empty
	// means no event.
	wantEvent string
}

func TestIncidentReconcile_OutcomeEvents(t *testing.T) {
	tests := []outcomeCase{
		{
			name:     "resolved",
			incident: newVerifyIncident(testTargetGen),
			objs: []client.Object{
				newVerifyDeployment(finishedRollout),
				newTestPolicy(remediationv1alpha1.ModeAuto),
			},
			// detectedAt is a minute before Verifying was entered at t0.
			wantEvent: "Normal IncidentResolved Target Deployment recovered, MTTR 1m0s",
		},
		{
			name:     "resolved within a second",
			incident: newVerifyIncidentDetectedAt(t0.Add(-350 * time.Millisecond)),
			objs: []client.Object{
				newVerifyDeployment(finishedRollout),
				newTestPolicy(remediationv1alpha1.ModeAuto),
			},
			wantEvent: "Normal IncidentResolved Target Deployment recovered, MTTR 350ms",
		},
		{
			name:      "failed",
			incident:  newTestIncident(remediationv1alpha1.PhaseDetected),
			objs:      []client.Object{newTestDeployment()},
			wantEvent: "Warning IncidentFailed PolicyNotFound: RemediationPolicy \"example-policy\" not found",
		},
		{
			name:     "not terminal",
			incident: newTestIncident(""),
		},
		{
			name:     "status write lost to a conflict",
			incident: newVerifyIncident(testTargetGen),
			objs: []client.Object{
				newVerifyDeployment(finishedRollout),
				newTestPolicy(remediationv1alpha1.ModeAuto),
			},
			conflict: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			runOutcomeCase(t, tt)
		})
	}
}

func runOutcomeCase(t *testing.T, tt outcomeCase) {
	t.Helper()

	var funcs interceptor.Funcs
	if tt.conflict {
		incidentsGR := schema.GroupResource{Group: remediationv1alpha1.GroupVersion.Group, Resource: "incidents"}
		funcs.SubResourceUpdate = func(context.Context, client.Client, string, client.Object, ...client.SubResourceUpdateOption) error {
			return apierrors.NewConflict(incidentsGR, testIncidentName, errors.New("stale resourceVersion"))
		}
	}
	r := newTestIncidentReconciler(t, funcs, append([]client.Object{tt.incident}, tt.objs...)...)
	recorder := events.NewFakeRecorder(testEventBuffer)
	r.Recorder = recorder
	r.Clock = clocktesting.NewFakePassiveClock(t0)

	if _, err := reconcileIncident(t, r); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	var got []string
	for len(recorder.Events) > 0 {
		got = append(got, <-recorder.Events)
	}
	switch {
	case tt.wantEvent == "" && len(got) > 0:
		t.Errorf("events = %q, want none", got)
	case tt.wantEvent != "" && (len(got) != 1 || got[0] != tt.wantEvent):
		t.Errorf("events = %q, want [%q]", got, tt.wantEvent)
	}
	for _, e := range got {
		if strings.Contains(e, "%!") {
			t.Errorf("event %q has a broken format", e)
		}
	}
}
