package controller

import (
	"context"
	"errors"
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	kubefake "k8s.io/client-go/kubernetes/fake"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/tools/events"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	remediationv1alpha1 "github.com/k8s-sanare/sanare-operator/api/v1alpha1"
	"github.com/k8s-sanare/sanare-operator/internal/sanitizer"
)

const (
	testIncidentUID       = types.UID("incident-uid")
	testIncidentName      = "web-abcde"
	testNamespace         = "default"
	testPolicyName        = "example-policy"
	testDeploymentName    = "web"
	testGeneration        = int64(3)
	testInitialAttempt    = int32(1)
	testNoCondition       = ""
	testStatusSubresource = "status"
)

var testIncidentKey = types.NamespacedName{Name: testIncidentName, Namespace: testNamespace}

func newTestIncident(phase remediationv1alpha1.IncidentPhase) *remediationv1alpha1.Incident {
	return &remediationv1alpha1.Incident{
		ObjectMeta: metav1.ObjectMeta{
			Name:       testIncidentName,
			Namespace:  testNamespace,
			UID:        testIncidentUID,
			Generation: testGeneration,
		},
		Spec: remediationv1alpha1.IncidentSpec{
			TargetRef: testDeploymentName,
			PolicyRef: testPolicyName,
			Reason:    remediationv1alpha1.ReasonImagePullBackOff,
		},
		Status: remediationv1alpha1.IncidentStatus{
			Phase: phase,
		},
	}
}

func newTestPolicy(mode remediationv1alpha1.Mode) *remediationv1alpha1.RemediationPolicy {
	return &remediationv1alpha1.RemediationPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: testPolicyName, Namespace: testNamespace},
		Spec: remediationv1alpha1.RemediationPolicySpec{
			Mode:     mode,
			Analyzer: remediationv1alpha1.AnalyzerExternal,
		},
	}
}

func newTestDeployment() *appsv1.Deployment {
	return &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{Name: testDeploymentName, Namespace: testNamespace},
	}
}

// countStatusWrites makes funcs pass status writes through to the fake
// client and returns a pointer to the number of writes performed.
func countStatusWrites(funcs *interceptor.Funcs) *int {
	writes := 0
	funcs.SubResourceUpdate = func(ctx context.Context, c client.Client, sub string, obj client.Object, opts ...client.SubResourceUpdateOption) error {
		writes++
		return c.SubResource(sub).Update(ctx, obj, opts...)
	}
	return &writes
}

func newTestIncidentReconciler(t *testing.T, funcs interceptor.Funcs, objs ...client.Object) *IncidentReconciler {
	t.Helper()

	scheme := runtime.NewScheme()
	if err := clientgoscheme.AddToScheme(scheme); err != nil {
		t.Fatalf("add client-go scheme: %v", err)
	}
	if err := remediationv1alpha1.AddToScheme(scheme); err != nil {
		t.Fatalf("add remediation scheme: %v", err)
	}

	c := fake.NewClientBuilder().
		WithScheme(scheme).
		WithObjects(objs...).
		WithStatusSubresource(&remediationv1alpha1.Incident{}).
		// The API server supports this field selector natively; the fake client needs an index.
		WithIndex(&corev1.Event{}, eventInvolvedUIDField, func(obj client.Object) []string {
			return []string{string(obj.(*corev1.Event).InvolvedObject.UID)}
		}).
		WithInterceptorFuncs(funcs).
		Build()

	return &IncidentReconciler{
		Client:    c,
		APIReader: c,
		Clientset: kubefake.NewClientset(),
		Scheme:    scheme,
		Contexts:  NewContextStore(),
		Sanitizer: &sanitizer.Passthrough{},
		// Without a channel the fake recorder drops events; tests that check
		// events replace it with events.NewFakeRecorder.
		Recorder: &events.FakeRecorder{},
	}
}

func reconcileIncident(t *testing.T, r *IncidentReconciler) (ctrl.Result, error) {
	t.Helper()
	return r.Reconcile(context.Background(), ctrl.Request{NamespacedName: testIncidentKey})
}

func getIncident(t *testing.T, r *IncidentReconciler) *remediationv1alpha1.Incident {
	t.Helper()
	var inc remediationv1alpha1.Incident
	if err := r.Get(context.Background(), testIncidentKey, &inc); err != nil {
		t.Fatalf("get incident: %v", err)
	}
	return &inc
}

func failedReason(inc *remediationv1alpha1.Incident) string {
	cond := meta.FindStatusCondition(inc.Status.Conditions, ConditionFailed)
	if cond == nil {
		return testNoCondition
	}
	return cond.Reason
}

func TestIncidentReconcile_NewIncidentMovesToDetected(t *testing.T) {
	var funcs interceptor.Funcs
	writes := countStatusWrites(&funcs)
	r := newTestIncidentReconciler(t, funcs, newTestIncident(""))
	before := getIncident(t, r)

	res, err := reconcileIncident(t, r)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if res != (ctrl.Result{}) {
		t.Errorf("result = %+v, want empty", res)
	}
	if *writes != 1 {
		t.Errorf("status writes = %d, want 1", *writes)
	}

	after := getIncident(t, r)
	if after.Status.Phase != remediationv1alpha1.PhaseDetected {
		t.Errorf("phase = %q, want %q", after.Status.Phase, remediationv1alpha1.PhaseDetected)
	}
	if after.Status.ObservedGeneration != testGeneration {
		t.Errorf("observedGeneration = %d, want %d", after.Status.ObservedGeneration, testGeneration)
	}
	if !equality.Semantic.DeepEqual(before.Spec, after.Spec) {
		t.Errorf("spec changed: before %+v, after %+v", before.Spec, after.Spec)
	}
}

// Each Reconcile performs exactly one transition and exactly one status write.
func TestIncidentReconcile_OneTransitionPerCall(t *testing.T) {
	var funcs interceptor.Funcs
	writes := countStatusWrites(&funcs)
	r := newTestIncidentReconciler(t, funcs,
		newTestIncident(""),
		newTestPolicy(remediationv1alpha1.ModeAuto),
		newTestDeployment(),
	)

	steps := []remediationv1alpha1.IncidentPhase{
		remediationv1alpha1.PhaseDetected,
		remediationv1alpha1.PhaseCollecting,
	}
	wantWrites := []int{1, 2}

	for i, wantPhase := range steps {
		if _, err := reconcileIncident(t, r); err != nil {
			t.Fatalf("reconcile #%d: %v", i+1, err)
		}
		if got := getIncident(t, r).Status.Phase; got != wantPhase {
			t.Errorf("after reconcile #%d phase = %q, want %q", i+1, got, wantPhase)
		}
		if *writes != wantWrites[i] {
			t.Errorf("after reconcile #%d status writes = %d, want %d", i+1, *writes, wantWrites[i])
		}
	}
}

func TestIncidentReconcile_NoWriteForStablePhases(t *testing.T) {
	tests := []struct {
		name  string
		phase remediationv1alpha1.IncidentPhase
	}{
		{name: "resolved is terminal", phase: remediationv1alpha1.PhaseResolved},
		{name: "failed is terminal", phase: remediationv1alpha1.PhaseFailed},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var funcs interceptor.Funcs
			writes := countStatusWrites(&funcs)
			r := newTestIncidentReconciler(t, funcs, newTestIncident(tt.phase))

			res, err := reconcileIncident(t, r)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if res != (ctrl.Result{}) {
				t.Errorf("result = %+v, want empty", res)
			}
			if *writes != 0 {
				t.Errorf("status writes = %d, want 0", *writes)
			}
			if got := getIncident(t, r).Status.Phase; got != tt.phase {
				t.Errorf("phase = %q, want %q", got, tt.phase)
			}
		})
	}
}

func TestIncidentReconcile_Detected(t *testing.T) {
	tests := []struct {
		name        string
		policy      *remediationv1alpha1.RemediationPolicy
		deployment  *appsv1.Deployment
		wantPhase   remediationv1alpha1.IncidentPhase
		wantReason  string
		wantAttempt int32
	}{
		{
			name:        "policy in Auto and target exist",
			policy:      newTestPolicy(remediationv1alpha1.ModeAuto),
			deployment:  newTestDeployment(),
			wantPhase:   remediationv1alpha1.PhaseCollecting,
			wantReason:  testNoCondition,
			wantAttempt: testInitialAttempt,
		},
		{
			name:       "policy not found",
			deployment: newTestDeployment(),
			wantPhase:  remediationv1alpha1.PhaseFailed,
			wantReason: ReasonPolicyNotFound,
		},
		{
			name:       "policy in DryRun",
			policy:     newTestPolicy(remediationv1alpha1.ModeDryRun),
			deployment: newTestDeployment(),
			wantPhase:  remediationv1alpha1.PhaseFailed,
			wantReason: ReasonModeNotSupported,
		},
		{
			name:       "policy in Approval",
			policy:     newTestPolicy(remediationv1alpha1.ModeApproval),
			deployment: newTestDeployment(),
			wantPhase:  remediationv1alpha1.PhaseFailed,
			wantReason: ReasonModeNotSupported,
		},
		{
			name:       "target deployment not found",
			policy:     newTestPolicy(remediationv1alpha1.ModeAuto),
			wantPhase:  remediationv1alpha1.PhaseFailed,
			wantReason: ReasonTargetNotFound,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			objs := []client.Object{newTestIncident(remediationv1alpha1.PhaseDetected)}
			if tt.policy != nil {
				objs = append(objs, tt.policy)
			}
			if tt.deployment != nil {
				objs = append(objs, tt.deployment)
			}

			var funcs interceptor.Funcs
			writes := countStatusWrites(&funcs)
			r := newTestIncidentReconciler(t, funcs, objs...)

			res, err := reconcileIncident(t, r)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if res != (ctrl.Result{}) {
				t.Errorf("result = %+v, want empty", res)
			}
			if *writes != 1 {
				t.Errorf("status writes = %d, want 1", *writes)
			}

			after := getIncident(t, r)
			if after.Status.Phase != tt.wantPhase {
				t.Errorf("phase = %q, want %q", after.Status.Phase, tt.wantPhase)
			}
			if got := failedReason(after); got != tt.wantReason {
				t.Errorf("Failed condition reason = %q, want %q", got, tt.wantReason)
			}
			if after.Status.Attempt != tt.wantAttempt {
				t.Errorf("attempt = %d, want %d", after.Status.Attempt, tt.wantAttempt)
			}
			if after.Status.ObservedGeneration != testGeneration {
				t.Errorf("observedGeneration = %d, want %d", after.Status.ObservedGeneration, testGeneration)
			}
		})
	}
}

func TestIncidentReconcile_DetectedGetErrors(t *testing.T) {
	errBoom := errors.New("boom")

	tests := []struct {
		name   string
		failOn client.Object
	}{
		{name: "policy get fails", failOn: &remediationv1alpha1.RemediationPolicy{}},
		{name: "deployment get fails", failOn: &appsv1.Deployment{}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var funcs interceptor.Funcs
			writes := countStatusWrites(&funcs)
			funcs.Get = func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
				if sameType(obj, tt.failOn) {
					return errBoom
				}
				return c.Get(ctx, key, obj, opts...)
			}
			r := newTestIncidentReconciler(t, funcs,
				newTestIncident(remediationv1alpha1.PhaseDetected),
				newTestPolicy(remediationv1alpha1.ModeAuto),
				newTestDeployment(),
			)

			if _, err := reconcileIncident(t, r); !errors.Is(err, errBoom) {
				t.Fatalf("err = %v, want %v", err, errBoom)
			}
			if *writes != 0 {
				t.Errorf("status writes = %d, want 0", *writes)
			}
			if got := getIncident(t, r).Status.Phase; got != remediationv1alpha1.PhaseDetected {
				t.Errorf("phase = %q, want %q", got, remediationv1alpha1.PhaseDetected)
			}
		})
	}
}

func sameType(a, b client.Object) bool {
	switch b.(type) {
	case *remediationv1alpha1.RemediationPolicy:
		_, ok := a.(*remediationv1alpha1.RemediationPolicy)
		return ok
	case *appsv1.Deployment:
		_, ok := a.(*appsv1.Deployment)
		return ok
	}
	return false
}

func TestIncidentReconcile_NotFound(t *testing.T) {
	r := newTestIncidentReconciler(t, interceptor.Funcs{})

	res, err := reconcileIncident(t, r)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if res != (ctrl.Result{}) {
		t.Errorf("result = %+v, want empty", res)
	}
}

func TestIncidentReconcile_StatusUpdateErrors(t *testing.T) {
	incidentsGR := schema.GroupResource{
		Group:    remediationv1alpha1.GroupVersion.Group,
		Resource: "incidents",
	}
	errBoom := errors.New("boom")

	tests := []struct {
		name      string
		updateErr error
		wantErr   bool
	}{
		{
			name:      "conflict is swallowed",
			updateErr: apierrors.NewConflict(incidentsGR, testIncidentName, errors.New("stale resourceVersion")),
			wantErr:   false,
		},
		{
			name:      "other errors are returned",
			updateErr: errBoom,
			wantErr:   true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			funcs := interceptor.Funcs{
				SubResourceUpdate: func(context.Context, client.Client, string, client.Object, ...client.SubResourceUpdateOption) error {
					return tt.updateErr
				},
			}
			r := newTestIncidentReconciler(t, funcs, newTestIncident(""))

			res, err := reconcileIncident(t, r)
			if (err != nil) != tt.wantErr {
				t.Fatalf("err = %v, wantErr %v", err, tt.wantErr)
			}
			if res != (ctrl.Result{}) {
				t.Errorf("result = %+v, want empty", res)
			}
			// The interceptor rejected the write, so the stored phase stays empty.
			if got := getIncident(t, r).Status.Phase; got != "" {
				t.Errorf("phase = %q, want empty", got)
			}
		})
	}
}

func TestFailIncidentSetsCompletedAt(t *testing.T) {
	inc := newTestIncident(remediationv1alpha1.PhaseDetected)

	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)

	failIncident(inc, now, ReasonTargetNotFound, "gone")

	if inc.Status.CompletedAt == nil || !inc.Status.CompletedAt.Time.Equal(now) {
		t.Fatalf("completedAt = %v, want %v", inc.Status.CompletedAt, now)
	}
}
