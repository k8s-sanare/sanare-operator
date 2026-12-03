package controller

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/go-logr/logr"
	"github.com/k8s-sanare/sanare-operator/api/v1alpha1"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
)

const testNS = "default"

// ---------- helpers ----------

func newTestScheme(t *testing.T) *runtime.Scheme {
	t.Helper()
	s := runtime.NewScheme()
	if err := clientgoscheme.AddToScheme(s); err != nil {
		t.Fatal(err)
	}
	if err := v1alpha1.AddToScheme(s); err != nil {
		t.Fatal(err)
	}
	return s
}

// newTestReconciler: fake-клиент выступает и кэшем, и APIReader.
func newTestReconciler(t *testing.T, objs ...client.Object) *PodReconciler {
	t.Helper()
	c := fake.NewClientBuilder().WithScheme(newTestScheme(t)).WithObjects(objs...).Build()
	return &PodReconciler{Client: c, APIReader: c, Scheme: c.Scheme()}
}

func waiting(reason string) corev1.ContainerStatus {
	return corev1.ContainerStatus{State: corev1.ContainerState{
		Waiting: &corev1.ContainerStateWaiting{Reason: reason}}}
}

func podWith(cs ...corev1.ContainerStatus) corev1.Pod {
	return corev1.Pod{Status: corev1.PodStatus{ContainerStatuses: cs}}
}

// testDeployment: метки только в шаблоне, metadata.labels пустые — как в манифесте со стенда.
func testDeployment(name string, templateLabels map[string]string) *appsv1.Deployment {
	return &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: testNS, UID: types.UID("uid-" + "dep-" + name)},
		Spec: appsv1.DeploymentSpec{
			Template: corev1.PodTemplateSpec{
				ObjectMeta: metav1.ObjectMeta{Labels: templateLabels},
			},
		},
	}
}

func testPolicy(name, ns string, created time.Time, sel metav1.LabelSelector) *v1alpha1.RemediationPolicy {
	return &v1alpha1.RemediationPolicy{
		ObjectMeta: metav1.ObjectMeta{
			Name: name, Namespace: ns, CreationTimestamp: metav1.NewTime(created),
		},
		Spec: v1alpha1.RemediationPolicySpec{TargetSelector: sel},
	}
}

func testIncident(name, target string, phase v1alpha1.IncidentPhase) *v1alpha1.Incident {
	return &v1alpha1.Incident{
		ObjectMeta: metav1.ObjectMeta{
			Name: name, Namespace: testNS,
			Labels: map[string]string{LabelTarget: target},
		},
		Spec:   v1alpha1.IncidentSpec{TargetRef: target},
		Status: v1alpha1.IncidentStatus{Phase: phase},
	}
}

var t0 = time.Date(2026, 11, 1, 12, 0, 0, 0, time.UTC)

// ---------- getPodFailureReason ----------

func TestGetPodFailureReason(t *testing.T) {
	oom := waiting("CrashLoopBackOff")
	oom.LastTerminationState.Terminated = &corev1.ContainerStateTerminated{Reason: "OOMKilled"}

	oomNoLoop := corev1.ContainerStatus{State: corev1.ContainerState{
		Terminated: &corev1.ContainerStateTerminated{Reason: "OOMKilled"}}}

	running := corev1.ContainerStatus{State: corev1.ContainerState{
		Running: &corev1.ContainerStateRunning{}}}

	now := metav1.Now()

	tests := []struct {
		name   string
		pod    corev1.Pod
		want   v1alpha1.Reason
		failed bool
	}{
		{"no statuses", corev1.Pod{}, "", false},
		{"running", podWith(running), "", false},
		{"crashloop", podWith(waiting("CrashLoopBackOff")), v1alpha1.ReasonCrashLoopBackOff, true},
		{"oom in crashloop", podWith(oom), v1alpha1.ReasonOOMKilled, true},
		{"oom without crashloop", podWith(oomNoLoop), "", false},
		{"errimagepull", podWith(waiting("ErrImagePull")), v1alpha1.ReasonImagePullBackOff, true},
		{"imagepullbackoff", podWith(waiting("ImagePullBackOff")), v1alpha1.ReasonImagePullBackOff, true},
		{"invalid image name", podWith(waiting("InvalidImageName")), v1alpha1.ReasonImagePullBackOff, true},
		{"config error", podWith(waiting("CreateContainerConfigError")), v1alpha1.ReasonCreateContainerConfigError, true},
		{"untracked waiting reason", podWith(waiting("ContainerCreating")), "", false},
		{"untracked CreateContainerError", podWith(waiting("CreateContainerError")), "", false},
		{"second container fails", podWith(running, waiting("CrashLoopBackOff")), v1alpha1.ReasonCrashLoopBackOff, true},
		{"init container crashloop", corev1.Pod{Status: corev1.PodStatus{
			InitContainerStatuses: []corev1.ContainerStatus{waiting("CrashLoopBackOff")}}},
			v1alpha1.ReasonCrashLoopBackOff, true},
		{"terminating", func() corev1.Pod {
			p := podWith(waiting("CrashLoopBackOff"))
			p.DeletionTimestamp = &now
			return p
		}(), "", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, failed := getPodFailureReason(&tt.pod)
			if got != tt.want || failed != tt.failed {
				t.Fatalf("got (%q, %v), want (%q, %v)", got, failed, tt.want, tt.failed)
			}
		})
	}
}

// ---------- getOwnerDeployment ----------

func TestGetOwnerDeployment(t *testing.T) {
	dep := testDeployment("web", map[string]string{"app": "web"})
	rs := &appsv1.ReplicaSet{ObjectMeta: metav1.ObjectMeta{
		Name: "web-abc", Namespace: testNS, UID: "uid-rs",
		OwnerReferences: []metav1.OwnerReference{
			*metav1.NewControllerRef(dep, appsv1.SchemeGroupVersion.WithKind("Deployment"))},
	}}
	orphanRS := &appsv1.ReplicaSet{ObjectMeta: metav1.ObjectMeta{
		Name: "orphan", Namespace: testNS, UID: "uid-orphan"}}
	sts := &appsv1.StatefulSet{ObjectMeta: metav1.ObjectMeta{
		Name: "db", Namespace: testNS, UID: "uid-sts"}}

	podOwnedBy := func(owner metav1.Object, kind string) *corev1.Pod {
		return &corev1.Pod{ObjectMeta: metav1.ObjectMeta{
			Name: "p", Namespace: testNS,
			OwnerReferences: []metav1.OwnerReference{
				*metav1.NewControllerRef(owner, appsv1.SchemeGroupVersion.WithKind(kind))},
		}}
	}
	missingRS := &appsv1.ReplicaSet{ObjectMeta: metav1.ObjectMeta{
		Name: "gone", Namespace: testNS, UID: "uid-gone"}}

	r := newTestReconciler(t, dep, rs, orphanRS)

	tests := []struct {
		name    string
		pod     *corev1.Pod
		wantDep string // "" — ожидаем nil
	}{
		{"pod -> rs -> deployment", podOwnedBy(rs, "ReplicaSet"), "web"},
		{"bare pod", &corev1.Pod{}, ""},
		{"owned by statefulset", podOwnedBy(sts, "StatefulSet"), ""},
		{"rs without owner", podOwnedBy(orphanRS, "ReplicaSet"), ""},
		{"rs not found", podOwnedBy(missingRS, "ReplicaSet"), ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := r.getOwnerDeployment(context.Background(), tt.pod)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			switch {
			case tt.wantDep == "" && got != nil:
				t.Fatalf("want nil, got %q", got.Name)
			case tt.wantDep != "" && (got == nil || got.Name != tt.wantDep):
				t.Fatalf("want %q, got %v", tt.wantDep, got)
			}
		})
	}
}

// ---------- olderPolicy ----------

func TestOlderPolicy(t *testing.T) {
	p := func(name string, ts time.Time) *v1alpha1.RemediationPolicy {
		return testPolicy(name, testNS, ts, metav1.LabelSelector{})
	}
	tests := []struct {
		name string
		a, b *v1alpha1.RemediationPolicy
		want bool
	}{
		{"a created earlier", p("z", t0), p("a", t0.Add(time.Second)), true},
		{"a created later", p("a", t0.Add(time.Second)), p("z", t0), false},
		{"same time, a name smaller", p("a", t0), p("b", t0), true},
		{"same time, a name bigger", p("b", t0), p("a", t0), false},
		{"same object", p("a", t0), p("a", t0), false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := olderPolicy(tt.a, tt.b); got != tt.want {
				t.Fatalf("got %v, want %v", got, tt.want)
			}
		})
	}
}

// ---------- getPolicy ----------

func TestGetPolicy(t *testing.T) {
	dep := testDeployment("web", map[string]string{"app": "web", "tier": "front"})
	matchWeb := metav1.LabelSelector{MatchLabels: map[string]string{"app": "web"}}
	matchOther := metav1.LabelSelector{MatchLabels: map[string]string{"app": "db"}}
	invalid := metav1.LabelSelector{MatchExpressions: []metav1.LabelSelectorRequirement{
		{Key: "app", Operator: "Bogus", Values: []string{"web"}}}}

	tests := []struct {
		name     string
		policies []client.Object
		want     string // "" — ожидаем nil
	}{
		{"no policies", nil, ""},
		{"selector does not match", []client.Object{
			testPolicy("p", testNS, t0, matchOther)}, ""},
		{"matches template labels (metadata.labels empty)", []client.Object{
			testPolicy("p", testNS, t0, matchWeb)}, "p"},
		{"empty selector matches whole namespace", []client.Object{
			testPolicy("all", testNS, t0, metav1.LabelSelector{})}, "all"},
		{"policy in other namespace ignored", []client.Object{
			testPolicy("p", "other", t0, matchWeb)}, ""},
		{"oldest wins", []client.Object{
			testPolicy("new", testNS, t0.Add(time.Hour), matchWeb),
			testPolicy("old", testNS, t0, metav1.LabelSelector{})}, "old"},
		{"same timestamp, name tie-break", []client.Object{
			testPolicy("b", testNS, t0, matchWeb),
			testPolicy("a", testNS, t0, matchWeb)}, "a"},
		{"invalid selector skipped", []client.Object{
			testPolicy("broken", testNS, t0, invalid),
			testPolicy("ok", testNS, t0.Add(time.Hour), matchWeb)}, "ok"},
		{"only invalid selector", []client.Object{
			testPolicy("broken", testNS, t0, invalid)}, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := newTestReconciler(t, tt.policies...)
			got, err := r.getPolicy(context.Background(), dep, logr.Discard())
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			switch {
			case tt.want == "" && got != nil:
				t.Fatalf("want nil, got %q", got.Name)
			case tt.want != "" && (got == nil || got.Name != tt.want):
				t.Fatalf("want %q, got %v", tt.want, got)
			}
		})
	}
}

// ---------- ensureIncident / activeIncident ----------

func TestEnsureIncident(t *testing.T) {
	dep := testDeployment("web", map[string]string{"app": "web"})
	policy := testPolicy("p", testNS, t0, metav1.LabelSelector{})
	ctx := context.Background()

	t.Run("creates incident when none exists", func(t *testing.T) {
		r := newTestReconciler(t)
		inc, created, err := r.ensureIncident(ctx, dep, policy, v1alpha1.ReasonImagePullBackOff)
		if err != nil || !created {
			t.Fatalf("created=%v err=%v", created, err)
		}
		if !strings.HasPrefix(inc.Name, "web-") {
			t.Errorf("name %q: want prefix web-", inc.Name)
		}
		if inc.Labels[LabelTarget] != "web" {
			t.Errorf("label %s = %q, want web", LabelTarget, inc.Labels[LabelTarget])
		}
		if inc.Spec.TargetRef != "web" || inc.Spec.PolicyRef != "p" ||
			inc.Spec.Reason != v1alpha1.ReasonImagePullBackOff || inc.Spec.DetectedAt.IsZero() {
			t.Errorf("unexpected spec: %+v", inc.Spec)
		}
	})

	t.Run("second call is deduplicated", func(t *testing.T) {
		r := newTestReconciler(t)
		first, _, err := r.ensureIncident(ctx, dep, policy, v1alpha1.ReasonCrashLoopBackOff)
		if err != nil {
			t.Fatal(err)
		}
		second, created, err := r.ensureIncident(ctx, dep, policy, v1alpha1.ReasonCrashLoopBackOff)
		if err != nil || created {
			t.Fatalf("created=%v err=%v", created, err)
		}
		if second.Name != first.Name {
			t.Fatalf("got %q, want existing %q", second.Name, first.Name)
		}
		var list v1alpha1.IncidentList
		if err := r.List(ctx, &list); err != nil {
			t.Fatal(err)
		}
		if len(list.Items) != 1 {
			t.Fatalf("want 1 incident, got %d", len(list.Items))
		}
	})

	tests := []struct {
		name        string
		existing    *v1alpha1.Incident
		wantCreated bool
	}{
		{"existing with empty phase is active", testIncident("web-old", "web", ""), false},
		{"existing resolved -> new incident", testIncident("web-old", "web", v1alpha1.PhaseResolved), true},
		{"existing failed -> new incident", testIncident("web-old", "web", v1alpha1.PhaseFailed), true},
		{"other deployment's incident ignored", testIncident("api-old", "api", ""), true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := newTestReconciler(t, tt.existing)
			inc, created, err := r.ensureIncident(ctx, dep, policy, v1alpha1.ReasonCrashLoopBackOff)
			if err != nil {
				t.Fatal(err)
			}
			if created != tt.wantCreated {
				t.Fatalf("created=%v, want %v", created, tt.wantCreated)
			}
			if !created && inc.Name != tt.existing.Name {
				t.Fatalf("returned %q, want existing %q", inc.Name, tt.existing.Name)
			}
		})
	}
}
