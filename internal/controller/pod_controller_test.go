package controller

import (
	"strings"
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	clocktesting "k8s.io/utils/clock/testing"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	"github.com/k8s-sanare/sanare-operator/api/v1alpha1"
)

const (
	testNS           = "default"
	testPodCooldown  = 10 * time.Minute
	testDeployName   = "web"
	testPolicyRef    = "p"
	testFailedReason = "ImagePullBackOff"
)

// t0 is the fixed time of the fake clock in detector tests.
var t0 = time.Date(2026, 11, 1, 12, 0, 0, 0, time.UTC)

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

// newTestReconciler uses the fake client both as the cache and as APIReader,
// with the clock fixed at t0.
func newTestReconciler(t *testing.T, objs ...client.Object) *PodReconciler {
	t.Helper()
	c := fake.NewClientBuilder().WithScheme(newTestScheme(t)).WithObjects(objs...).Build()
	return &PodReconciler{
		Client:    c,
		APIReader: c,
		Scheme:    c.Scheme(),
		Clock:     clocktesting.NewFakePassiveClock(t0),
	}
}

func waiting(reason string) corev1.ContainerStatus {
	return corev1.ContainerStatus{State: corev1.ContainerState{
		Waiting: &corev1.ContainerStateWaiting{Reason: reason},
	}}
}

func podWith(cs ...corev1.ContainerStatus) corev1.Pod {
	return corev1.Pod{Status: corev1.PodStatus{ContainerStatuses: cs}}
}

// testDeployment sets labels on the pod template only, with empty
// metadata.labels, as in the test bench manifests.
func testDeployment(name string, templateLabels map[string]string) *appsv1.Deployment {
	return &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: testNS, UID: types.UID("uid-dep-" + name)},
		Spec: appsv1.DeploymentSpec{
			Template: corev1.PodTemplateSpec{
				ObjectMeta: metav1.ObjectMeta{Labels: templateLabels},
			},
		},
	}
}

func testReplicaSetOf(dep *appsv1.Deployment) *appsv1.ReplicaSet {
	return &appsv1.ReplicaSet{ObjectMeta: metav1.ObjectMeta{
		Name:      dep.Name + "-rs",
		Namespace: testNS,
		UID:       types.UID("uid-rs-" + dep.Name),
		OwnerReferences: []metav1.OwnerReference{
			*metav1.NewControllerRef(dep, appsv1.SchemeGroupVersion.WithKind("Deployment")),
		},
	}}
}

func testFailingPodOf(rs *appsv1.ReplicaSet) *corev1.Pod {
	pod := podWith(waiting(testFailedReason))
	pod.ObjectMeta = metav1.ObjectMeta{
		Name:      rs.Name + "-pod",
		Namespace: testNS,
		OwnerReferences: []metav1.OwnerReference{
			*metav1.NewControllerRef(rs, appsv1.SchemeGroupVersion.WithKind("ReplicaSet")),
		},
	}
	return &pod
}

func testPolicy(name, ns string, created time.Time, sel metav1.LabelSelector) *v1alpha1.RemediationPolicy {
	return &v1alpha1.RemediationPolicy{
		ObjectMeta: metav1.ObjectMeta{
			Name: name, Namespace: ns, CreationTimestamp: metav1.NewTime(created),
		},
		Spec: v1alpha1.RemediationPolicySpec{TargetSelector: sel},
	}
}

func testPolicyWithCooldown(cooldown time.Duration) *v1alpha1.RemediationPolicy {
	p := testPolicy(testPolicyRef, testNS, t0, metav1.LabelSelector{})
	p.Spec.Cooldown = &metav1.Duration{Duration: cooldown}
	return p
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

func completedAt(inc *v1alpha1.Incident, at time.Time) *v1alpha1.Incident {
	ts := metav1.NewTime(at)
	inc.Status.CompletedAt = &ts
	return inc
}

func createdAt(inc *v1alpha1.Incident, at time.Time) *v1alpha1.Incident {
	inc.CreationTimestamp = metav1.NewTime(at)
	return inc
}

// ---------- podFailureReason ----------

func TestPodFailureReason(t *testing.T) {
	oom := waiting("CrashLoopBackOff")
	oom.LastTerminationState.Terminated = &corev1.ContainerStateTerminated{Reason: "OOMKilled"}

	oomNoLoop := corev1.ContainerStatus{State: corev1.ContainerState{
		Terminated: &corev1.ContainerStateTerminated{Reason: "OOMKilled"},
	}}
	running := corev1.ContainerStatus{State: corev1.ContainerState{
		Running: &corev1.ContainerStateRunning{},
	}}
	terminating := podWith(waiting("CrashLoopBackOff"))
	now := metav1.NewTime(t0)
	terminating.DeletionTimestamp = &now

	tests := []struct {
		name       string
		pod        corev1.Pod
		wantReason v1alpha1.Reason
		wantFailed bool
	}{
		{name: "no statuses", pod: corev1.Pod{}},
		{name: "running", pod: podWith(running)},
		{name: "crashloop", pod: podWith(waiting("CrashLoopBackOff")), wantReason: v1alpha1.ReasonCrashLoopBackOff, wantFailed: true},
		{name: "oom in crashloop", pod: podWith(oom), wantReason: v1alpha1.ReasonOOMKilled, wantFailed: true},
		{name: "oom without crashloop", pod: podWith(oomNoLoop)},
		{name: "errimagepull", pod: podWith(waiting("ErrImagePull")), wantReason: v1alpha1.ReasonImagePullBackOff, wantFailed: true},
		{name: "imagepullbackoff", pod: podWith(waiting("ImagePullBackOff")), wantReason: v1alpha1.ReasonImagePullBackOff, wantFailed: true},
		{name: "invalid image name", pod: podWith(waiting("InvalidImageName")), wantReason: v1alpha1.ReasonImagePullBackOff, wantFailed: true},
		{name: "config error", pod: podWith(waiting("CreateContainerConfigError")), wantReason: v1alpha1.ReasonCreateContainerConfigError, wantFailed: true},
		{name: "untracked waiting reason", pod: podWith(waiting("ContainerCreating"))},
		{name: "untracked CreateContainerError", pod: podWith(waiting("CreateContainerError"))},
		{name: "second container fails", pod: podWith(running, waiting("CrashLoopBackOff")), wantReason: v1alpha1.ReasonCrashLoopBackOff, wantFailed: true},
		{
			name: "init container crashloop",
			pod: corev1.Pod{Status: corev1.PodStatus{
				InitContainerStatuses: []corev1.ContainerStatus{waiting("CrashLoopBackOff")},
			}},
			wantReason: v1alpha1.ReasonCrashLoopBackOff,
			wantFailed: true,
		},
		{name: "terminating", pod: terminating},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			reason, failed := podFailureReason(&tt.pod)
			if reason != tt.wantReason || failed != tt.wantFailed {
				t.Errorf("podFailureReason() = (%q, %v), want (%q, %v)", reason, failed, tt.wantReason, tt.wantFailed)
			}
		})
	}
}

// ---------- ownerDeployment ----------

func TestOwnerDeployment(t *testing.T) {
	dep := testDeployment(testDeployName, map[string]string{"app": "web"})
	rs := testReplicaSetOf(dep)
	orphanRS := &appsv1.ReplicaSet{ObjectMeta: metav1.ObjectMeta{Name: "orphan", Namespace: testNS, UID: "uid-orphan"}}
	missingRS := &appsv1.ReplicaSet{ObjectMeta: metav1.ObjectMeta{Name: "gone", Namespace: testNS, UID: "uid-gone"}}
	sts := &appsv1.StatefulSet{ObjectMeta: metav1.ObjectMeta{Name: "db", Namespace: testNS, UID: "uid-sts"}}

	podOwnedBy := func(owner metav1.Object, kind string) *corev1.Pod {
		return &corev1.Pod{ObjectMeta: metav1.ObjectMeta{
			Name:      "p",
			Namespace: testNS,
			OwnerReferences: []metav1.OwnerReference{
				*metav1.NewControllerRef(owner, appsv1.SchemeGroupVersion.WithKind(kind)),
			},
		}}
	}

	r := newTestReconciler(t, dep, rs, orphanRS)

	tests := []struct {
		name    string
		pod     *corev1.Pod
		wantDep string // empty means nil
	}{
		{name: "pod -> rs -> deployment", pod: podOwnedBy(rs, "ReplicaSet"), wantDep: testDeployName},
		{name: "bare pod", pod: &corev1.Pod{}},
		{name: "owned by statefulset", pod: podOwnedBy(sts, "StatefulSet")},
		{name: "rs without owner", pod: podOwnedBy(orphanRS, "ReplicaSet")},
		{name: "rs not found", pod: podOwnedBy(missingRS, "ReplicaSet")},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := r.ownerDeployment(t.Context(), tt.pod)
			if err != nil {
				t.Fatalf("ownerDeployment() error = %v", err)
			}
			gotName := ""
			if got != nil {
				gotName = got.Name
			}
			if gotName != tt.wantDep {
				t.Errorf("ownerDeployment() = %q, want %q", gotName, tt.wantDep)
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
		{name: "a created earlier", a: p("z", t0), b: p("a", t0.Add(time.Second)), want: true},
		{name: "a created later", a: p("a", t0.Add(time.Second)), b: p("z", t0), want: false},
		{name: "same time, a name smaller", a: p("a", t0), b: p("b", t0), want: true},
		{name: "same time, a name bigger", a: p("b", t0), b: p("a", t0), want: false},
		{name: "same object", a: p("a", t0), b: p("a", t0), want: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := olderPolicy(tt.a, tt.b); got != tt.want {
				t.Errorf("olderPolicy() = %v, want %v", got, tt.want)
			}
		})
	}
}

// ---------- matchingPolicy ----------

func TestMatchingPolicy(t *testing.T) {
	dep := testDeployment(testDeployName, map[string]string{"app": "web", "tier": "front"})
	matchWeb := metav1.LabelSelector{MatchLabels: map[string]string{"app": "web"}}
	matchOther := metav1.LabelSelector{MatchLabels: map[string]string{"app": "db"}}
	invalid := metav1.LabelSelector{MatchExpressions: []metav1.LabelSelectorRequirement{
		{Key: "app", Operator: "Bogus", Values: []string{"web"}},
	}}

	tests := []struct {
		name     string
		policies []client.Object
		want     string // empty means nil
	}{
		{name: "no policies"},
		{name: "selector does not match", policies: []client.Object{testPolicy("p", testNS, t0, matchOther)}},
		{name: "matches template labels", policies: []client.Object{testPolicy("p", testNS, t0, matchWeb)}, want: "p"},
		{name: "empty selector matches whole namespace", policies: []client.Object{testPolicy("all", testNS, t0, metav1.LabelSelector{})}, want: "all"},
		{name: "policy in other namespace ignored", policies: []client.Object{testPolicy("p", "other", t0, matchWeb)}},
		{
			name: "oldest wins",
			policies: []client.Object{
				testPolicy("new", testNS, t0.Add(time.Hour), matchWeb),
				testPolicy("old", testNS, t0, metav1.LabelSelector{}),
			},
			want: "old",
		},
		{
			name: "same timestamp, name tie-break",
			policies: []client.Object{
				testPolicy("b", testNS, t0, matchWeb),
				testPolicy("a", testNS, t0, matchWeb),
			},
			want: "a",
		},
		{
			name: "invalid selector skipped",
			policies: []client.Object{
				testPolicy("broken", testNS, t0, invalid),
				testPolicy("ok", testNS, t0.Add(time.Hour), matchWeb),
			},
			want: "ok",
		},
		{name: "only invalid selector", policies: []client.Object{testPolicy("broken", testNS, t0, invalid)}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := newTestReconciler(t, tt.policies...)
			got, err := r.matchingPolicy(t.Context(), dep)
			if err != nil {
				t.Fatalf("matchingPolicy() error = %v", err)
			}
			gotName := ""
			if got != nil {
				gotName = got.Name
			}
			if gotName != tt.want {
				t.Errorf("matchingPolicy() = %q, want %q", gotName, tt.want)
			}
		})
	}
}

// ---------- summarizeIncidents ----------

func TestSummarizeIncidents(t *testing.T) {
	tests := []struct {
		name              string
		incidents         []*v1alpha1.Incident
		wantActive        string
		wantLastCompleted time.Time
	}{
		{name: "no incidents"},
		{
			name: "active incident wins",
			incidents: []*v1alpha1.Incident{
				completedAt(testIncident("done", testDeployName, v1alpha1.PhaseFailed), t0),
				testIncident("running", testDeployName, v1alpha1.PhaseSanitizing),
			},
			wantActive: "running",
		},
		{
			name:       "empty phase is active",
			incidents:  []*v1alpha1.Incident{testIncident("new", testDeployName, "")},
			wantActive: "new",
		},
		{
			name: "latest completion among terminal incidents",
			incidents: []*v1alpha1.Incident{
				completedAt(testIncident("failed-late", testDeployName, v1alpha1.PhaseFailed), t0.Add(30*time.Minute)),
				completedAt(testIncident("resolved-early", testDeployName, v1alpha1.PhaseResolved), t0.Add(10*time.Minute)),
			},
			wantLastCompleted: t0.Add(30 * time.Minute),
		},
		{
			name: "missing completedAt falls back to creation time",
			incidents: []*v1alpha1.Incident{
				createdAt(testIncident("legacy", testDeployName, v1alpha1.PhaseFailed), t0.Add(20*time.Minute)),
			},
			wantLastCompleted: t0.Add(20 * time.Minute),
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			incidents := make([]v1alpha1.Incident, 0, len(tt.incidents))
			for _, inc := range tt.incidents {
				incidents = append(incidents, *inc)
			}

			active, lastCompleted := summarizeIncidents(incidents)

			gotActive := ""
			if active != nil {
				gotActive = active.Name
			}
			if gotActive != tt.wantActive {
				t.Errorf("active = %q, want %q", gotActive, tt.wantActive)
			}
			if !lastCompleted.Equal(tt.wantLastCompleted) {
				t.Errorf("lastCompleted = %v, want %v", lastCompleted, tt.wantLastCompleted)
			}
		})
	}
}

// ---------- cooldownRemaining / policyCooldown ----------

func TestCooldownRemaining(t *testing.T) {
	tests := []struct {
		name          string
		lastCompleted time.Time
		want          time.Duration
	}{
		{name: "never completed"},
		{name: "completed a minute ago", lastCompleted: t0.Add(-time.Minute), want: 9 * time.Minute},
		{name: "cooldown just ended", lastCompleted: t0.Add(-testPodCooldown)},
		{name: "completed long ago", lastCompleted: t0.Add(-time.Hour)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := cooldownRemaining(tt.lastCompleted, testPodCooldown, t0); got != tt.want {
				t.Errorf("cooldownRemaining() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestPolicyCooldown(t *testing.T) {
	tests := []struct {
		name     string
		cooldown *metav1.Duration
		want     time.Duration
	}{
		{name: "unset falls back to default", want: defaultCooldown},
		{name: "explicit value", cooldown: &metav1.Duration{Duration: time.Minute}, want: time.Minute},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			policy := testPolicy(testPolicyRef, testNS, t0, metav1.LabelSelector{})
			policy.Spec.Cooldown = tt.cooldown
			if got := policyCooldown(policy); got != tt.want {
				t.Errorf("policyCooldown() = %v, want %v", got, tt.want)
			}
		})
	}
}

// ---------- createIncident ----------

func TestCreateIncident(t *testing.T) {
	dep := testDeployment(testDeployName, map[string]string{"app": "web"})
	policy := testPolicy(testPolicyRef, testNS, t0, metav1.LabelSelector{})
	r := newTestReconciler(t)

	inc, err := r.createIncident(t.Context(), dep, policy, v1alpha1.ReasonImagePullBackOff)
	if err != nil {
		t.Fatalf("createIncident() error = %v", err)
	}
	if !strings.HasPrefix(inc.Name, testDeployName+"-") {
		t.Errorf("name = %q, want prefix %q", inc.Name, testDeployName+"-")
	}
	if got := inc.Labels[LabelTarget]; got != testDeployName {
		t.Errorf("label %s = %q, want %q", LabelTarget, got, testDeployName)
	}
	want := v1alpha1.IncidentSpec{
		TargetRef:  testDeployName,
		PolicyRef:  testPolicyRef,
		Reason:     v1alpha1.ReasonImagePullBackOff,
		DetectedAt: metav1.NewMicroTime(t0),
	}
	if inc.Spec.TargetRef != want.TargetRef || inc.Spec.PolicyRef != want.PolicyRef ||
		inc.Spec.Reason != want.Reason || !inc.Spec.DetectedAt.Equal(&want.DetectedAt) {
		t.Errorf("spec = %+v, want %+v", inc.Spec, want)
	}
}

// ---------- Reconcile ----------

func TestPodReconcile(t *testing.T) {
	tests := []struct {
		name             string
		objs             []client.Object
		wantIncidents    int
		wantRequeueAfter time.Duration
	}{
		{
			name: "no policy, no incident",
		},
		{
			name:          "creates incident",
			objs:          []client.Object{testPolicyWithCooldown(testPodCooldown)},
			wantIncidents: 1,
		},
		{
			name: "active incident deduplicates",
			objs: []client.Object{
				testPolicyWithCooldown(testPodCooldown),
				testIncident("web-old", testDeployName, v1alpha1.PhaseSanitizing),
			},
			wantIncidents: 1,
		},
		{
			name: "failed within cooldown waits for the rest of it",
			objs: []client.Object{
				testPolicyWithCooldown(testPodCooldown),
				completedAt(testIncident("web-old", testDeployName, v1alpha1.PhaseFailed), t0.Add(-time.Minute)),
			},
			wantIncidents:    1,
			wantRequeueAfter: 9 * time.Minute,
		},
		{
			name: "resolved within cooldown waits for the rest of it",
			objs: []client.Object{
				testPolicyWithCooldown(testPodCooldown),
				completedAt(testIncident("web-old", testDeployName, v1alpha1.PhaseResolved), t0.Add(-3*time.Minute)),
			},
			wantIncidents:    1,
			wantRequeueAfter: 7 * time.Minute,
		},
		{
			name: "cooldown over creates a new incident",
			objs: []client.Object{
				testPolicyWithCooldown(testPodCooldown),
				completedAt(testIncident("web-old", testDeployName, v1alpha1.PhaseFailed), t0.Add(-11*time.Minute)),
			},
			wantIncidents: 2,
		},
		{
			name: "other deployment's incident is ignored",
			objs: []client.Object{
				testPolicyWithCooldown(testPodCooldown),
				completedAt(testIncident("api-old", "api", v1alpha1.PhaseFailed), t0.Add(-time.Minute)),
			},
			wantIncidents: 2,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dep := testDeployment(testDeployName, map[string]string{"app": "web"})
			rs := testReplicaSetOf(dep)
			pod := testFailingPodOf(rs)
			r := newTestReconciler(t, append([]client.Object{dep, rs, pod}, tt.objs...)...)

			res, err := r.Reconcile(t.Context(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(pod)})
			if err != nil {
				t.Fatalf("Reconcile() error = %v", err)
			}
			if res.RequeueAfter != tt.wantRequeueAfter {
				t.Errorf("RequeueAfter = %v, want %v", res.RequeueAfter, tt.wantRequeueAfter)
			}

			var incidents v1alpha1.IncidentList
			if err := r.List(t.Context(), &incidents, client.InNamespace(testNS)); err != nil {
				t.Fatalf("list incidents: %v", err)
			}
			if len(incidents.Items) != tt.wantIncidents {
				t.Errorf("incidents = %d, want %d", len(incidents.Items), tt.wantIncidents)
			}
		})
	}
}

func TestPodReconcileIgnoresMissingAndHealthyPods(t *testing.T) {
	dep := testDeployment(testDeployName, map[string]string{"app": "web"})
	rs := testReplicaSetOf(dep)
	healthy := testFailingPodOf(rs)
	healthy.Status = corev1.PodStatus{ContainerStatuses: []corev1.ContainerStatus{{
		State: corev1.ContainerState{Running: &corev1.ContainerStateRunning{}},
	}}}
	r := newTestReconciler(t, dep, rs, healthy, testPolicyWithCooldown(testPodCooldown))

	tests := []struct {
		name string
		key  types.NamespacedName
	}{
		{name: "healthy pod", key: client.ObjectKeyFromObject(healthy)},
		{name: "deleted pod", key: types.NamespacedName{Namespace: testNS, Name: "gone"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			res, err := r.Reconcile(t.Context(), ctrl.Request{NamespacedName: tt.key})
			if err != nil {
				t.Fatalf("Reconcile() error = %v", err)
			}
			if res != (ctrl.Result{}) {
				t.Errorf("Reconcile() = %+v, want empty result", res)
			}
			var incidents v1alpha1.IncidentList
			if err := r.List(t.Context(), &incidents); err != nil {
				t.Fatalf("list incidents: %v", err)
			}
			if len(incidents.Items) != 0 {
				t.Errorf("incidents = %d, want 0", len(incidents.Items))
			}
		})
	}
}
