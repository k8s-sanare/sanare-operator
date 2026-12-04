package controller

import (
	"bytes"
	"strings"
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	remediationv1alpha1 "github.com/k8s-sanare/sanare-operator/api/v1alpha1"
)

const (
	testDeploymentUID = types.UID("deployment-uid")
	testOldRSName     = "web-old"
	testOldRSUID      = types.UID("rs-old-uid")
	testNewRSName     = "web-new"
	testNewRSUID      = types.UID("rs-new-uid")
	testPodName       = "web-new-abcde"
	testPodUID        = types.UID("pod-uid")
	testContainerName = "app"
	testOldImage      = "nginx:1.27"
	testBrokenImage   = "nginx:no-such-tag"
	testFakeLogs      = "fake logs"
)

var testPodLabels = map[string]string{"app": "web"}

func newTestPodTemplate(image string) corev1.PodTemplateSpec {
	return corev1.PodTemplateSpec{
		ObjectMeta: metav1.ObjectMeta{Labels: testPodLabels},
		Spec: corev1.PodSpec{
			Containers: []corev1.Container{{Name: testContainerName, Image: image}},
		},
	}
}

func newCollectDeployment() *appsv1.Deployment {
	return &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{
			Name:      testDeploymentName,
			Namespace: testNamespace,
			UID:       testDeploymentUID,
		},
		Spec: appsv1.DeploymentSpec{
			Selector: &metav1.LabelSelector{MatchLabels: testPodLabels},
			Template: newTestPodTemplate(testBrokenImage),
		},
	}
}

func newCollectReplicaSet(dep *appsv1.Deployment, name string, uid types.UID, revision, image string) *appsv1.ReplicaSet {
	return &appsv1.ReplicaSet{
		ObjectMeta: metav1.ObjectMeta{
			Name:            name,
			Namespace:       testNamespace,
			UID:             uid,
			Labels:          testPodLabels,
			Annotations:     map[string]string{revisionAnnotation: revision},
			OwnerReferences: []metav1.OwnerReference{*metav1.NewControllerRef(dep, appsv1.SchemeGroupVersion.WithKind("Deployment"))},
		},
		Spec: appsv1.ReplicaSetSpec{
			Selector: &metav1.LabelSelector{MatchLabels: testPodLabels},
			Template: newTestPodTemplate(image),
		},
	}
}

func newCollectPod(rs *appsv1.ReplicaSet, state corev1.ContainerState, restarts int32) *corev1.Pod {
	return &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name:            testPodName,
			Namespace:       testNamespace,
			UID:             testPodUID,
			Labels:          testPodLabels,
			OwnerReferences: []metav1.OwnerReference{*metav1.NewControllerRef(rs, appsv1.SchemeGroupVersion.WithKind("ReplicaSet"))},
		},
		Status: corev1.PodStatus{
			Phase: corev1.PodPending,
			ContainerStatuses: []corev1.ContainerStatus{{
				Name:         testContainerName,
				State:        state,
				RestartCount: restarts,
			}},
		},
	}
}

func newCollectEvent(name string, involved types.UID, reason, message string, at time.Time) *corev1.Event {
	return &corev1.Event{
		ObjectMeta:     metav1.ObjectMeta{Name: name, Namespace: testNamespace},
		InvolvedObject: corev1.ObjectReference{Kind: "Pod", Name: testPodName, Namespace: testNamespace, UID: involved},
		Type:           corev1.EventTypeWarning,
		Reason:         reason,
		Message:        message,
		Count:          1,
		LastTimestamp:  metav1.NewTime(at),
	}
}

func waitingState(reason string) corev1.ContainerState {
	return corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{Reason: reason}}
}

func newCollectingIncident() *remediationv1alpha1.Incident {
	inc := newTestIncident(remediationv1alpha1.PhaseCollecting)
	inc.Status.Attempt = testInitialAttempt
	return inc
}

func fragmentIDs(fragments []Fragment) []string {
	ids := make([]string, 0, len(fragments))
	for _, f := range fragments {
		ids = append(ids, f.ID)
	}
	return ids
}

func findFragment(fragments []Fragment, id string) (Fragment, bool) {
	for _, f := range fragments {
		if f.ID == id {
			return f, true
		}
	}
	return Fragment{}, false
}

func storedContext(t *testing.T, r *IncidentReconciler) IncidentContext {
	t.Helper()
	c, ok := r.Contexts.Get(testIncidentKey, testIncidentUID, testInitialAttempt)
	if !ok {
		t.Fatalf("no context stored for %s attempt %d", testIncidentKey, testInitialAttempt)
	}
	return c
}

func TestIncidentReconcile_CollectingImagePull(t *testing.T) {
	dep := newCollectDeployment()
	oldRS := newCollectReplicaSet(dep, testOldRSName, testOldRSUID, "1", testOldImage)
	newRS := newCollectReplicaSet(dep, testNewRSName, testNewRSUID, "2", testBrokenImage)
	pod := newCollectPod(newRS, waitingState("ImagePullBackOff"), 0)
	now := time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC)

	var funcs interceptor.Funcs
	writes := countStatusWrites(&funcs)
	r := newTestIncidentReconciler(t, funcs,
		newCollectingIncident(), dep, oldRS, newRS, pod,
		newCollectEvent("ev-2", testPodUID, "Failed", "Error: ImagePullBackOff", now.Add(time.Minute)),
		newCollectEvent("ev-1", testPodUID, "Failed", "Failed to pull image", now),
		newCollectEvent("ev-other", types.UID("other-pod"), "Failed", "unrelated", now),
	)

	if _, err := reconcileIncident(t, r); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if *writes != 1 {
		t.Errorf("status writes = %d, want 1", *writes)
	}
	if got := getIncident(t, r).Status.Phase; got != remediationv1alpha1.PhaseSanitizing {
		t.Fatalf("phase = %q, want %q", got, remediationv1alpha1.PhaseSanitizing)
	}

	fragments := storedContext(t, r).Fragments
	wantIDs := []string{
		"deployment/" + testDeploymentName,
		"replicaset/" + testNewRSName,
		"replicaset/" + testOldRSName,
		"pod/" + testPodName + "/status",
		"pod/" + testPodName + "/events",
	}
	if got := fragmentIDs(fragments); strings.Join(got, ",") != strings.Join(wantIDs, ",") {
		t.Fatalf("fragment IDs = %v, want %v", got, wantIDs)
	}

	// The rules analyzer takes the image of the previous revision from the context.
	oldRSFragment, _ := findFragment(fragments, "replicaset/"+testOldRSName)
	if !bytes.Contains(oldRSFragment.Content, []byte(testOldImage)) {
		t.Errorf("previous revision fragment does not contain %q: %s", testOldImage, oldRSFragment.Content)
	}

	events, _ := findFragment(fragments, "pod/"+testPodName+"/events")
	lines := strings.Split(strings.TrimSpace(string(events.Content)), "\n")
	if len(lines) != 2 {
		t.Fatalf("event lines = %d, want 2: %q", len(lines), events.Content)
	}
	if !strings.Contains(lines[0], "Failed to pull image") || !strings.Contains(lines[1], "Error: ImagePullBackOff") {
		t.Errorf("events are not in chronological order: %q", lines)
	}
	if bytes.Contains(events.Content, []byte("unrelated")) {
		t.Errorf("events of another object leaked into the fragment: %q", events.Content)
	}
}

func TestIncidentReconcile_CollectingCrashLoopReadsPreviousLogs(t *testing.T) {
	dep := newCollectDeployment()
	rs := newCollectReplicaSet(dep, testNewRSName, testNewRSUID, "1", testBrokenImage)
	pod := newCollectPod(rs, waitingState("CrashLoopBackOff"), 3)

	r := newTestIncidentReconciler(t, interceptor.Funcs{}, newCollectingIncident(), dep, rs, pod)

	if _, err := reconcileIncident(t, r); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	logID := "pod/" + testPodName + "/" + testContainerName + "/log/previous"
	f, ok := findFragment(storedContext(t, r).Fragments, logID)
	if !ok {
		t.Fatalf("no fragment %q", logID)
	}
	if f.Kind != FragmentKindLog || string(f.Content) != testFakeLogs {
		t.Errorf("log fragment = {%s %q}, want {%s %q}", f.Kind, f.Content, FragmentKindLog, testFakeLogs)
	}
}

func TestIncidentReconcile_CollectingFailures(t *testing.T) {
	dep := newCollectDeployment()
	rs := newCollectReplicaSet(dep, testNewRSName, testNewRSUID, "1", testOldImage)
	healthyPod := newCollectPod(rs, corev1.ContainerState{Running: &corev1.ContainerStateRunning{}}, 0)

	tests := []struct {
		name       string
		objs       []client.Object
		wantReason string
	}{
		{
			name:       "target deployment deleted",
			objs:       []client.Object{newCollectingIncident()},
			wantReason: ReasonTargetNotFound,
		},
		{
			name:       "pods recovered on their own",
			objs:       []client.Object{newCollectingIncident(), dep, rs, healthyPod},
			wantReason: ReasonNoFailingPods,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := newTestIncidentReconciler(t, interceptor.Funcs{}, tt.objs...)

			if _, err := reconcileIncident(t, r); err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			after := getIncident(t, r)
			if after.Status.Phase != remediationv1alpha1.PhaseFailed {
				t.Errorf("phase = %q, want %q", after.Status.Phase, remediationv1alpha1.PhaseFailed)
			}
			if got := failedReason(after); got != tt.wantReason {
				t.Errorf("Failed condition reason = %q, want %q", got, tt.wantReason)
			}
			if r.Contexts.Len() != 0 {
				t.Errorf("context stored for a failed incident")
			}
		})
	}
}

func TestIncidentReconcile_TerminalAndDeletedIncidentDropContext(t *testing.T) {
	tests := []struct {
		name string
		objs []client.Object
	}{
		{name: "incident failed", objs: []client.Object{newTestIncident(remediationv1alpha1.PhaseFailed)}},
		{name: "incident deleted"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := newTestIncidentReconciler(t, interceptor.Funcs{}, tt.objs...)
			r.Contexts.Put(testIncidentKey, IncidentContext{UID: testIncidentUID, Attempt: testInitialAttempt})

			if _, err := reconcileIncident(t, r); err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if r.Contexts.Len() != 0 {
				t.Errorf("context was not removed")
			}
		})
	}
}

func TestDeploymentFragmentTrimsMetadata(t *testing.T) {
	dep := newCollectDeployment()
	dep.Annotations = map[string]string{
		corev1.LastAppliedConfigAnnotation: `{"env":"inline-secret"}`,
		"team":                             "payments",
	}
	dep.ManagedFields = []metav1.ManagedFieldsEntry{{Manager: "kubectl", Operation: metav1.ManagedFieldsOperationApply}}

	f, err := deploymentFragment(dep)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	for _, forbidden := range []string{"managedFields", "last-applied-configuration", "inline-secret"} {
		if bytes.Contains(f.Content, []byte(forbidden)) {
			t.Errorf("fragment contains %q: %s", forbidden, f.Content)
		}
	}
	for _, kept := range []string{`"kind":"Deployment"`, "payments", testBrokenImage} {
		if !bytes.Contains(f.Content, []byte(kept)) {
			t.Errorf("fragment does not contain %q: %s", kept, f.Content)
		}
	}
	if len(dep.ManagedFields) == 0 || dep.Annotations[corev1.LastAppliedConfigAnnotation] == "" {
		t.Errorf("source Deployment was modified")
	}
}

func TestLogSource(t *testing.T) {
	tests := []struct {
		name         string
		status       corev1.ContainerStatus
		wantPrevious bool
		wantOK       bool
	}{
		{name: "never started", status: corev1.ContainerStatus{State: waitingState("ImagePullBackOff")}},
		{name: "restarted", status: corev1.ContainerStatus{State: waitingState("CrashLoopBackOff"), RestartCount: 2}, wantPrevious: true, wantOK: true},
		{name: "running first time", status: corev1.ContainerStatus{State: corev1.ContainerState{Running: &corev1.ContainerStateRunning{}}}, wantOK: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			previous, ok := logSource(tt.status)
			if previous != tt.wantPrevious || ok != tt.wantOK {
				t.Errorf("logSource = (%v, %v), want (%v, %v)", previous, ok, tt.wantPrevious, tt.wantOK)
			}
		})
	}
}

func TestApplyBudget(t *testing.T) {
	t.Run("fragment count", func(t *testing.T) {
		fragments := make([]Fragment, maxFragments+5)
		if got := len(applyBudget(fragments)); got != maxFragments {
			t.Errorf("kept %d fragments, want %d", got, maxFragments)
		}
	})

	t.Run("bytes", func(t *testing.T) {
		fragments := []Fragment{
			{ID: "manifest", Content: make([]byte, maxContextBytes-10)},
			{ID: "big-log", Content: make([]byte, 100)},
			{ID: "small-log", Content: make([]byte, 5)},
		}
		got := fragmentIDs(applyBudget(fragments))
		want := []string{"manifest", "small-log"}
		if strings.Join(got, ",") != strings.Join(want, ",") {
			t.Errorf("kept %v, want %v", got, want)
		}
	})
}

func TestContextStore(t *testing.T) {
	s := NewContextStore()
	s.Put(testIncidentKey, IncidentContext{UID: testIncidentUID, Attempt: 1, Fragments: []Fragment{{ID: "a"}}})

	if _, ok := s.Get(testIncidentKey, testIncidentUID, 1); !ok {
		t.Errorf("Get with matching UID and attempt returned nothing")
	}
	if _, ok := s.Get(testIncidentKey, testIncidentUID, 2); ok {
		t.Errorf("Get returned context of another attempt")
	}
	if _, ok := s.Get(testIncidentKey, types.UID("recreated"), 1); ok {
		t.Errorf("Get returned context of another object with the same name")
	}

	s.Delete(testIncidentKey)
	s.Delete(testIncidentKey)
	if _, ok := s.Get(testIncidentKey, testIncidentUID, 1); ok || s.Len() != 0 {
		t.Errorf("context is still present after Delete")
	}
}
