package controller

import (
	"bytes"
	"encoding/json"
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
	"github.com/k8s-sanare/sanare-operator/internal/sanitizer"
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

func fragmentIDs(fragments []sanitizer.Fragment) []string {
	ids := make([]string, 0, len(fragments))
	for _, f := range fragments {
		ids = append(ids, f.ID)
	}
	return ids
}

func findFragment(t *testing.T, fragments []sanitizer.Fragment, id string) sanitizer.Fragment {
	t.Helper()
	for _, f := range fragments {
		if f.ID == id {
			return f
		}
	}
	t.Fatalf("no fragment %q among %v", id, fragmentIDs(fragments))
	return sanitizer.Fragment{}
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
	dep.Status.Conditions = []appsv1.DeploymentCondition{{
		Type:   appsv1.DeploymentProgressing,
		Status: corev1.ConditionFalse,
		Reason: "ProgressDeadlineExceeded",
	}}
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
		t.Fatalf("Reconcile() error = %v", err)
	}
	if *writes != 1 {
		t.Errorf("status writes = %d, want 1", *writes)
	}
	if got := getIncident(t, r).Status.Phase; got != remediationv1alpha1.PhaseSanitizing {
		t.Fatalf("phase = %q, want %q", got, remediationv1alpha1.PhaseSanitizing)
	}

	fragments := storedContext(t, r).Raw
	wantIDs := []string{
		"deployment",
		"deployment/conditions",
		"replicaset/0",
		"replicaset/1",
		"pod/0/status",
		"pod/0/events",
	}
	if got := fragmentIDs(fragments); strings.Join(got, ",") != strings.Join(wantIDs, ",") {
		t.Fatalf("fragment IDs = %v, want %v", got, wantIDs)
	}

	t.Run("IDs are valid and carry no names", func(t *testing.T) {
		names := []string{testDeploymentName, testOldRSName, testNewRSName, testPodName, testContainerName}
		for _, f := range fragments {
			if err := sanitizer.ValidateID(f.ID); err != nil {
				t.Errorf("ValidateID(%q) error = %v", f.ID, err)
			}
			for _, name := range names {
				if strings.Contains(f.ID, name) {
					t.Errorf("fragment ID %q contains name %q", f.ID, name)
				}
			}
		}
	})

	t.Run("manifest is a Deployment without status", func(t *testing.T) {
		f := findFragment(t, fragments, "deployment")
		if f.Kind != sanitizer.FragmentKindManifest {
			t.Errorf("kind = %s, want %s", f.Kind, sanitizer.FragmentKindManifest)
		}
		var fields map[string]json.RawMessage
		if err := json.Unmarshal(f.Content, &fields); err != nil {
			t.Fatalf("unmarshal manifest: %v", err)
		}
		if _, ok := fields["status"]; ok {
			t.Errorf("manifest has a status field: %s", f.Content)
		}
		var got appsv1.Deployment
		if err := json.Unmarshal(f.Content, &got); err != nil {
			t.Fatalf("unmarshal Deployment: %v", err)
		}
		if image := got.Spec.Template.Spec.Containers[0].Image; image != testBrokenImage {
			t.Errorf("image = %q, want %q", image, testBrokenImage)
		}
	})

	t.Run("previous revision keeps the old image", func(t *testing.T) {
		// The rules analyzer takes the image of the previous revision from the context.
		f := findFragment(t, fragments, "replicaset/1")
		var got replicaSetView
		if err := json.Unmarshal(f.Content, &got); err != nil {
			t.Fatalf("unmarshal replicaset: %v", err)
		}
		if got.Revision != 1 || got.Template.Spec.Containers[0].Image != testOldImage {
			t.Errorf("replicaset/1 = revision %d image %q, want 1 %q",
				got.Revision, got.Template.Spec.Containers[0].Image, testOldImage)
		}
	})

	t.Run("pod status is a PodStatus", func(t *testing.T) {
		f := findFragment(t, fragments, "pod/0/status")
		var got corev1.PodStatus
		if err := json.Unmarshal(f.Content, &got); err != nil {
			t.Fatalf("unmarshal PodStatus: %v", err)
		}
		if w := got.ContainerStatuses[0].State.Waiting; w == nil || w.Reason != "ImagePullBackOff" {
			t.Errorf("waiting state = %+v, want ImagePullBackOff", w)
		}
	})

	t.Run("events are a JSON array of the pod's events in order", func(t *testing.T) {
		f := findFragment(t, fragments, "pod/0/events")
		var got []corev1.Event
		if err := json.Unmarshal(f.Content, &got); err != nil {
			t.Fatalf("unmarshal events: %v", err)
		}
		if len(got) != 2 || got[0].Message != "Failed to pull image" || got[1].Message != "Error: ImagePullBackOff" {
			t.Errorf("events = %+v, want the two pod events in chronological order", got)
		}
	})
}

func TestIncidentReconcile_CollectingCrashLoopReadsPreviousLogs(t *testing.T) {
	dep := newCollectDeployment()
	rs := newCollectReplicaSet(dep, testNewRSName, testNewRSUID, "1", testBrokenImage)
	pod := newCollectPod(rs, waitingState("CrashLoopBackOff"), 3)

	r := newTestIncidentReconciler(t, interceptor.Funcs{}, newCollectingIncident(), dep, rs, pod)

	if _, err := reconcileIncident(t, r); err != nil {
		t.Fatalf("Reconcile() error = %v", err)
	}

	f := findFragment(t, storedContext(t, r).Raw, "pod/0/container/0/log/previous")
	if f.Kind != sanitizer.FragmentKindLog || string(f.Content) != testFakeLogs {
		t.Errorf("log fragment = {%s %q}, want {%s %q}", f.Kind, f.Content, sanitizer.FragmentKindLog, testFakeLogs)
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
	dep.Status.Replicas = 2

	f, err := deploymentFragment(dep)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	for _, forbidden := range []string{"managedFields", "last-applied-configuration", "inline-secret", `"status"`} {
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
		fragments := make([]sanitizer.Fragment, sanitizer.MaxFragments+5)
		if got := len(applyBudget(fragments)); got != sanitizer.MaxFragments {
			t.Errorf("kept %d fragments, want %d", got, sanitizer.MaxFragments)
		}
	})

	t.Run("bytes", func(t *testing.T) {
		fragments := []sanitizer.Fragment{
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
	s.Put(testIncidentKey, IncidentContext{UID: testIncidentUID, Attempt: 1, Raw: []sanitizer.Fragment{{ID: "a"}}})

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
