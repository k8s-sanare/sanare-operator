package controller

import (
	"context"
	"testing"

	"github.com/k8s-sanare/sanare-operator/api/v1alpha1"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
)

func TestPodFailureReason(t *testing.T) {
	waiting := func(r string) corev1.ContainerStatus {
		return corev1.ContainerStatus{State: corev1.ContainerState{
			Waiting: &corev1.ContainerStateWaiting{Reason: r}}}
	}
	oom := waiting("CrashLoopBackOff")
	oom.LastTerminationState.Terminated = &corev1.ContainerStateTerminated{Reason: "OOMKilled"}
	now := metav1.Now()

	tests := []struct {
		name   string
		pod    corev1.Pod
		want   v1alpha1.Reason
		failed bool
	}{
		{"healthy", corev1.Pod{}, "", false},
		{"crashloop", podWith(waiting("CrashLoopBackOff")), v1alpha1.ReasonCrashLoopBackOff, true},
		{"oom", podWith(oom), v1alpha1.ReasonOOMKilled, true},
		{"errimagepull", podWith(waiting("ErrImagePull")), v1alpha1.ReasonImagePullBackOff, true},
		{"config", podWith(waiting("CreateContainerConfigError")), v1alpha1.ReasonCreateContainerConfigError, true},
		{"init crashloop", corev1.Pod{Status: corev1.PodStatus{
			InitContainerStatuses: []corev1.ContainerStatus{waiting("CrashLoopBackOff")}}},
			v1alpha1.ReasonCrashLoopBackOff, true},
		{"terminating", func() corev1.Pod {
			p := podWith(waiting("CrashLoopBackOff"))
			p.DeletionTimestamp = &now
			return p
		}(), "", false},
		{"ContainerCreating", podWith(waiting("ContainerCreating")), "", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, failed := getPodFailureReason(&tt.pod)
			if got != tt.want || failed != tt.failed {
				t.Fatalf("got (%q,%v), want (%q,%v)", got, failed, tt.want, tt.failed)
			}
		})
	}
}

func podWith(cs corev1.ContainerStatus) corev1.Pod {
	return corev1.Pod{Status: corev1.PodStatus{ContainerStatuses: []corev1.ContainerStatus{cs}}}
}

func TestOwnerDeployment(t *testing.T) {
	scheme := runtime.NewScheme()
	_ = clientgoscheme.AddToScheme(scheme)

	dep := &appsv1.Deployment{ObjectMeta: metav1.ObjectMeta{Name: "web", Namespace: "default", UID: "d1"}}
	rs := &appsv1.ReplicaSet{ObjectMeta: metav1.ObjectMeta{
		Name: "web-abc", Namespace: "default", UID: "r1",
		OwnerReferences: []metav1.OwnerReference{
			*metav1.NewControllerRef(dep, appsv1.SchemeGroupVersion.WithKind("Deployment"))},
	}}
	pod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{
		Name: "web-abc-xyz", Namespace: "default",
		OwnerReferences: []metav1.OwnerReference{
			*metav1.NewControllerRef(rs, appsv1.SchemeGroupVersion.WithKind("ReplicaSet"))},
	}}

	r := &PodReconciler{Client: fake.NewClientBuilder().WithScheme(scheme).WithObjects(dep, rs).Build()}

	got, err := r.getOwnerDeployment(context.Background(), pod)
	if err != nil || got == nil || got.Name != "web" {
		t.Fatalf("got %v, %v", got, err)
	}

	// bare pod
	got, err = r.getOwnerDeployment(context.Background(), &corev1.Pod{})
	if err != nil || got != nil {
		t.Fatalf("bare pod: got %v, %v", got, err)
	}
}
