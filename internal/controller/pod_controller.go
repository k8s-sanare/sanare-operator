package controller

import (
	"context"

	"github.com/k8s-sanare/sanare-operator/api/v1alpha1"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/predicate"
)

type PodReconciler struct {
	client.Client
	Scheme *runtime.Scheme
}

// Reconcile is part of the main kubernetes reconciliation loop which aims to
// move the current state of the cluster closer to the desired state.
// +kubebuilder:rbac:groups="",resources=pods,verbs=get;list;watch;create;update;patch;delete
func (r *PodReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	log := logf.FromContext(ctx)
	var pod corev1.Pod
	if err := r.Get(ctx, req.NamespacedName, &pod); err != nil {
		if errors.IsNotFound(err) {
			log.Info("Pod resource not found. Ignoring since object must be deleted")
			return ctrl.Result{}, nil
		}
		log.Error(err, "Failed to get Pod")
		return ctrl.Result{}, err
	}

	reason, failed := podFailureReason(&pod)
	if !failed {
		return ctrl.Result{}, nil
	}
	log.Info("pod failed", "pod", pod.Name, "reason", reason)

	dep, err := r.ownerDeployment(ctx, &pod)
	if err != nil {
		return ctrl.Result{}, err
	}
	if dep == nil {
		return ctrl.Result{}, nil
	}
	log.Info("pod failed", "pod", pod.Name, "deployment", dep.Name, "reason", reason)
	return ctrl.Result{}, nil
}

func podFailureReason(pod *corev1.Pod) (v1alpha1.Reason, bool) {
	for _, cs := range pod.Status.ContainerStatuses {
		if cs.State.Waiting == nil {
			continue
		}
		switch cs.State.Waiting.Reason {
		case "CrashLoopBackOff":
			last := cs.LastTerminationState.Terminated
			if last != nil && last.Reason == "OOMKilled" {
				return v1alpha1.ReasonOOMKilled, true
			}
			return v1alpha1.ReasonCrashLoopBackOff, true
		case "ErrImagePull", "ImagePullBackOff":
			return v1alpha1.ReasonImagePullBackOff, true
		case "CreateContainerConfigError":
			return v1alpha1.ReasonCreateContainerConfigError, true
		}
	}
	return "", false
}

// +kubebuilder:rbac:groups=apps,resources=replicasets;deployments,verbs=get;list;watch
func (r *PodReconciler) ownerDeployment(ctx context.Context, pod *corev1.Pod) (*appsv1.Deployment, error) {
	rsRef := metav1.GetControllerOf(pod)
	if rsRef == nil || rsRef.Kind != "ReplicaSet" {
		return nil, nil
	}
	var rs appsv1.ReplicaSet
	if err := r.Get(ctx, client.ObjectKey{Namespace: pod.Namespace, Name: rsRef.Name}, &rs); err != nil {
		return nil, client.IgnoreNotFound(err)
	}
	depRef := metav1.GetControllerOf(&rs)
	if depRef == nil || depRef.Kind != "Deployment" {
		return nil, nil
	}
	var dep appsv1.Deployment
	if err := r.Get(ctx, client.ObjectKey{Namespace: pod.Namespace, Name: depRef.Name}, &dep); err != nil {
		return nil, client.IgnoreNotFound(err)
	}
	return &dep, nil
}

// SetupWithManager sets up the controller with the Manager.
func (r *PodReconciler) SetupWithManager(mgr ctrl.Manager) error {
	return ctrl.NewControllerManagedBy(mgr).
		For(&corev1.Pod{}, builder.WithPredicates(predicate.NewPredicateFuncs(func(obj client.Object) bool {
			pod, ok := obj.(*corev1.Pod)
			if !ok {
				return false
			}
			_, failed := podFailureReason(pod)
			return failed
		}))).
		Named("pod").
		Complete(r)
}
