package controller

import (
	"context"

	"github.com/go-logr/logr"
	"github.com/k8s-sanare/sanare-operator/api/v1alpha1"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/event"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/predicate"
)

const LabelTarget = "remediation.billy-rubin.dev/target"

type PodReconciler struct {
	client.Client
	APIReader client.Reader
	Scheme    *runtime.Scheme
}

// Reconcile is part of the main kubernetes reconciliation loop which aims to
// move the current state of the cluster closer to the desired state.
// +kubebuilder:rbac:groups="",resources=pods,verbs=get;list;watch
// +kubebuilder:rbac:groups=apps,resources=replicasets;deployments,verbs=get;list;watch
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

	reason, failed := getPodFailureReason(&pod)
	if !failed {
		return ctrl.Result{}, nil
	}

	dep, err := r.getOwnerDeployment(ctx, &pod)
	if err != nil {
		return ctrl.Result{}, err
	}
	if dep == nil {
		return ctrl.Result{}, nil
	}
	log.V(1).Info("pod failed", "pod", pod.Name, "deployment", dep.Name, "reason", reason)

	policy, err := r.getPolicy(ctx, dep, log)
	if err != nil {
		return ctrl.Result{}, err
	}
	if policy == nil {
		log.V(1).Info("No policy found for given deployment")
		return ctrl.Result{}, nil
	}

	incident, created, err := r.ensureIncident(ctx, dep, policy, reason)
	if err != nil {
		return ctrl.Result{}, err
	}
	if created {
		log.Info("incident created", "incident", incident.Name, "deployment", dep.Name,
			"policy", policy.Name, "reason", reason)
	} else {
		log.V(1).Info("active incident already exists", "incident", incident.Name, "deployment", dep.Name)
	}
	return ctrl.Result{}, nil
}

func getPodFailureReason(pod *corev1.Pod) (v1alpha1.Reason, bool) {
	if pod.DeletionTimestamp != nil {
		return "", false
	}
	for _, list := range [][]corev1.ContainerStatus{
		pod.Status.InitContainerStatuses,
		pod.Status.ContainerStatuses,
	} {
		for _, cs := range list {
			if reason, ok := getContainerFailureReason(cs); ok {
				return reason, true
			}
		}
	}
	return "", false
}

func getContainerFailureReason(cs corev1.ContainerStatus) (v1alpha1.Reason, bool) {
	if cs.State.Waiting == nil {
		return "", false
	}
	switch cs.State.Waiting.Reason {
	case "CrashLoopBackOff":
		if t := cs.LastTerminationState.Terminated; t != nil && t.Reason == "OOMKilled" {
			return v1alpha1.ReasonOOMKilled, true
		}
		return v1alpha1.ReasonCrashLoopBackOff, true
	case "ErrImagePull", "ImagePullBackOff", "InvalidImageName":
		return v1alpha1.ReasonImagePullBackOff, true
	case "CreateContainerConfigError":
		return v1alpha1.ReasonCreateContainerConfigError, true
	}
	return "", false
}

func (r *PodReconciler) getOwnerDeployment(ctx context.Context, pod *corev1.Pod) (*appsv1.Deployment, error) {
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

// +kubebuilder:rbac:groups=remediation.billy-rubin.dev,resources=remediationpolicies,verbs=get;list;watch
func (r *PodReconciler) getPolicy(ctx context.Context, dep *appsv1.Deployment, log logr.Logger) (*v1alpha1.RemediationPolicy, error) {
	policies := &v1alpha1.RemediationPolicyList{}
	if err := r.List(ctx, policies, client.InNamespace(dep.Namespace)); err != nil {
		return nil, err
	}

	depTemplateLabels := labels.Set(dep.Spec.Template.Labels)
	var chosen *v1alpha1.RemediationPolicy
	for _, policy := range policies.Items {
		selector, err := metav1.LabelSelectorAsSelector(&policy.Spec.TargetSelector)
		if err != nil {
			log.Error(err, "invalid targetSelector, skipping policy", "policy", policy.Name)
			continue
		}
		if !selector.Matches(depTemplateLabels) {
			continue
		}
		if chosen == nil || olderPolicy(&policy, chosen) {
			chosen = &policy
		}
	}
	return chosen, nil
}

func olderPolicy(a, b *v1alpha1.RemediationPolicy) bool {
	if !a.CreationTimestamp.Equal(&b.CreationTimestamp) {
		return a.CreationTimestamp.Before(&b.CreationTimestamp)
	}
	return a.Name < b.Name
}

// +kubebuilder:rbac:groups=remediation.billy-rubin.dev,resources=incidents,verbs=get;list;watch;create

func (r *PodReconciler) ensureIncident(
	ctx context.Context,
	dep *appsv1.Deployment,
	policy *v1alpha1.RemediationPolicy,
	reason v1alpha1.Reason,
) (*v1alpha1.Incident, bool, error) {
	active, err := r.activeIncident(ctx, dep)
	if err != nil {
		return nil, false, err
	}
	if active != nil {
		return active, false, nil
	}

	incident := &v1alpha1.Incident{
		ObjectMeta: metav1.ObjectMeta{
			GenerateName: dep.Name + "-",
			Namespace:    dep.Namespace,
			Labels:       map[string]string{LabelTarget: dep.Name},
		},
		Spec: v1alpha1.IncidentSpec{
			TargetRef:  dep.Name,
			PolicyRef:  policy.Name,
			Reason:     reason,
			DetectedAt: metav1.Now(),
		},
	}
	if err := r.Create(ctx, incident); err != nil {
		return nil, false, err
	}
	return incident, true, nil
}

// activeIncident возвращает незавершённый Incident для Deployment или nil.
// Читает через APIReader, чтобы увидеть инцидент, созданный миллисекунды назад.
func (r *PodReconciler) activeIncident(ctx context.Context, dep *appsv1.Deployment) (*v1alpha1.Incident, error) {
	var incidents v1alpha1.IncidentList
	if err := r.APIReader.List(ctx, &incidents,
		client.InNamespace(dep.Namespace),
		client.MatchingLabels{LabelTarget: dep.Name},
	); err != nil {
		return nil, err
	}
	for i := range incidents.Items {
		inc := &incidents.Items[i]
		// Пустая фаза — инцидент только создан, IncidentReconciler его ещё не подхватил: тоже активный.
		if inc.Status.Phase != v1alpha1.PhaseResolved && inc.Status.Phase != v1alpha1.PhaseFailed {
			return inc, nil
		}
	}
	return nil, nil
}

// SetupWithManager sets up the controller with the Manager.
func (r *PodReconciler) SetupWithManager(mgr ctrl.Manager) error {
	failing := func(obj client.Object) bool {
		pod, ok := obj.(*corev1.Pod)
		if !ok {
			return false
		}
		_, failed := getPodFailureReason(pod)
		return failed
	}
	return ctrl.NewControllerManagedBy(mgr).
		For(&corev1.Pod{}, builder.WithPredicates(predicate.Funcs{
			CreateFunc:  func(e event.CreateEvent) bool { return failing(e.Object) },
			UpdateFunc:  func(e event.UpdateEvent) bool { return failing(e.ObjectNew) },
			DeleteFunc:  func(event.DeleteEvent) bool { return false },
			GenericFunc: func(e event.GenericEvent) bool { return failing(e.Object) },
		})).
		Named("pod").
		Complete(r)
}
