package controller

import (
	"context"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/utils/clock"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/event"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/predicate"

	"github.com/k8s-sanare/sanare-operator/api/v1alpha1"
)

// LabelTarget links an Incident to the name of its target Deployment.
const LabelTarget = "remediation.billy-rubin.dev/target"

// defaultCooldown matches the CRD default of RemediationPolicy.spec.cooldown.
// It applies only to policies stored before the default existed.
const defaultCooldown = 10 * time.Minute

// PodReconciler detects failing pods and creates an Incident for the
// Deployment that owns them. It writes Incident spec only (ADR 0004).
type PodReconciler struct {
	client.Client
	// APIReader bypasses the cache, so an Incident created moments ago is
	// visible to deduplication (ADR 0003).
	APIReader client.Reader
	Scheme    *runtime.Scheme
	// Clock provides detectedAt and the cooldown reference time.
	// A nil Clock means the real clock.
	Clock clock.PassiveClock
}

// +kubebuilder:rbac:groups="",resources=pods,verbs=get;list;watch
// +kubebuilder:rbac:groups=apps,resources=replicasets;deployments,verbs=get;list;watch
// +kubebuilder:rbac:groups=remediation.billy-rubin.dev,resources=remediationpolicies,verbs=get;list;watch
// +kubebuilder:rbac:groups=remediation.billy-rubin.dev,resources=incidents,verbs=get;list;watch;create

// Reconcile creates an Incident for the Deployment of a failing pod unless
// the Deployment already has an active Incident or is in cooldown after
// the last one.
func (r *PodReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	log := logf.FromContext(ctx)

	var pod corev1.Pod
	if err := r.Get(ctx, req.NamespacedName, &pod); err != nil {
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}

	reason, failed := podFailureReason(&pod)
	if !failed {
		return ctrl.Result{}, nil
	}

	dep, err := r.ownerDeployment(ctx, &pod)
	if err != nil {
		return ctrl.Result{}, err
	}
	if dep == nil {
		return ctrl.Result{}, nil
	}
	log = log.WithValues("deployment", dep.Name)
	log.V(1).Info("Pod failed", "reason", reason)

	policy, err := r.matchingPolicy(ctx, dep)
	if err != nil {
		return ctrl.Result{}, err
	}
	if policy == nil {
		log.V(1).Info("No policy matches the deployment")
		return ctrl.Result{}, nil
	}

	incidents, err := r.deploymentIncidents(ctx, dep)
	if err != nil {
		return ctrl.Result{}, err
	}
	active, lastCompleted := summarizeIncidents(incidents)
	if active != nil {
		log.V(1).Info("Active incident already exists", "incident", active.Name)
		return ctrl.Result{}, nil
	}
	if wait := cooldownRemaining(lastCompleted, policyCooldown(policy), r.now()); wait > 0 {
		log.V(1).Info("Deployment is in cooldown", "remaining", wait.Round(time.Second).String())
		// Come back when the cooldown ends, even if the pod produces no more events.
		return ctrl.Result{RequeueAfter: wait}, nil
	}

	incident, err := r.createIncident(ctx, dep, policy, reason)
	if err != nil {
		return ctrl.Result{}, err
	}
	log.Info("Incident created", "incident", incident.Name, "policy", policy.Name, "reason", reason)
	return ctrl.Result{}, nil
}

func (r *PodReconciler) now() time.Time {
	if r.Clock == nil {
		return time.Now()
	}
	return r.Clock.Now()
}

// podFailureReason reports whether the pod is failing and why. Init
// containers are checked first; a pod being deleted is never failing.
func podFailureReason(pod *corev1.Pod) (v1alpha1.Reason, bool) {
	if pod.DeletionTimestamp != nil {
		return "", false
	}
	for _, statuses := range [][]corev1.ContainerStatus{
		pod.Status.InitContainerStatuses,
		pod.Status.ContainerStatuses,
	} {
		for _, cs := range statuses {
			if reason, ok := containerFailureReason(cs); ok {
				return reason, true
			}
		}
	}
	return "", false
}

// containerFailureReason maps the waiting state of a container to an
// Incident reason. OOMKilled is reported only while the container is in
// CrashLoopBackOff.
func containerFailureReason(cs corev1.ContainerStatus) (v1alpha1.Reason, bool) {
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

// ownerDeployment follows Pod -> ReplicaSet -> Deployment controller
// references. It returns nil without an error if the pod is not managed by
// a Deployment or an owner no longer exists.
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

// matchingPolicy returns the policy whose targetSelector matches the pod
// template labels of the Deployment (ADR 0001). If several match, the oldest
// wins (ADR 0002). Policies with an invalid selector are skipped.
func (r *PodReconciler) matchingPolicy(ctx context.Context, dep *appsv1.Deployment) (*v1alpha1.RemediationPolicy, error) {
	var policies v1alpha1.RemediationPolicyList
	if err := r.List(ctx, &policies, client.InNamespace(dep.Namespace)); err != nil {
		return nil, err
	}

	templateLabels := labels.Set(dep.Spec.Template.Labels)
	var chosen *v1alpha1.RemediationPolicy
	for i := range policies.Items {
		policy := &policies.Items[i]
		selector, err := metav1.LabelSelectorAsSelector(&policy.Spec.TargetSelector)
		if err != nil {
			logf.FromContext(ctx).Error(err, "Invalid targetSelector, skipping policy", "policy", policy.Name)
			continue
		}
		if !selector.Matches(templateLabels) {
			continue
		}
		if chosen == nil || olderPolicy(policy, chosen) {
			chosen = policy
		}
	}
	return chosen, nil
}

// olderPolicy reports whether a was created before b. Names break ties,
// because creationTimestamp has second precision and List order from the
// cache is not guaranteed.
func olderPolicy(a, b *v1alpha1.RemediationPolicy) bool {
	if !a.CreationTimestamp.Equal(&b.CreationTimestamp) {
		return a.CreationTimestamp.Before(&b.CreationTimestamp)
	}
	return a.Name < b.Name
}

// deploymentIncidents lists all incidents of a Deployment through APIReader.
func (r *PodReconciler) deploymentIncidents(ctx context.Context, dep *appsv1.Deployment) ([]v1alpha1.Incident, error) {
	var incidents v1alpha1.IncidentList
	if err := r.APIReader.List(ctx, &incidents,
		client.InNamespace(dep.Namespace),
		client.MatchingLabels{LabelTarget: dep.Name},
	); err != nil {
		return nil, err
	}
	return incidents.Items, nil
}

// summarizeIncidents returns an active incident, if any, and otherwise the
// completion time of the most recently finished one (zero if none has
// finished). An empty phase counts as active: the incident exists but
// IncidentReconciler has not picked it up yet.
func summarizeIncidents(incidents []v1alpha1.Incident) (*v1alpha1.Incident, time.Time) {
	var lastCompleted time.Time
	for i := range incidents {
		inc := &incidents[i]
		if !isTerminalPhase(inc.Status.Phase) {
			return inc, time.Time{}
		}
		if completed := completionTime(inc); completed.After(lastCompleted) {
			lastCompleted = completed
		}
	}
	return nil, lastCompleted
}

// completionTime falls back to creationTimestamp for incidents that finished
// before completedAt was introduced; the fallback only lengthens the cooldown.
func completionTime(inc *v1alpha1.Incident) time.Time {
	if inc.Status.CompletedAt != nil {
		return inc.Status.CompletedAt.Time
	}
	return inc.CreationTimestamp.Time
}

// cooldownRemaining returns how long a Deployment must wait before a new
// incident, counted from the completion of the last one.
func cooldownRemaining(lastCompleted time.Time, cooldown time.Duration, now time.Time) time.Duration {
	if lastCompleted.IsZero() {
		return 0
	}
	return max(0, lastCompleted.Add(cooldown).Sub(now))
}

func policyCooldown(policy *v1alpha1.RemediationPolicy) time.Duration {
	if policy.Spec.Cooldown == nil {
		return defaultCooldown
	}
	return policy.Spec.Cooldown.Duration
}

func (r *PodReconciler) createIncident(
	ctx context.Context,
	dep *appsv1.Deployment,
	policy *v1alpha1.RemediationPolicy,
	reason v1alpha1.Reason,
) (*v1alpha1.Incident, error) {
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
			DetectedAt: metav1.NewMicroTime(r.now()),
		},
	}
	if err := r.Create(ctx, incident); err != nil {
		return nil, err
	}
	return incident, nil
}

// SetupWithManager sets up the controller with the Manager. Only failing
// pods reach the queue; deletions are ignored (ADR 0005).
func (r *PodReconciler) SetupWithManager(mgr ctrl.Manager) error {
	failing := func(obj client.Object) bool {
		pod, ok := obj.(*corev1.Pod)
		if !ok {
			return false
		}
		_, failed := podFailureReason(pod)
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
