package controller

import (
	"context"
	"fmt"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	remediationv1alpha1 "github.com/k8s-sanare/sanare-operator/api/v1alpha1"
)

const (
	// verifyPollInterval is the fallback pause between readiness checks. The
	// watch on Deployments usually wakes the incident earlier.
	verifyPollInterval = 5 * time.Second
	// defaultVerifyTimeout matches the CRD default of
	// RemediationPolicy.spec.verifyTimeout.
	defaultVerifyTimeout = 5 * time.Minute

	// reasonProgressDeadlineExceeded is the reason of the Progressing
	// condition of a Deployment whose rollout is stuck.
	reasonProgressDeadlineExceeded = "ProgressDeadlineExceeded"
)

// Why a rollout is not finished yet. They are logged, so they name only the
// condition that is not met.
const (
	pendingGenerationNotObserved = "GenerationNotObserved"
	pendingProgressDeadline      = "ProgressDeadlineExceeded"
	pendingReplicasNotUpdated    = "ReplicasNotUpdated"
	pendingOldReplicas           = "OldReplicasPending"
	pendingReplicasNotAvailable  = "ReplicasNotAvailable"
	pendingPodsFailing           = "PodsFailing"
)

// rolloutPending reports why the rollout of the fix is not finished, or ""
// if it is. Pods are listed only when the status of the Deployment already
// looks finished: a pod between two crashes may be counted as available.
func (r *IncidentReconciler) rolloutPending(ctx context.Context, dep *appsv1.Deployment, targetGeneration int64) (string, error) {
	if pending := deploymentRolloutPending(dep, targetGeneration); pending != "" {
		return pending, nil
	}

	selector, err := metav1.LabelSelectorAsSelector(dep.Spec.Selector)
	if err != nil {
		return "", fmt.Errorf("deployment selector: %w", err)
	}
	replicaSets, err := r.ownedReplicaSets(ctx, dep, selector)
	if err != nil {
		return "", err
	}
	pods, err := r.failingPods(ctx, dep, selector, replicaSets)
	if err != nil {
		return "", err
	}
	if len(pods) > 0 {
		return pendingPodsFailing, nil
	}
	return "", nil
}

// deploymentRolloutPending checks the status of the Deployment the way
// "kubectl rollout status" does, against the generation written by the fix
// rather than the current one.
func deploymentRolloutPending(dep *appsv1.Deployment, targetGeneration int64) string {
	if dep.Status.ObservedGeneration < targetGeneration {
		return pendingGenerationNotObserved
	}
	for _, c := range dep.Status.Conditions {
		if c.Type == appsv1.DeploymentProgressing && c.Reason == reasonProgressDeadlineExceeded {
			return pendingProgressDeadline
		}
	}

	replicas := int32(1)
	if dep.Spec.Replicas != nil {
		replicas = *dep.Spec.Replicas
	}
	st := dep.Status
	switch {
	case st.UpdatedReplicas < replicas:
		return pendingReplicasNotUpdated
	case st.Replicas > st.UpdatedReplicas:
		return pendingOldReplicas
	case st.AvailableReplicas < st.UpdatedReplicas:
		return pendingReplicasNotAvailable
	}
	return ""
}

// verifyTimeout reads spec.verifyTimeout of the incident's policy. The fix
// is already applied, so a deleted policy does not fail the incident: the
// default timeout is used instead.
func (r *IncidentReconciler) verifyTimeout(ctx context.Context, incident *remediationv1alpha1.Incident) (time.Duration, error) {
	var policy remediationv1alpha1.RemediationPolicy
	key := client.ObjectKey{Namespace: incident.Namespace, Name: incident.Spec.PolicyRef}
	if err := r.Get(ctx, key, &policy); err != nil {
		if apierrors.IsNotFound(err) {
			return defaultVerifyTimeout, nil
		}
		return 0, err
	}
	if policy.Spec.VerifyTimeout == nil {
		return defaultVerifyTimeout, nil
	}
	return policy.Spec.VerifyTimeout.Duration, nil
}

// verifyingIncidents maps a Deployment to its incidents in Verifying, so
// that a finished rollout is noticed on the status change of the Deployment
// and not at the next poll: that delay would be counted in MTTR.
func (r *IncidentReconciler) verifyingIncidents(ctx context.Context, obj client.Object) []reconcile.Request {
	var list remediationv1alpha1.IncidentList
	if err := r.List(ctx, &list,
		client.InNamespace(obj.GetNamespace()),
		client.MatchingLabels{LabelTarget: obj.GetName()},
	); err != nil {
		logf.FromContext(ctx).Error(err, "Failed to list incidents of Deployment", "deployment", obj.GetName())
		return nil
	}

	var requests []reconcile.Request
	for i := range list.Items {
		if list.Items[i].Status.Phase == remediationv1alpha1.PhaseVerifying {
			requests = append(requests, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(&list.Items[i])})
		}
	}
	return requests
}
