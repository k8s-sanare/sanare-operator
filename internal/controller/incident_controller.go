/*
Copyright 2026.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package controller

import (
	"context"
	"errors"
	"fmt"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	remediationv1alpha1 "github.com/k8s-sanare/sanare-operator/api/v1alpha1"
)

// Condition and reasons for terminal failures before any remediation attempt.
const (
	ConditionFailed = "Failed"

	ReasonPolicyNotFound   = "PolicyNotFound"
	ReasonModeNotSupported = "ModeNotSupported"
	ReasonTargetNotFound   = "TargetNotFound"
	ReasonNoFailingPods    = "NoFailingPods"
)

// IncidentReconciler drives an Incident through its phases.
// The detector owns spec; this reconciler writes status only.
type IncidentReconciler struct {
	client.Client
	// APIReader reads directly from the API server, bypassing the cache.
	APIReader client.Reader
	// Clientset is needed for pods/log, which controller-runtime's client does not support.
	Clientset kubernetes.Interface
	Scheme    *runtime.Scheme
	// Contexts holds data passed between phases; it is never written to the API.
	Contexts *ContextStore
}

// +kubebuilder:rbac:groups=remediation.billy-rubin.dev,resources=incidents,verbs=get;list;watch
// +kubebuilder:rbac:groups=remediation.billy-rubin.dev,resources=incidents/status,verbs=get;update;patch
// +kubebuilder:rbac:groups=remediation.billy-rubin.dev,resources=remediationpolicies,verbs=get;list;watch
// +kubebuilder:rbac:groups=apps,resources=deployments;replicasets,verbs=get;list;watch
// +kubebuilder:rbac:groups="",resources=pods,verbs=get;list;watch
// +kubebuilder:rbac:groups="",resources=pods/log,verbs=get
// +kubebuilder:rbac:groups="",resources=events,verbs=list

// Reconcile performs at most one phase transition per call.
// Phase handlers mutate incident.Status in memory only; the single
// status write happens at the end of Reconcile.
func (r *IncidentReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	log := logf.FromContext(ctx)

	var incident remediationv1alpha1.Incident
	if err := r.Get(ctx, req.NamespacedName, &incident); err != nil {
		if apierrors.IsNotFound(err) {
			r.Contexts.Delete(req.NamespacedName)
			return ctrl.Result{}, nil
		}
		return ctrl.Result{}, err
	}

	if isTerminalPhase(incident.Status.Phase) {
		r.Contexts.Delete(req.NamespacedName)
		return ctrl.Result{}, nil
	}

	orig := incident.Status.DeepCopy()

	var result ctrl.Result
	var err error

	switch incident.Status.Phase {
	case "":
		result, err = r.handleNew(ctx, &incident)
	case remediationv1alpha1.PhaseDetected:
		result, err = r.handleDetected(ctx, &incident)
	case remediationv1alpha1.PhaseCollecting:
		result, err = r.handleCollecting(ctx, &incident)
	default:
		log.Info("Phase is not handled yet, skipping", "phase", incident.Status.Phase)
		return ctrl.Result{}, nil
	}
	if err != nil {
		return ctrl.Result{}, err
	}

	if equality.Semantic.DeepEqual(orig, &incident.Status) {
		return result, nil
	}

	incident.Status.ObservedGeneration = incident.Generation
	if updateErr := r.Status().Update(ctx, &incident); updateErr != nil {
		if apierrors.IsConflict(updateErr) {
			// The object has a newer resourceVersion than our copy, so a watch
			// event for it is already queued or on its way
			log.V(1).Info("Conflict on status update, waiting for the next event")
			return ctrl.Result{}, nil
		}
		return ctrl.Result{}, updateErr
	}

	log.Info("Phase transition", "from", orig.Phase, "to", incident.Status.Phase)
	return result, nil
}

// handleNew accepts a freshly created Incident. detectedAt is set by the
// detector in spec, so the only change here is the phase.
func (r *IncidentReconciler) handleNew(_ context.Context, incident *remediationv1alpha1.Incident) (ctrl.Result, error) {
	incident.Status.Phase = remediationv1alpha1.PhaseDetected
	return ctrl.Result{}, nil
}

// handleDetected checks that the incident can be remediated: the policy
// still exists and allows Auto mode, and the target Deployment exists.
func (r *IncidentReconciler) handleDetected(ctx context.Context, incident *remediationv1alpha1.Incident) (ctrl.Result, error) {
	log := logf.FromContext(ctx)

	var policy remediationv1alpha1.RemediationPolicy
	policyKey := client.ObjectKey{Namespace: incident.Namespace, Name: incident.Spec.PolicyRef}
	if err := r.Get(ctx, policyKey, &policy); err != nil {
		if !apierrors.IsNotFound(err) {
			return ctrl.Result{}, err
		}
		log.Info("Policy not found", "policy", incident.Spec.PolicyRef)
		failIncident(incident, ReasonPolicyNotFound,
			fmt.Sprintf("RemediationPolicy %q not found", incident.Spec.PolicyRef))
		return ctrl.Result{}, nil
	}

	if policy.Spec.Mode != remediationv1alpha1.ModeAuto {
		failIncident(incident, ReasonModeNotSupported,
			fmt.Sprintf("mode %q is not supported yet, only %q", policy.Spec.Mode, remediationv1alpha1.ModeAuto))
		return ctrl.Result{}, nil
	}

	var deployment appsv1.Deployment
	targetKey := client.ObjectKey{Namespace: incident.Namespace, Name: incident.Spec.TargetRef}
	if err := r.Get(ctx, targetKey, &deployment); err != nil {
		if !apierrors.IsNotFound(err) {
			return ctrl.Result{}, err
		}
		log.Info("Target Deployment not found", "deployment", incident.Spec.TargetRef)
		failIncident(incident, ReasonTargetNotFound,
			fmt.Sprintf("Deployment %q not found", incident.Spec.TargetRef))
		return ctrl.Result{}, nil
	}

	incident.Status.Phase = remediationv1alpha1.PhaseCollecting
	incident.Status.Attempt = 1
	return ctrl.Result{}, nil
}

// handleCollecting gathers failure context into the in-memory store.
// The context is stored before the status write: if the write fails,
// the next Reconcile collects again and overwrites the entry.
func (r *IncidentReconciler) handleCollecting(ctx context.Context, incident *remediationv1alpha1.Incident) (ctrl.Result, error) {
	log := logf.FromContext(ctx)

	ctx, cancel := context.WithTimeout(ctx, collectTimeout)
	defer cancel()

	var deployment appsv1.Deployment
	targetKey := client.ObjectKey{Namespace: incident.Namespace, Name: incident.Spec.TargetRef}
	if err := r.Get(ctx, targetKey, &deployment); err != nil {
		if !apierrors.IsNotFound(err) {
			return ctrl.Result{}, err
		}
		log.Info("Target Deployment not found", "deployment", incident.Spec.TargetRef)
		failIncident(incident, ReasonTargetNotFound,
			fmt.Sprintf("Deployment %q not found", incident.Spec.TargetRef))
		return ctrl.Result{}, nil
	}

	fragments, err := r.collectContext(ctx, &deployment)
	if errors.Is(err, errNoFailingPods) {
		log.Info("No failing pods left", "deployment", deployment.Name)
		failIncident(incident, ReasonNoFailingPods,
			fmt.Sprintf("Deployment %q has no failing pods", deployment.Name))
		return ctrl.Result{}, nil
	}
	if err != nil {
		return ctrl.Result{}, err
	}

	r.Contexts.Put(client.ObjectKeyFromObject(incident), IncidentContext{
		UID:         incident.UID,
		Attempt:     incident.Status.Attempt,
		Fragments:   fragments,
		CollectedAt: time.Now(),
	})
	// Only sizes are logged: fragment content is raw data.
	log.V(1).Info("Context collected", "fragments", len(fragments), "bytes", contextSize(fragments))

	incident.Status.Phase = remediationv1alpha1.PhaseSanitizing
	return ctrl.Result{}, nil
}

// failIncident moves the incident to Failed and records why.
// resolvedAt stays empty: MTTR is computed for resolved incidents only.
// completedAt is set for every terminal phase: the detector counts the
// cooldown of the Deployment from it.
func failIncident(incident *remediationv1alpha1.Incident, reason, message string) {
	now := metav1.Now()
	incident.Status.Phase = remediationv1alpha1.PhaseFailed
	incident.Status.CompletedAt = &now
	meta.SetStatusCondition(&incident.Status.Conditions, metav1.Condition{
		Type:               ConditionFailed,
		Status:             metav1.ConditionTrue,
		Reason:             reason,
		Message:            message,
		ObservedGeneration: incident.Generation,
	})
}

func isTerminalPhase(phase remediationv1alpha1.IncidentPhase) bool {
	return phase == remediationv1alpha1.PhaseResolved || phase == remediationv1alpha1.PhaseFailed
}

// SetupWithManager sets up the controller with the Manager.
// No predicates: status writes do not bump generation, and each phase
// transition must trigger the next Reconcile through the watch event.
func (r *IncidentReconciler) SetupWithManager(mgr ctrl.Manager) error {
	return ctrl.NewControllerManagedBy(mgr).
		For(&remediationv1alpha1.Incident{}).
		Named("incident").
		Complete(r)
}
