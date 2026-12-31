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
	"strings"
	"time"

	"github.com/google/uuid"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/tools/events"
	"k8s.io/utils/clock"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	remediationv1alpha1 "github.com/k8s-sanare/sanare-operator/api/v1alpha1"
	"github.com/k8s-sanare/sanare-operator/internal/analyzer"
	"github.com/k8s-sanare/sanare-operator/internal/sanitizer"
)

// Condition and reasons for terminal failures.
const (
	ConditionFailed = "Failed"

	ReasonPolicyNotFound       = "PolicyNotFound"
	ReasonModeNotSupported     = "ModeNotSupported"
	ReasonTargetNotFound       = "TargetNotFound"
	ReasonNoFailingPods        = "NoFailingPods"
	ReasonSanitizerRejected    = "SanitizerRejected"
	ReasonSanitizerUnavailable = "SanitizerUnavailable"
	ReasonAnalyzerNotSupported = "AnalyzerNotSupported"
	ReasonNoProposal           = "NoProposal"
	ReasonInvalidProposal      = "InvalidProposal"
	ReasonAnalyzerUnavailable  = "AnalyzerUnavailable"
	ReasonAnalyzerFailed       = "AnalyzerFailed"
	ReasonPatchRejected        = "PatchRejected"
	ReasonUnknownTokens        = "UnknownTokens"
	ReasonVerifyTimeout        = "VerifyTimeout"
)

// Reasons of Events about the outcome of an incident.
const (
	EventReasonIncidentResolved = "IncidentResolved"
	EventReasonIncidentFailed   = "IncidentFailed"
)

const (
	// sanitizerCallTimeout bounds one call to the sanitizer (contract).
	sanitizerCallTimeout = 10 * time.Second
	// sanitizeDeadline is how long an incident may stay in Sanitizing while
	// the sanitizer fails; then it is Failed (contract).
	sanitizeDeadline = 5 * time.Minute
	// sanitizeRetryInterval is the pause between Sanitize retries. A fixed
	// RequeueAfter keeps retries predictable within sanitizeDeadline, unlike
	// the exponential backoff of a returned error.
	sanitizeRetryInterval = 15 * time.Second
	// defaultMappingTTL matches the CRD default of RemediationPolicy.spec.mappingTTL.
	defaultMappingTTL = 10 * time.Minute

	// analyzerCallTimeout bounds one synchronous analyzer call. An LLM on a
	// shared GPU may take tens of seconds; while the call runs, the worker
	// of this controller is busy and other incidents wait.
	analyzerCallTimeout = 2 * time.Minute
	// analyzeDeadline is how long an incident may stay in Analyzing while
	// the analyzer is unavailable.
	analyzeDeadline = 10 * time.Minute
	// analyzeRetryInterval is the pause between calls to an unavailable analyzer.
	analyzeRetryInterval = 30 * time.Second
	// maxInvalidResponses is how many rejected answers an attempt tolerates.
	maxInvalidResponses = 3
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
	// Sanitizer is the only way collected context leaves the operator.
	Sanitizer sanitizer.Client
	// Analyzer proposes fixes from sanitized context.
	Analyzer analyzer.Analyzer
	// Recorder emits Events about changes the reconciler makes to targets.
	Recorder events.EventRecorder
	// Clock provides phase transition and completion times.
	// A nil Clock means the real clock.
	Clock clock.PassiveClock
}

// +kubebuilder:rbac:groups=remediation.billy-rubin.dev,resources=incidents,verbs=get;list;watch
// +kubebuilder:rbac:groups=remediation.billy-rubin.dev,resources=incidents/status,verbs=get;update;patch
// +kubebuilder:rbac:groups=remediation.billy-rubin.dev,resources=remediationpolicies,verbs=get;list;watch
// +kubebuilder:rbac:groups=apps,resources=deployments;replicasets,verbs=get;list;watch
// +kubebuilder:rbac:groups=apps,resources=deployments,verbs=update;patch
// +kubebuilder:rbac:groups="",resources=pods,verbs=get;list;watch
// +kubebuilder:rbac:groups="",resources=pods/log,verbs=get
// +kubebuilder:rbac:groups="",resources=events,verbs=list
// +kubebuilder:rbac:groups=events.k8s.io,resources=events,verbs=create;patch

// Reconcile performs at most one phase transition per call.
// Phase handlers mutate incident.Status in memory only; the single
// status write happens at the end of Reconcile, together with
// phaseTransitionTime when the phase has changed.
func (r *IncidentReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	log := logf.FromContext(ctx)

	var incident remediationv1alpha1.Incident
	if err := r.Get(ctx, req.NamespacedName, &incident); err != nil {
		if apierrors.IsNotFound(err) {
			// The session of a deleted incident cannot be ended here: its ID
			// is gone with the object. LogVeil drops it when the TTL expires.
			r.Contexts.Delete(req.NamespacedName)
			return ctrl.Result{}, nil
		}
		return ctrl.Result{}, err
	}

	if isTerminalPhase(incident.Status.Phase) {
		r.Contexts.Delete(req.NamespacedName)
		r.endSession(ctx, &incident)
		return ctrl.Result{}, nil
	}

	orig := incident.Status.DeepCopy()

	var (
		result ctrl.Result
		err    error
	)
	switch incident.Status.Phase {
	case "":
		result, err = r.handleNew(ctx, &incident)
	case remediationv1alpha1.PhaseDetected:
		result, err = r.handleDetected(ctx, &incident)
	case remediationv1alpha1.PhaseCollecting:
		result, err = r.handleCollecting(ctx, &incident)
	case remediationv1alpha1.PhaseSanitizing:
		result, err = r.handleSanitizing(ctx, &incident)
	case remediationv1alpha1.PhaseAnalyzing:
		result, err = r.handleAnalyzing(ctx, &incident)
	case remediationv1alpha1.PhaseApplying:
		result, err = r.handleApplying(ctx, &incident)
	case remediationv1alpha1.PhaseVerifying:
		result, err = r.handleVerifying(ctx, &incident)
	default:
		log.Info("Phase is not handled yet, skipping", "phase", incident.Status.Phase)
		return ctrl.Result{}, nil
	}
	if err != nil {
		return ctrl.Result{}, err
	}

	if incident.Status.Phase != orig.Phase {
		now := metav1.NewMicroTime(r.now())
		incident.Status.PhaseTransitionTime = &now
	}

	if equality.Semantic.DeepEqual(orig, &incident.Status) {
		return result, nil
	}

	incident.Status.ObservedGeneration = incident.Generation
	if err := r.Status().Update(ctx, &incident); err != nil {
		if apierrors.IsConflict(err) {
			// The object has a newer resourceVersion than our copy, so a watch
			// event for it is already queued or on its way.
			log.V(1).Info("Conflict on status update, waiting for the next event")
			return ctrl.Result{}, nil
		}
		return ctrl.Result{}, err
	}

	log.Info("Phase transition", "from", orig.Phase, "to", incident.Status.Phase)
	r.recordOutcome(&incident, orig.Phase)
	return result, nil
}

// recordOutcome emits an Event when the incident has just reached a
// terminal phase. It runs after the status write succeeded, so an outcome
// lost to a conflict is not reported, and a terminal incident is never
// reported twice: Reconcile returns early for terminal phases.
//
// Notes are passed as arguments to a fixed format, because a condition
// message is not a format string.
func (r *IncidentReconciler) recordOutcome(incident *remediationv1alpha1.Incident, from remediationv1alpha1.IncidentPhase) {
	if incident.Status.Phase == from {
		return
	}
	switch incident.Status.Phase {
	case remediationv1alpha1.PhaseResolved:
		mttr := incident.Status.ResolvedAt.Sub(incident.Spec.DetectedAt.Time)
		r.Recorder.Eventf(incident, nil, corev1.EventTypeNormal, EventReasonIncidentResolved, "Verify",
			"Target Deployment recovered, MTTR %s", mttr.Round(time.Millisecond))
	case remediationv1alpha1.PhaseFailed:
		reason, message := "Unknown", ""
		if cond := meta.FindStatusCondition(incident.Status.Conditions, ConditionFailed); cond != nil {
			reason, message = cond.Reason, cond.Message
		}
		r.Recorder.Eventf(incident, nil, corev1.EventTypeWarning, EventReasonIncidentFailed, "Remediate",
			"%s: %s", reason, message)
	}
}

// now returns the current time with the precision of MicroTime, so that
// durations in logs and Events match the timestamps in the status.
func (r *IncidentReconciler) now() time.Time {
	if r.Clock == nil {
		return time.Now().Truncate(time.Microsecond)
	}
	return r.Clock.Now().Truncate(time.Microsecond)
}

// handleNew accepts a freshly created Incident. detectedAt is set by the
// detector in spec, so the only change here is the phase.
func (r *IncidentReconciler) handleNew(_ context.Context, incident *remediationv1alpha1.Incident) (ctrl.Result, error) {
	incident.Status.Phase = remediationv1alpha1.PhaseDetected
	return ctrl.Result{}, nil
}

// handleDetected checks that the incident can be remediated: the policy
// still exists, allows Auto mode and an analyzer the operator has, and the
// target Deployment exists.
func (r *IncidentReconciler) handleDetected(ctx context.Context, incident *remediationv1alpha1.Incident) (ctrl.Result, error) {
	log := logf.FromContext(ctx)

	policy, err := r.incidentPolicy(ctx, incident)
	if err != nil {
		return ctrl.Result{}, err
	}
	if policy == nil {
		return ctrl.Result{}, nil
	}

	if policy.Spec.Mode != remediationv1alpha1.ModeAuto {
		failIncident(incident, r.now(), ReasonModeNotSupported,
			fmt.Sprintf("mode %q is not supported yet, only %q", policy.Spec.Mode, remediationv1alpha1.ModeAuto))
		return ctrl.Result{}, nil
	}

	// In MVP the only analyzer is an LLM behind an external API.
	if policy.Spec.Analyzer != remediationv1alpha1.AnalyzerExternal {
		failIncident(incident, r.now(), ReasonAnalyzerNotSupported,
			fmt.Sprintf("analyzer %q is not supported yet, only %q",
				policy.Spec.Analyzer, remediationv1alpha1.AnalyzerExternal))
		return ctrl.Result{}, nil
	}

	var deployment appsv1.Deployment
	targetKey := client.ObjectKey{Namespace: incident.Namespace, Name: incident.Spec.TargetRef}
	if err := r.Get(ctx, targetKey, &deployment); err != nil {
		if !apierrors.IsNotFound(err) {
			return ctrl.Result{}, err
		}
		log.Info("Target Deployment not found", "deployment", incident.Spec.TargetRef)
		failIncident(incident, r.now(), ReasonTargetNotFound,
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
//
// The session ID is assigned here, so it reaches etcd before the first
// Sanitize call; an existing ID is kept, because the session in the
// sanitizer may still be alive after an operator restart.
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
		failIncident(incident, r.now(), ReasonTargetNotFound,
			fmt.Sprintf("Deployment %q not found", incident.Spec.TargetRef))
		return ctrl.Result{}, nil
	}

	fragments, err := r.collectContext(ctx, &deployment)
	if errors.Is(err, errNoFailingPods) {
		log.Info("No failing pods left", "deployment", deployment.Name)
		failIncident(incident, r.now(), ReasonNoFailingPods,
			fmt.Sprintf("Deployment %q has no failing pods", deployment.Name))
		return ctrl.Result{}, nil
	}
	if err != nil {
		return ctrl.Result{}, err
	}

	r.Contexts.Put(client.ObjectKeyFromObject(incident), IncidentContext{
		UID:              incident.UID,
		Attempt:          incident.Status.Attempt,
		Raw:              fragments,
		TargetGeneration: deployment.Generation,
		CollectedAt:      r.now(),
	})
	// Only sizes are logged: fragment content is raw data.
	log.V(1).Info("Context collected", "fragments", len(fragments), "bytes", contextSize(fragments))

	if incident.Status.SessionID == "" {
		incident.Status.SessionID = uuid.NewString()
	}
	incident.Status.Phase = remediationv1alpha1.PhaseSanitizing
	return ctrl.Result{}, nil
}

// handleSanitizing passes the collected context through the sanitizer.
// It is fail-closed: on any error the raw context stays in the operator and
// the incident does not move to Analyzing. Retries do not count as
// remediation attempts.
func (r *IncidentReconciler) handleSanitizing(ctx context.Context, incident *remediationv1alpha1.Incident) (ctrl.Result, error) {
	log := logf.FromContext(ctx)
	key := client.ObjectKeyFromObject(incident)

	ic, ok := r.Contexts.Get(key, incident.UID, incident.Status.Attempt)
	if !ok {
		log.Info("Collected context is lost, collecting again")
		incident.Status.Phase = remediationv1alpha1.PhaseCollecting
		return ctrl.Result{}, nil
	}
	if ic.Sanitized != nil {
		// Sanitized on an earlier pass whose status write failed.
		incident.Status.Phase = remediationv1alpha1.PhaseAnalyzing
		return ctrl.Result{}, nil
	}

	policy, err := r.incidentPolicy(ctx, incident)
	if err != nil {
		return ctrl.Result{}, err
	}
	if policy == nil {
		return ctrl.Result{}, nil
	}

	req := sanitizer.SanitizeRequest{
		SessionID:     incident.Status.SessionID,
		CreateSession: true,
		TTL:           policyMappingTTL(policy),
		IncidentID:    key.String(),
		Fragments:     ic.Raw,
	}
	resp, err := r.sanitize(ctx, req)
	if err == nil {
		ic.Raw = nil
		ic.Sanitized = resp.Fragments
		ic.Tokens = resp.Tokens
		r.Contexts.Put(key, ic)
		log.V(1).Info("Context sanitized", "fragments", len(resp.Fragments), "tokens", len(resp.Tokens),
			"sanitizerVersion", resp.SanitizerVersion)
		incident.Status.Phase = remediationv1alpha1.PhaseAnalyzing
		return ctrl.Result{}, nil
	}

	switch {
	case errors.Is(err, sanitizer.ErrInvalidArgument):
		// A contract violation on our side: retrying the same request cannot help.
		log.Error(err, "Sanitizer rejected the request")
		failIncident(incident, r.now(), ReasonSanitizerRejected, "sanitizer rejected the request")
		return ctrl.Result{}, nil

	case errors.Is(err, sanitizer.ErrSessionNotFound):
		// The session expired or the sanitizer restarted: start a new session
		// from a fresh collection, as the contract requires.
		log.Info("Sanitizer session not found, collecting again with a new session")
		r.Contexts.Delete(key)
		incident.Status.SessionID = uuid.NewString()
		incident.Status.Phase = remediationv1alpha1.PhaseCollecting
		return ctrl.Result{}, nil
	}

	if inPhase := r.now().Sub(phaseEnteredAt(incident)); inPhase >= sanitizeDeadline {
		log.Error(err, "Sanitizer unavailable for too long", "inPhase", inPhase.Round(time.Second).String())
		failIncident(incident, r.now(), ReasonSanitizerUnavailable,
			fmt.Sprintf("sanitizer unavailable for %s", inPhase.Round(time.Second)))
		return ctrl.Result{}, nil
	}

	log.Info("Sanitizer call failed, retrying", "error", err.Error(), "retryAfter", sanitizeRetryInterval.String())
	return ctrl.Result{RequeueAfter: sanitizeRetryInterval}, nil
}

// handleAnalyzing asks the analyzer for a fix. The analyzer receives only
// sanitized context, and its answer is untrusted: the implementation
// validates it, and Applying checks it again before anything is changed.
//
// The proposal stays in memory. Nothing from the answer is logged or written
// to the status except counts: with a passthrough sanitizer it may carry raw
// data.
func (r *IncidentReconciler) handleAnalyzing(ctx context.Context, incident *remediationv1alpha1.Incident) (ctrl.Result, error) {
	log := logf.FromContext(ctx)
	key := client.ObjectKeyFromObject(incident)

	ic, ok := r.Contexts.Get(key, incident.UID, incident.Status.Attempt)
	if !ok || ic.Sanitized == nil {
		log.Info("Sanitized context is lost, collecting again")
		incident.Status.Phase = remediationv1alpha1.PhaseCollecting
		return ctrl.Result{}, nil
	}
	if ic.Proposal != nil {
		// Proposed on an earlier pass whose status write failed.
		incident.Status.Phase = remediationv1alpha1.PhaseApplying
		return ctrl.Result{}, nil
	}

	policy, err := r.incidentPolicy(ctx, incident)
	if err != nil {
		return ctrl.Result{}, err
	}
	if policy == nil {
		return ctrl.Result{}, nil
	}

	in := analyzer.Input{
		Reason:       incident.Spec.Reason,
		AllowedPaths: policy.Spec.AllowedPaths,
		Fragments:    ic.Sanitized,
		Tokens:       ic.Tokens,
	}
	callCtx, cancel := context.WithTimeout(ctx, analyzerCallTimeout)
	proposal, err := r.Analyzer.Analyze(callCtx, in)
	cancel()

	call := proposal.Call
	callLog := log.WithValues("analyzer", call.Analyzer, "model", call.Model, "promptVersion", call.PromptVersion,
		"duration", call.Duration.Round(time.Millisecond).String(),
		"promptTokens", call.PromptTokens, "outputTokens", call.OutputTokens)

	switch {
	case err == nil:
		ic.Proposal = &proposal
		r.Contexts.Put(key, ic)
		callLog.Info("Fix proposed", "operations", len(proposal.Patch))
		incident.Status.Phase = remediationv1alpha1.PhaseApplying
		return ctrl.Result{}, nil

	case errors.Is(err, analyzer.ErrNoProposal):
		callLog.Info("Analyzer found no fix")
		failIncident(incident, r.now(), ReasonNoProposal, "analyzer found no fix")
		return ctrl.Result{}, nil

	case errors.Is(err, analyzer.ErrInvalidResponse):
		ic.InvalidResponses++
		r.Contexts.Put(key, ic)
		// Validation errors name rules and operation indexes, never values.
		callLog.Info("Analyzer answer rejected", "reason", err.Error(),
			"rejected", ic.InvalidResponses, "limit", maxInvalidResponses)
		if ic.InvalidResponses >= maxInvalidResponses {
			failIncident(incident, r.now(), ReasonInvalidProposal,
				fmt.Sprintf("analyzer answers rejected %d times", ic.InvalidResponses))
			return ctrl.Result{}, nil
		}
		return ctrl.Result{RequeueAfter: time.Second}, nil

	case errors.Is(err, analyzer.ErrUnavailable):
		if inPhase := r.now().Sub(phaseEnteredAt(incident)); inPhase >= analyzeDeadline {
			callLog.Error(err, "Analyzer unavailable for too long", "inPhase", inPhase.Round(time.Second).String())
			failIncident(incident, r.now(), ReasonAnalyzerUnavailable,
				fmt.Sprintf("analyzer unavailable for %s", inPhase.Round(time.Second)))
			return ctrl.Result{}, nil
		}
		callLog.Info("Analyzer unavailable, retrying", "error", err.Error(), "retryAfter", analyzeRetryInterval.String())
		return ctrl.Result{RequeueAfter: analyzeRetryInterval}, nil

	default:
		// A configuration or programming error: retrying will not help. The
		// message stays generic, because the error may come from a server.
		callLog.Error(err, "Analyzer failed")
		failIncident(incident, r.now(), ReasonAnalyzerFailed, "analyzer failed, see operator logs")
		return ctrl.Result{}, nil
	}
}

// handleApplying restores the proposed fix and writes it to the target
// Deployment. The proposal is untrusted, so it is validated again against
// the current policy, restored only through the sanitizer and checked by a
// dry-run before the real update.
//
// Restored values exist only in local variables of this call: they are not
// logged, stored in the context or written to the status or Events.
func (r *IncidentReconciler) handleApplying(ctx context.Context, incident *remediationv1alpha1.Incident) (ctrl.Result, error) {
	log := logf.FromContext(ctx)
	key := client.ObjectKeyFromObject(incident)

	ic, ok := r.Contexts.Get(key, incident.UID, incident.Status.Attempt)
	if !ok || ic.Proposal == nil {
		log.Info("Proposed fix is lost, collecting again")
		incident.Status.Phase = remediationv1alpha1.PhaseCollecting
		return ctrl.Result{}, nil
	}

	policy, err := r.incidentPolicy(ctx, incident)
	if err != nil {
		return ctrl.Result{}, err
	}
	if policy == nil {
		return ctrl.Result{}, nil
	}
	// A person may switch the policy away from Auto to stop the automation
	// while the analyzer is running; nothing is applied then.
	if policy.Spec.Mode != remediationv1alpha1.ModeAuto {
		failIncident(incident, r.now(), ReasonModeNotSupported,
			fmt.Sprintf("policy mode changed to %q before the fix was applied", policy.Spec.Mode))
		return ctrl.Result{}, nil
	}

	in := analyzer.Input{
		Reason:       incident.Spec.Reason,
		AllowedPaths: policy.Spec.AllowedPaths,
		Fragments:    ic.Sanitized,
		Tokens:       ic.Tokens,
	}
	if err := analyzer.ValidateProposal(in, *ic.Proposal); err != nil {
		// allowedPaths may have been narrowed since the analysis.
		log.Info("Proposed fix rejected on recheck", "reason", err.Error())
		failIncident(incident, r.now(), ReasonInvalidProposal, "proposed fix does not pass validation against the current policy")
		return ctrl.Result{}, nil
	}

	ops, err := r.restorePatch(ctx, incident.Status.SessionID, ic.Proposal.Patch)
	if err != nil {
		return r.restoreFailed(ctx, incident, err)
	}

	var live appsv1.Deployment
	targetKey := client.ObjectKey{Namespace: incident.Namespace, Name: incident.Spec.TargetRef}
	if err := r.Get(ctx, targetKey, &live); err != nil {
		if !apierrors.IsNotFound(err) {
			return ctrl.Result{}, err
		}
		log.Info("Target Deployment not found", "deployment", incident.Spec.TargetRef)
		failIncident(incident, r.now(), ReasonTargetNotFound,
			fmt.Sprintf("Deployment %q not found", incident.Spec.TargetRef))
		return ctrl.Result{}, nil
	}
	changedSinceCollect := live.Generation != ic.TargetGeneration

	patched, err := applyPatch(&live, ops)
	if err != nil {
		// The error of json-patch quotes paths and values, so it is dropped.
		if changedSinceCollect {
			log.Info("Deployment changed since the context was collected, collecting again",
				"collectedGeneration", ic.TargetGeneration, "generation", live.Generation)
			incident.Status.Phase = remediationv1alpha1.PhaseCollecting
			return ctrl.Result{}, nil
		}
		log.Info("Proposed fix does not apply to the Deployment", "deployment", live.Name)
		failIncident(incident, r.now(), ReasonInvalidProposal, "proposed fix does not apply to the Deployment")
		return ctrl.Result{}, nil
	}

	if equality.Semantic.DeepEqual(live.Spec, patched.Spec) {
		if !changedSinceCollect {
			// Nothing changed since collection and the fix changes nothing:
			// verifying it would only wait for verifyTimeout.
			log.Info("Proposed fix does not change the Deployment", "deployment", live.Name)
			failIncident(incident, r.now(), ReasonInvalidProposal, "proposed fix does not change the Deployment")
			return ctrl.Result{}, nil
		}
		// Applied on an earlier pass whose status write failed.
		log.Info("Fix is already applied to Deployment", "deployment", live.Name, "generation", live.Generation)
		incident.Status.TargetGeneration = live.Generation
		incident.Status.Phase = remediationv1alpha1.PhaseVerifying
		return ctrl.Result{}, nil
	}

	if changedSinceCollect {
		log.Info("Deployment changed since the context was collected, collecting again",
			"collectedGeneration", ic.TargetGeneration, "generation", live.Generation)
		incident.Status.Phase = remediationv1alpha1.PhaseCollecting
		return ctrl.Result{}, nil
	}

	// resourceVersion comes from the Get above, so both updates fail with
	// Conflict if the Deployment changed in between.
	if err := r.Update(ctx, patched, client.DryRunAll); err != nil {
		return r.updateFailed(ctx, incident, "dry-run update", err)
	}
	if err := r.Update(ctx, patched); err != nil {
		return r.updateFailed(ctx, incident, "update", err)
	}

	incident.Status.TargetGeneration = patched.Generation
	r.Recorder.Eventf(incident, patched, corev1.EventTypeNormal, EventReasonRemediationApplied, "Update",
		"Applied a fix to the target Deployment, operations: %d", len(ops))
	log.Info("Fix applied to Deployment", "deployment", patched.Name,
		"operations", len(ops), "generation", patched.Generation)
	incident.Status.Phase = remediationv1alpha1.PhaseVerifying
	return ctrl.Result{}, nil
}

// handleVerifying waits until the Deployment has rolled out the fix and
// its pods are healthy, then resolves the incident; MTTR ends here.
//
// The phase needs nothing from the context store: everything it reads is in
// the status and the cluster, so it survives an operator restart.
func (r *IncidentReconciler) handleVerifying(ctx context.Context, incident *remediationv1alpha1.Incident) (ctrl.Result, error) {
	log := logf.FromContext(ctx)

	if incident.Status.TargetGeneration == 0 {
		// Written before targetGeneration existed: there is no generation to
		// wait for. Applying finds the fix already applied and sets it.
		log.Info("Target generation is unknown, collecting again")
		incident.Status.Phase = remediationv1alpha1.PhaseCollecting
		return ctrl.Result{}, nil
	}

	var dep appsv1.Deployment
	targetKey := client.ObjectKey{Namespace: incident.Namespace, Name: incident.Spec.TargetRef}
	if err := r.Get(ctx, targetKey, &dep); err != nil {
		if !apierrors.IsNotFound(err) {
			return ctrl.Result{}, err
		}
		log.Info("Target Deployment not found", "deployment", incident.Spec.TargetRef)
		failIncident(incident, r.now(), ReasonTargetNotFound,
			fmt.Sprintf("Deployment %q not found", incident.Spec.TargetRef))
		return ctrl.Result{}, nil
	}

	pending, err := r.rolloutPending(ctx, &dep, incident.Status.TargetGeneration)
	if err != nil {
		return ctrl.Result{}, err
	}
	now := r.now()
	if pending == "" {
		resolveIncident(incident, now)
		log.Info("Incident resolved", "deployment", dep.Name,
			"mttr", now.Sub(incident.Spec.DetectedAt.Time).Round(time.Millisecond).String(),
			"verifying", now.Sub(phaseEnteredAt(incident)).Round(time.Millisecond).String())
		return ctrl.Result{}, nil
	}

	timeout, err := r.verifyTimeout(ctx, incident)
	if err != nil {
		return ctrl.Result{}, err
	}
	if inPhase := now.Sub(phaseEnteredAt(incident)); inPhase >= timeout {
		log.Info("Deployment not ready before verify timeout", "deployment", dep.Name,
			"pending", pending, "timeout", timeout.String())
		failIncident(incident, now, ReasonVerifyTimeout,
			fmt.Sprintf("Deployment %q not ready after %s: %s", dep.Name, timeout, pending))
		return ctrl.Result{}, nil
	}

	log.V(1).Info("Deployment not ready yet", "deployment", dep.Name, "pending", pending)
	return ctrl.Result{RequeueAfter: verifyPollInterval}, nil
}

// sanitize calls the sanitizer with a timeout and checks the response
// against the request. A response that breaks the contract is an error:
// the sanitizer is outside the operator's trust boundary. For the same
// reason only the class of an error is returned, never its text.
func (r *IncidentReconciler) sanitize(ctx context.Context, req sanitizer.SanitizeRequest) (sanitizer.SanitizeResponse, error) {
	ctx, cancel := context.WithTimeout(ctx, sanitizerCallTimeout)
	defer cancel()

	resp, err := r.Sanitizer.Sanitize(ctx, req)
	if err != nil {
		return sanitizer.SanitizeResponse{}, fmt.Errorf("sanitize: %w", sanitizer.ErrorClass(err))
	}
	if err := sanitizer.ValidateSanitizeResponse(req, resp); err != nil {
		return sanitizer.SanitizeResponse{}, fmt.Errorf("sanitize response: %w", sanitizer.ErrorClass(err))
	}
	return resp, nil
}

// endSession closes the sanitizer session of a finished incident. The call
// is idempotent, so repeating it on every event of a terminal incident is
// safe; an error is only logged, because the session expires by TTL anyway.
func (r *IncidentReconciler) endSession(ctx context.Context, incident *remediationv1alpha1.Incident) {
	if incident.Status.SessionID == "" {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, sanitizerCallTimeout)
	defer cancel()

	_, err := r.Sanitizer.EndSession(ctx, sanitizer.EndSessionRequest{SessionID: incident.Status.SessionID})
	if err != nil {
		logf.FromContext(ctx).Error(sanitizer.ErrorClass(err), "Failed to end sanitizer session")
	}
}

// incidentPolicy reads the policy of the incident. If it no longer exists,
// the incident is moved to Failed and nil is returned without an error.
func (r *IncidentReconciler) incidentPolicy(
	ctx context.Context,
	incident *remediationv1alpha1.Incident,
) (*remediationv1alpha1.RemediationPolicy, error) {
	var policy remediationv1alpha1.RemediationPolicy
	key := client.ObjectKey{Namespace: incident.Namespace, Name: incident.Spec.PolicyRef}
	if err := r.Get(ctx, key, &policy); err != nil {
		if !apierrors.IsNotFound(err) {
			return nil, err
		}
		logf.FromContext(ctx).Info("Policy not found", "policy", incident.Spec.PolicyRef)
		failIncident(incident, r.now(), ReasonPolicyNotFound,
			fmt.Sprintf("RemediationPolicy %q not found", incident.Spec.PolicyRef))
		return nil, nil
	}
	return &policy, nil
}

func policyMappingTTL(policy *remediationv1alpha1.RemediationPolicy) time.Duration {
	if policy.Spec.MappingTTL == nil {
		return defaultMappingTTL
	}
	return policy.Spec.MappingTTL.Duration
}

// phaseEnteredAt returns when the incident entered its current phase. For
// incidents written before phaseTransitionTime existed it falls back to the
// creation time, which only makes phase deadlines expire earlier.
func phaseEnteredAt(incident *remediationv1alpha1.Incident) time.Time {
	if incident.Status.PhaseTransitionTime != nil {
		return incident.Status.PhaseTransitionTime.Time
	}
	return incident.CreationTimestamp.Time
}

// failIncident moves the incident to Failed at time now and records why.
// resolvedAt stays empty: MTTR is computed for resolved incidents only.
// completedAt is set for every terminal phase: the detector counts the
// cooldown of the Deployment from it.
func failIncident(incident *remediationv1alpha1.Incident, now time.Time, reason, message string) {
	completed := metav1.NewTime(now)
	incident.Status.Phase = remediationv1alpha1.PhaseFailed
	incident.Status.CompletedAt = &completed
	meta.SetStatusCondition(&incident.Status.Conditions, metav1.Condition{
		Type:               ConditionFailed,
		Status:             metav1.ConditionTrue,
		Reason:             reason,
		Message:            message,
		ObservedGeneration: incident.Generation,
		LastTransitionTime: completed,
	})
}

// resolveIncident moves the incident to Resolved at time now. resolvedAt
// and completedAt are the same moment, but completedAt keeps whole seconds
// only: MTTR is resolvedAt - detectedAt.
func resolveIncident(incident *remediationv1alpha1.Incident, now time.Time) {
	resolved := metav1.NewMicroTime(now)
	completed := metav1.NewTime(now)
	incident.Status.Phase = remediationv1alpha1.PhaseResolved
	incident.Status.ResolvedAt = &resolved
	incident.Status.CompletedAt = &completed
	incident.Status.Result = remediationv1alpha1.ResultResolved
}

func isTerminalPhase(phase remediationv1alpha1.IncidentPhase) bool {
	return phase == remediationv1alpha1.PhaseResolved || phase == remediationv1alpha1.PhaseFailed
}

// SetupWithManager sets up the controller with the Manager.
// No predicates: status writes do not bump generation, and each phase
// transition must trigger the next Reconcile through the watch event.
// Deployments are watched so that Verifying notices a finished rollout at
// once; only incidents in Verifying are enqueued.
func (r *IncidentReconciler) SetupWithManager(mgr ctrl.Manager) error {
	if err := r.checkDependencies(); err != nil {
		return err
	}
	return ctrl.NewControllerManagedBy(mgr).
		For(&remediationv1alpha1.Incident{}).
		Watches(&appsv1.Deployment{}, handler.EnqueueRequestsFromMapFunc(r.verifyingIncidents)).
		Named("incident").
		Complete(r)
}

// checkDependencies reports every nil dependency at once, so that a wiring
// mistake fails at startup and not with a panic in the phase that needs it.
// Clock may be nil: it defaults to the real clock.
func (r *IncidentReconciler) checkDependencies() error {
	var missing []string
	if r.Client == nil {
		missing = append(missing, "Client")
	}
	if r.APIReader == nil {
		missing = append(missing, "APIReader")
	}
	if r.Clientset == nil {
		missing = append(missing, "Clientset")
	}
	if r.Contexts == nil {
		missing = append(missing, "Contexts")
	}
	if r.Sanitizer == nil {
		missing = append(missing, "Sanitizer")
	}
	if r.Analyzer == nil {
		missing = append(missing, "Analyzer")
	}
	if r.Recorder == nil {
		missing = append(missing, "Recorder")
	}
	if len(missing) > 0 {
		return fmt.Errorf("incident reconciler: missing dependencies: %s", strings.Join(missing, ", "))
	}
	return nil
}
