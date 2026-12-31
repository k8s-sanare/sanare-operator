package controller

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"time"

	jsonpatch "github.com/evanphx/json-patch/v5"
	"github.com/google/uuid"
	appsv1 "k8s.io/api/apps/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	remediationv1alpha1 "github.com/k8s-sanare/sanare-operator/api/v1alpha1"
	"github.com/k8s-sanare/sanare-operator/internal/analyzer"
	"github.com/k8s-sanare/sanare-operator/internal/sanitizer"
)

const (
	// applyDeadline is how long an incident may stay in Applying while the
	// sanitizer cannot restore the fix.
	applyDeadline = 5 * time.Minute
	// restoreRetryInterval is the pause between Restore retries.
	restoreRetryInterval = 15 * time.Second
	// conflictRetryInterval is the pause after the Deployment changed between
	// Get and Update; the next pass reads it again.
	conflictRetryInterval = time.Second

	// EventReasonRemediationApplied is the reason of the Event emitted when a
	// fix has been written to the target Deployment.
	EventReasonRemediationApplied = "RemediationApplied"
)

// errUnknownTokens means the fix uses tokens the sanitizer session does not
// know: the analyzer invented them, or they belong to another session.
var errUnknownTokens = errors.New("fix contains tokens unknown to the session")

// restorePatch substitutes original values for the tokens in the values of
// ops. One Restore item is sent per operation; paths are never sent, because
// they must not contain tokens. Only the class of a sanitizer error is
// returned, never its text: it may quote restored values.
func (r *IncidentReconciler) restorePatch(ctx context.Context, sessionID string, ops []analyzer.PatchOp) ([]analyzer.PatchOp, error) {
	req := sanitizer.RestoreRequest{
		SessionID: sessionID,
		Items:     make([]sanitizer.RestoreItem, len(ops)),
	}
	for i, op := range ops {
		req.Items[i] = sanitizer.RestoreItem{ID: restoreItemID(i), Text: []byte(op.Value)}
	}

	ctx, cancel := context.WithTimeout(ctx, sanitizerCallTimeout)
	defer cancel()

	resp, err := r.Sanitizer.Restore(ctx, req)
	if err != nil {
		return nil, fmt.Errorf("restore: %w", sanitizer.ErrorClass(err))
	}
	if err := sanitizer.ValidateRestoreResponse(req, resp); err != nil {
		return nil, fmt.Errorf("restore response: %w", sanitizer.ErrorClass(err))
	}
	if n := len(resp.UnknownTokens); n > 0 {
		return nil, fmt.Errorf("%w: %d tokens", errUnknownTokens, n)
	}

	restored := make([]analyzer.PatchOp, len(ops))
	for i, op := range ops {
		restored[i] = analyzer.PatchOp{Op: op.Op, Path: op.Path, Value: string(resp.Items[i].Text)}
	}
	return restored, nil
}

// restoreFailed maps an error of restorePatch to the next step, by the
// contract reaction to each sanitizer error.
func (r *IncidentReconciler) restoreFailed(ctx context.Context, incident *remediationv1alpha1.Incident, err error) (ctrl.Result, error) {
	log := logf.FromContext(ctx)

	switch {
	case errors.Is(err, errUnknownTokens):
		log.Info("Proposed fix uses unknown tokens", "reason", err.Error())
		failIncident(incident, r.now(), ReasonUnknownTokens, err.Error())
		return ctrl.Result{}, nil

	case errors.Is(err, sanitizer.ErrInvalidArgument):
		log.Error(err, "Sanitizer rejected the restore request")
		failIncident(incident, r.now(), ReasonSanitizerRejected, "sanitizer rejected the restore request")
		return ctrl.Result{}, nil

	case errors.Is(err, sanitizer.ErrSessionNotFound):
		// The tokens of the proposal belong to the lost session, so the whole
		// attempt starts again from collection with a new session.
		log.Info("Sanitizer session not found, collecting again with a new session")
		r.Contexts.Delete(client.ObjectKeyFromObject(incident))
		incident.Status.SessionID = uuid.NewString()
		incident.Status.Phase = remediationv1alpha1.PhaseCollecting
		return ctrl.Result{}, nil
	}

	if inPhase := r.now().Sub(phaseEnteredAt(incident)); inPhase >= applyDeadline {
		log.Error(err, "Sanitizer unavailable for too long", "inPhase", inPhase.Round(time.Second).String())
		failIncident(incident, r.now(), ReasonSanitizerUnavailable,
			fmt.Sprintf("sanitizer could not restore the fix for %s", inPhase.Round(time.Second)))
		return ctrl.Result{}, nil
	}
	log.Info("Restore failed, retrying", "error", err.Error(), "retryAfter", restoreRetryInterval.String())
	return ctrl.Result{RequeueAfter: restoreRetryInterval}, nil
}

// updateFailed maps an error of a Deployment update to the next step. The
// message of an API status error may quote field values of the fix, so only
// its reason and code reach the status and the logs.
func (r *IncidentReconciler) updateFailed(
	ctx context.Context,
	incident *remediationv1alpha1.Incident,
	step string,
	err error,
) (ctrl.Result, error) {
	log := logf.FromContext(ctx)

	switch {
	case apierrors.IsConflict(err):
		log.V(1).Info("Deployment changed during the update, retrying", "step", step)
		return ctrl.Result{RequeueAfter: conflictRetryInterval}, nil

	case apierrors.IsNotFound(err):
		log.Info("Target Deployment not found", "deployment", incident.Spec.TargetRef, "step", step)
		failIncident(incident, r.now(), ReasonTargetNotFound,
			fmt.Sprintf("Deployment %q not found", incident.Spec.TargetRef))
		return ctrl.Result{}, nil

	case apierrors.IsInvalid(err), apierrors.IsBadRequest(err), apierrors.IsForbidden(err),
		apierrors.IsRequestEntityTooLargeError(err):
		reason := apierrors.ReasonForError(err)
		log.Info("API server rejected the fix", "step", step, "reason", string(reason))
		failIncident(incident, r.now(), ReasonPatchRejected,
			fmt.Sprintf("API server rejected the fix on %s: %s", step, reason))
		return ctrl.Result{}, nil
	}
	return ctrl.Result{}, redactAPIError(step, err)
}

// applyPatch applies ops as a JSON Patch to a copy of live. The patch is
// built with encoding/json, so restored values are escaped as JSON strings
// and cannot change the structure of the patch.
func applyPatch(live *appsv1.Deployment, ops []analyzer.PatchOp) (*appsv1.Deployment, error) {
	raw, err := json.Marshal(ops)
	if err != nil {
		return nil, fmt.Errorf("encode patch: %w", err)
	}
	patch, err := jsonpatch.DecodePatch(raw)
	if err != nil {
		return nil, fmt.Errorf("decode patch: %w", err)
	}
	doc, err := json.Marshal(live)
	if err != nil {
		return nil, fmt.Errorf("encode Deployment: %w", err)
	}
	out, err := patch.Apply(doc)
	if err != nil {
		return nil, fmt.Errorf("apply patch: %w", err)
	}
	var patched appsv1.Deployment
	if err := json.Unmarshal(out, &patched); err != nil {
		return nil, fmt.Errorf("decode patched Deployment: %w", err)
	}
	return &patched, nil
}

// redactAPIError keeps the reason and code of an API status error and
// drops its message. Other errors, such as network errors, carry no data
// of the object and are kept as they are.
func redactAPIError(step string, err error) error {
	var status apierrors.APIStatus
	if errors.As(err, &status) {
		return fmt.Errorf("%s of Deployment: %s (code %d)", step, apierrors.ReasonForError(err), status.Status().Code)
	}
	return fmt.Errorf("%s of Deployment: %w", step, err)
}

// restoreItemID names the Restore item of operation i, as the contract
// suggests: "op/<i>/value".
func restoreItemID(i int) string {
	return "op/" + strconv.Itoa(i) + "/value"
}
