package controller

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	"github.com/k8s-sanare/sanare-operator/internal/sanitizer"
)

const (
	collectTimeout = 30 * time.Second

	maxFailingPods       = 2
	maxPreviousRevisions = 1
	maxEventsPerObject   = 20
	logTailLines         = int64(200)
	logLimitBytes        = int64(64 << 10)

	// A Sanitize request is limited to 4 MiB; the byte budget leaves room
	// for the request envelope.
	maxContextBytes = 3 << 20

	revisionAnnotation    = "deployment.kubernetes.io/revision"
	eventInvolvedUIDField = "involvedObject.uid"
)

var errNoFailingPods = errors.New("no failing pods")

// Fragment IDs are opaque positions, never object or container names: the
// sanitizer does not process IDs, so anything put in them bypasses it.
const (
	idDeployment           = "deployment"
	idDeploymentConditions = "deployment/conditions"
	idDeploymentEvents     = "deployment/events"
)

func replicaSetID(i int) string { return fmt.Sprintf("replicaset/%d", i) }
func podStatusID(i int) string  { return fmt.Sprintf("pod/%d/status", i) }
func podEventsID(i int) string  { return fmt.Sprintf("pod/%d/events", i) }
func containerLogID(pod int, group string, container int, previous bool) string {
	id := fmt.Sprintf("pod/%d/%s/%d/log", pod, group, container)
	if previous {
		id += "/previous"
	}
	return id
}

// collectContext gathers failure context of a Deployment in the formats of
// the sanitizer contract. Manifests and pod statuses are required; events and
// logs are best-effort. Fragments are ordered so that logs come last and are
// the first to be dropped by the budget.
func (r *IncidentReconciler) collectContext(ctx context.Context, dep *appsv1.Deployment) ([]sanitizer.Fragment, error) {
	selector, err := metav1.LabelSelectorAsSelector(dep.Spec.Selector)
	if err != nil {
		return nil, fmt.Errorf("deployment selector: %w", err)
	}

	replicaSets, err := r.ownedReplicaSets(ctx, dep, selector)
	if err != nil {
		return nil, err
	}
	pods, err := r.failingPods(ctx, dep, selector, replicaSets)
	if err != nil {
		return nil, err
	}
	if len(pods) == 0 {
		return nil, errNoFailingPods
	}

	fragments := make([]sanitizer.Fragment, 0, sanitizer.MaxFragments)

	depFragment, err := deploymentFragment(dep)
	if err != nil {
		return nil, err
	}
	fragments = append(fragments, depFragment)

	if len(dep.Status.Conditions) > 0 {
		condFragment, condErr := jsonFragment(sanitizer.FragmentKindJSON, idDeploymentConditions, dep.Status.Conditions)
		if condErr != nil {
			return nil, condErr
		}
		fragments = append(fragments, condFragment)
	}

	for i := range replicaSets {
		if i > maxPreviousRevisions {
			break
		}
		rsFragment, rsErr := replicaSetFragment(replicaSetID(i), &replicaSets[i])
		if rsErr != nil {
			return nil, rsErr
		}
		fragments = append(fragments, rsFragment)
	}

	for i := range pods {
		psFragment, psErr := jsonFragment(sanitizer.FragmentKindStatus, podStatusID(i), pods[i].Status)
		if psErr != nil {
			return nil, psErr
		}
		fragments = append(fragments, psFragment)
	}

	fragments = r.appendEvents(ctx, fragments, idDeploymentEvents, dep.Namespace, dep.UID)
	for i := range pods {
		fragments = r.appendEvents(ctx, fragments, podEventsID(i), pods[i].Namespace, pods[i].UID)
	}

	for i := range pods {
		fragments = append(fragments, r.logFragments(ctx, i, &pods[i])...)
	}

	return applyBudget(fragments), nil
}

// ownedReplicaSets returns ReplicaSets controlled by the Deployment,
// newest revision first.
func (r *IncidentReconciler) ownedReplicaSets(ctx context.Context, dep *appsv1.Deployment, selector labels.Selector) ([]appsv1.ReplicaSet, error) {
	var list appsv1.ReplicaSetList
	if err := r.List(ctx, &list,
		client.InNamespace(dep.Namespace),
		client.MatchingLabelsSelector{Selector: selector},
	); err != nil {
		return nil, fmt.Errorf("list replicasets: %w", err)
	}

	owned := make([]appsv1.ReplicaSet, 0, len(list.Items))
	for i := range list.Items {
		if metav1.IsControlledBy(&list.Items[i], dep) {
			owned = append(owned, list.Items[i])
		}
	}
	sort.Slice(owned, func(i, j int) bool {
		ri, rj := replicaSetRevision(&owned[i]), replicaSetRevision(&owned[j])
		if ri != rj {
			return ri > rj
		}
		return owned[i].Name < owned[j].Name
	})
	return owned, nil
}

func replicaSetRevision(rs *appsv1.ReplicaSet) int64 {
	rev, err := strconv.ParseInt(rs.Annotations[revisionAnnotation], 10, 64)
	if err != nil {
		return 0
	}
	return rev
}

// failingPods returns failing pods of the Deployment's ReplicaSets,
// sorted by name and limited to maxFailingPods.
func (r *IncidentReconciler) failingPods(
	ctx context.Context,
	dep *appsv1.Deployment,
	selector labels.Selector,
	replicaSets []appsv1.ReplicaSet,
) ([]corev1.Pod, error) {
	owners := make(map[types.UID]struct{}, len(replicaSets))
	for i := range replicaSets {
		owners[replicaSets[i].UID] = struct{}{}
	}

	var list corev1.PodList
	if err := r.List(ctx, &list,
		client.InNamespace(dep.Namespace),
		client.MatchingLabelsSelector{Selector: selector},
	); err != nil {
		return nil, fmt.Errorf("list pods: %w", err)
	}

	pods := make([]corev1.Pod, 0, maxFailingPods)
	for i := range list.Items {
		pod := &list.Items[i]
		ref := metav1.GetControllerOf(pod)
		if ref == nil {
			continue
		}
		if _, ok := owners[ref.UID]; !ok {
			continue
		}
		if _, failed := podFailureReason(pod); failed {
			pods = append(pods, *pod)
		}
	}
	sort.Slice(pods, func(i, j int) bool { return pods[i].Name < pods[j].Name })
	if len(pods) > maxFailingPods {
		pods = pods[:maxFailingPods]
	}
	return pods, nil
}

// trimObjectMeta drops fields that only add size and noise. The
// last-applied annotation duplicates the whole manifest, including
// literal env values.
func trimObjectMeta(m *metav1.ObjectMeta) {
	m.ManagedFields = nil
	delete(m.Annotations, corev1.LastAppliedConfigAnnotation)
}

// deploymentManifest is a Deployment without status, as the contract
// requires for FragmentKindManifest. A dedicated type is needed because
// encoding/json does not omit the empty DeploymentStatus struct.
type deploymentManifest struct {
	metav1.TypeMeta `json:",inline"`
	Metadata        metav1.ObjectMeta     `json:"metadata"`
	Spec            appsv1.DeploymentSpec `json:"spec"`
}

func deploymentFragment(dep *appsv1.Deployment) (sanitizer.Fragment, error) {
	manifest := deploymentManifest{
		TypeMeta: metav1.TypeMeta{APIVersion: appsv1.SchemeGroupVersion.String(), Kind: "Deployment"},
		Metadata: *dep.ObjectMeta.DeepCopy(),
		Spec:     *dep.Spec.DeepCopy(),
	}
	trimObjectMeta(&manifest.Metadata)
	return jsonFragment(sanitizer.FragmentKindManifest, idDeployment, manifest)
}

// replicaSetView is not a Deployment, so it is sent as FragmentKindJSON.
// The name is left out: the revision is what the analyzer needs.
type replicaSetView struct {
	Revision int64                  `json:"revision"`
	Template corev1.PodTemplateSpec `json:"template"`
}

func replicaSetFragment(id string, rs *appsv1.ReplicaSet) (sanitizer.Fragment, error) {
	view := replicaSetView{
		Revision: replicaSetRevision(rs),
		Template: rs.Spec.Template,
	}
	return jsonFragment(sanitizer.FragmentKindJSON, id, view)
}

func jsonFragment(kind sanitizer.FragmentKind, id string, v any) (sanitizer.Fragment, error) {
	content, err := json.Marshal(v)
	if err != nil {
		return sanitizer.Fragment{}, fmt.Errorf("marshal %s: %w", id, err)
	}
	return sanitizer.Fragment{ID: id, Kind: kind, Content: content}, nil
}

// appendEvents adds the events fragment of one object, if there are any.
// Events are best-effort: a read error is logged and skipped.
func (r *IncidentReconciler) appendEvents(
	ctx context.Context,
	fragments []sanitizer.Fragment,
	id, namespace string,
	uid types.UID,
) []sanitizer.Fragment {
	events, err := r.eventFragments(ctx, id, namespace, uid)
	if err != nil {
		logf.FromContext(ctx).V(1).Info("Skipping events", "fragment", id, "error", err.Error())
		return fragments
	}
	return append(fragments, events...)
}

// eventFragments reads events of one object directly from the API server:
// a cluster-wide Event informer is expensive, and the field selector is
// evaluated server-side. It returns one FragmentKindEvent fragment with a
// JSON array of the latest events in chronological order, or none if the
// object has no events.
func (r *IncidentReconciler) eventFragments(ctx context.Context, id, namespace string, uid types.UID) ([]sanitizer.Fragment, error) {
	var list corev1.EventList
	if err := r.APIReader.List(ctx, &list,
		client.InNamespace(namespace),
		client.MatchingFields{eventInvolvedUIDField: string(uid)},
	); err != nil {
		return nil, fmt.Errorf("list events: %w", err)
	}
	if len(list.Items) == 0 {
		return nil, nil
	}

	events := list.Items
	sort.Slice(events, func(i, j int) bool {
		ti, tj := eventTimestamp(&events[i]), eventTimestamp(&events[j])
		if !ti.Equal(tj) {
			return ti.Before(tj)
		}
		return events[i].Name < events[j].Name
	})
	if len(events) > maxEventsPerObject {
		events = events[len(events)-maxEventsPerObject:]
	}
	for i := range events {
		events[i].ManagedFields = nil
	}

	f, err := jsonFragment(sanitizer.FragmentKindEvent, id, events)
	if err != nil {
		return nil, err
	}
	return []sanitizer.Fragment{f}, nil
}

func eventTimestamp(e *corev1.Event) time.Time {
	switch {
	case !e.LastTimestamp.IsZero():
		return e.LastTimestamp.Time
	case !e.EventTime.IsZero():
		return e.EventTime.Time
	default:
		return e.CreationTimestamp.Time
	}
}

// logFragments reads logs of failing containers of the pod with index
// podIndex. Errors are skipped: a container that never started (e.g. image
// pull failure) has no logs.
func (r *IncidentReconciler) logFragments(ctx context.Context, podIndex int, pod *corev1.Pod) []sanitizer.Fragment {
	fragments := r.containerLogFragments(ctx, podIndex, pod, "init", pod.Status.InitContainerStatuses)
	return append(fragments, r.containerLogFragments(ctx, podIndex, pod, "container", pod.Status.ContainerStatuses)...)
}

// containerLogFragments reads logs of failing containers from one status
// list; group names the list in fragment IDs.
func (r *IncidentReconciler) containerLogFragments(
	ctx context.Context,
	podIndex int,
	pod *corev1.Pod,
	group string,
	statuses []corev1.ContainerStatus,
) []sanitizer.Fragment {
	log := logf.FromContext(ctx)

	var fragments []sanitizer.Fragment
	for i, cs := range statuses {
		if _, failed := containerFailureReason(cs); !failed {
			continue
		}
		previous, ok := logSource(cs)
		if !ok {
			continue
		}

		opts := &corev1.PodLogOptions{
			Container:  cs.Name,
			Previous:   previous,
			TailLines:  ptr.To(logTailLines),
			LimitBytes: ptr.To(logLimitBytes),
		}
		raw, err := r.Clientset.CoreV1().Pods(pod.Namespace).GetLogs(pod.Name, opts).DoRaw(ctx)
		if err != nil {
			log.V(1).Info("Skipping container logs", "pod", pod.Name, "container", cs.Name, "error", err.Error())
			continue
		}
		if len(raw) == 0 {
			continue
		}

		fragments = append(fragments, sanitizer.Fragment{
			ID:      containerLogID(podIndex, group, i, previous),
			Kind:    sanitizer.FragmentKindLog,
			Content: raw,
		})
	}
	return fragments
}

// logSource decides whether a container has logs and which run to read.
// A restarted container is read from the previous run, where the failure
// happened; a container that never started has no logs.
func logSource(cs corev1.ContainerStatus) (previous bool, ok bool) {
	if cs.RestartCount > 0 {
		return true, true
	}
	if cs.State.Running != nil || cs.State.Terminated != nil {
		return false, true
	}
	return false, false
}

// applyBudget keeps fragments in order while they fit into the limits.
// A fragment that does not fit is skipped, so smaller ones after it may
// still be kept.
func applyBudget(fragments []sanitizer.Fragment) []sanitizer.Fragment {
	kept := make([]sanitizer.Fragment, 0, min(len(fragments), sanitizer.MaxFragments))
	total := 0
	for _, f := range fragments {
		if len(kept) == sanitizer.MaxFragments {
			break
		}
		if total+len(f.Content) > maxContextBytes {
			continue
		}
		kept = append(kept, f)
		total += len(f.Content)
	}
	return kept
}

func contextSize(fragments []sanitizer.Fragment) int {
	total := 0
	for _, f := range fragments {
		total += len(f.Content)
	}
	return total
}
