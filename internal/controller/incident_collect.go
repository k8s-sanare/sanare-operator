package controller

import (
	"bytes"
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
)

const (
	collectTimeout = 30 * time.Second

	maxFailingPods       = 2
	maxPreviousRevisions = 1
	maxEventsPerObject   = 20
	logTailLines         = int64(200)
	logLimitBytes        = int64(64 << 10)

	// Limits of one Sanitize request are 64 fragments and 4 MiB;
	// the byte budget leaves room for the request envelope.
	maxFragments    = 64
	maxContextBytes = 3 << 20

	revisionAnnotation    = "deployment.kubernetes.io/revision"
	eventInvolvedUIDField = "involvedObject.uid"
)

var errNoFailingPods = errors.New("no failing pods")

// collectContext gathers failure context of a Deployment. Manifests and pod
// statuses are required; events and logs are best-effort. Fragments are
// ordered so that logs come last and are the first to be dropped by the budget.
func (r *IncidentReconciler) collectContext(ctx context.Context, dep *appsv1.Deployment) ([]Fragment, error) {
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

	fragments := make([]Fragment, 0, maxFragments)

	depFragment, err := deploymentFragment(dep)
	if err != nil {
		return nil, err
	}
	fragments = append(fragments, depFragment)

	for i := range replicaSets {
		if i > maxPreviousRevisions {
			break
		}
		rsFragment, rsErr := replicaSetFragment(&replicaSets[i])
		if rsErr != nil {
			return nil, rsErr
		}
		fragments = append(fragments, rsFragment)
	}

	for i := range pods {
		psFragment, psErr := podStatusFragment(&pods[i])
		if psErr != nil {
			return nil, psErr
		}
		fragments = append(fragments, psFragment)
	}

	fragments = r.appendEvents(ctx, fragments, "deployment/"+dep.Name+"/events", dep.Namespace, dep.UID)
	for i := range pods {
		fragments = r.appendEvents(ctx, fragments, "pod/"+pods[i].Name+"/events", pods[i].Namespace, pods[i].UID)
	}

	for i := range pods {
		fragments = append(fragments, r.logFragments(ctx, &pods[i])...)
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
		if _, failed := getPodFailureReason(pod); failed {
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

func deploymentFragment(dep *appsv1.Deployment) (Fragment, error) {
	d := dep.DeepCopy()
	d.TypeMeta = metav1.TypeMeta{APIVersion: appsv1.SchemeGroupVersion.String(), Kind: "Deployment"}
	trimObjectMeta(&d.ObjectMeta)
	return jsonFragment(FragmentKindManifest, "deployment/"+d.Name, d)
}

type replicaSetView struct {
	Name     string                 `json:"name"`
	Revision int64                  `json:"revision"`
	Template corev1.PodTemplateSpec `json:"template"`
}

func replicaSetFragment(rs *appsv1.ReplicaSet) (Fragment, error) {
	view := replicaSetView{
		Name:     rs.Name,
		Revision: replicaSetRevision(rs),
		Template: rs.Spec.Template,
	}
	return jsonFragment(FragmentKindManifest, "replicaset/"+rs.Name, view)
}

type podStatusView struct {
	Name                  string                   `json:"name"`
	Phase                 corev1.PodPhase          `json:"phase"`
	InitContainerStatuses []corev1.ContainerStatus `json:"initContainerStatuses,omitempty"`
	ContainerStatuses     []corev1.ContainerStatus `json:"containerStatuses,omitempty"`
}

func podStatusFragment(pod *corev1.Pod) (Fragment, error) {
	view := podStatusView{
		Name:                  pod.Name,
		Phase:                 pod.Status.Phase,
		InitContainerStatuses: pod.Status.InitContainerStatuses,
		ContainerStatuses:     pod.Status.ContainerStatuses,
	}
	return jsonFragment(FragmentKindStatus, "pod/"+pod.Name+"/status", view)
}

func jsonFragment(kind FragmentKind, id string, v any) (Fragment, error) {
	content, err := json.Marshal(v)
	if err != nil {
		return Fragment{}, fmt.Errorf("marshal %s: %w", id, err)
	}
	return Fragment{Kind: kind, ID: id, Content: content}, nil
}

// appendEvents adds the events fragment of one object, if there are any.
// Events are best-effort: a read error is logged and skipped.
func (r *IncidentReconciler) appendEvents(
	ctx context.Context,
	fragments []Fragment,
	id, namespace string,
	uid types.UID,
) []Fragment {
	events, err := r.eventFragments(ctx, id, namespace, uid)
	if err != nil {
		logf.FromContext(ctx).V(1).Info("Skipping events", "fragment", id, "error", err.Error())
		return fragments
	}
	return append(fragments, events...)
}

// eventFragments reads events of one object directly from the API server:
// a cluster-wide Event informer is expensive, and the field selector is
// evaluated server-side. It returns one fragment, or none if the object
// has no events.
func (r *IncidentReconciler) eventFragments(ctx context.Context, id, namespace string, uid types.UID) ([]Fragment, error) {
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

	var b bytes.Buffer
	for i := range events {
		e := &events[i]
		fmt.Fprintf(&b, "%s %s %s x%d: %s\n",
			eventTimestamp(e).UTC().Format(time.RFC3339), e.Type, e.Reason, max(e.Count, 1), e.Message)
	}
	return []Fragment{{Kind: FragmentKindEvent, ID: id, Content: b.Bytes()}}, nil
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

// logFragments reads logs of failing containers. Errors are skipped:
// a container that never started (e.g. image pull failure) has no logs.
func (r *IncidentReconciler) logFragments(ctx context.Context, pod *corev1.Pod) []Fragment {
	log := logf.FromContext(ctx)

	var fragments []Fragment
	for _, statuses := range [][]corev1.ContainerStatus{
		pod.Status.InitContainerStatuses,
		pod.Status.ContainerStatuses,
	} {
		for _, cs := range statuses {
			if _, failed := getContainerFailureReason(cs); !failed {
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

			id := "pod/" + pod.Name + "/" + cs.Name + "/log"
			if previous {
				id += "/previous"
			}
			fragments = append(fragments, Fragment{Kind: FragmentKindLog, ID: id, Content: raw})
		}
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
func applyBudget(fragments []Fragment) []Fragment {
	kept := make([]Fragment, 0, min(len(fragments), maxFragments))
	total := 0
	for _, f := range fragments {
		if len(kept) == maxFragments {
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

func contextSize(fragments []Fragment) int {
	total := 0
	for _, f := range fragments {
		total += len(f.Content)
	}
	return total
}
