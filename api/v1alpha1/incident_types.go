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

package v1alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
)

// Reason - the cause of pod failure that lead to creation of an incident
// +kubebuilder:validation:Enum=CrashLoopBackOff;ImagePullBackOff;OOMKilled;CreateContainerConfigError;ProbeFailure
type Reason string

const (
	ReasonCrashLoopBackOff           Reason = "CrashLoopBackOff"
	ReasonImagePullBackOff           Reason = "ImagePullBackOff"
	ReasonOOMKilled                  Reason = "OOMKilled"
	ReasonCreateContainerConfigError Reason = "CreateContainerConfigError"
	ReasonProbeFailure               Reason = "ProbeFailure"
)

// IncidentPhase - current processing phase of Incident
// +kubebuilder:validation:Enum=Detected;Collecting;Sanitizing;Analyzing;Deobfuscating;Validating;AwaitingApproval;Applying;Verifying;Resolved;Failed
type IncidentPhase string

const (
	PhaseDetected         IncidentPhase = "Detected"
	PhaseCollecting       IncidentPhase = "Collecting"
	PhaseSanitizing       IncidentPhase = "Sanitizing"
	PhaseAnalyzing        IncidentPhase = "Analyzing"
	PhaseValidating       IncidentPhase = "Validating"
	PhaseAwaitingApproval IncidentPhase = "AwaitingApproval"
	PhaseApplying         IncidentPhase = "Applying"
	PhaseVerifying        IncidentPhase = "Verifying"
	PhaseResolved         IncidentPhase = "Resolved"
	PhaseFailed           IncidentPhase = "Failed"
	PhaseSuccess          IncidentPhase = "Success"
)

// Result - result of processing incident
// +kubebuilder:validation:Enum=Resolved;RolledBack;AttemptsExhausted;CircuitOpen;Proposed
type Result string

const (
	ResultResolved          Result = "Resolved"
	ResultRolledBack        Result = "RolledBack"
	ResultAttemptsExhausted Result = "AttemptsExhausted"
	ResultCircuitOpen       Result = "CircuitOpen"
	ResultProposed          Result = "Proposed" // режим DryRun: правка проверена, но не применена
)

// IncidentSpec contains facts of failure of pod
// All fields, except Approval are immutable
type IncidentSpec struct {
	// targetRef - Deployment name
	// +required
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:XValidation:rule="self == oldSelf",message="targetRef is immutable"
	TargetRef string `json:"targetRef"`

	// policyRef - RemediationPolicy name, that defies processing.
	// +required
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:XValidation:rule="self == oldSelf",message="policyRef is immutable"
	PolicyRef string `json:"policyRef"`

	// reason - cause of pod's failure.
	// +required
	// +kubebuilder:validation:XValidation:rule="self == oldSelf",message="reason is immutable"
	Reason Reason `json:"reason"`

	// detectedAt - time stamp of failure detection
	// +required
	// +kubebuilder:validation:XValidation:rule="self == oldSelf",message="detectedAt is immutable"
	DetectedAt metav1.MicroTime `json:"detectedAt"`

	// approval - подтверждение применения правки человеком (режим Approval).
	// Единственное изменяемое поле spec.
	// +optional
	Approval bool `json:"approval,omitempty"`
}

// IncidentStatus defines the observed state of Incident.
type IncidentStatus struct {
	// phase - current phase of processing of incident
	// +optional
	Phase IncidentPhase `json:"phase,omitempty"`

	// attempt - current attempt number
	// +optional
	Attempt int32 `json:"attempt,omitempty"`

	// sessionID - session ID of map table
	// +optional
	SessionID string `json:"sessionID,omitempty"`

	// phaseTransitionTime - cooldown between phases
	// +optional
	PhaseTransitionTime *metav1.MicroTime `json:"phaseTransitionTime,omitempty"`

	// resolvedAt - timestamp of resolving
	// +optional
	ResolvedAt *metav1.MicroTime `json:"resolvedAt,omitempty"`

	// CompletedAt is set when the incident enters a terminal phase (Resolved or Failed).
	// The detector counts the Deployment's cooldown from it.
	// +optional
	CompletedAt *metav1.Time `json:"completedAt,omitempty"`

	// targetGeneration is the generation of the target Deployment after the
	// fix was applied. Verifying waits until the Deployment controller has
	// observed it.
	// +optional
	TargetGeneration int64 `json:"targetGeneration,omitempty"`

	// result - processing result.
	// +optional
	Result Result `json:"result,omitempty"`

	// conditions - standard conditions for kubectl describe.
	// +optional
	// +listType=map
	// +listMapKey=type
	Conditions []metav1.Condition `json:"conditions,omitempty"`

	// observedGeneration - spec version that operator mentioned
	// +optional
	ObservedGeneration int64 `json:"observedGeneration,omitempty"`
}

// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:printcolumn:name="Target",type=string,JSONPath=`.spec.targetRef`
// +kubebuilder:printcolumn:name="Phase",type=string,JSONPath=`.status.phase`
// +kubebuilder:printcolumn:name="Attempt",type=integer,JSONPath=`.status.attempt`
// +kubebuilder:printcolumn:name="Result",type=string,JSONPath=`.status.result`
// +kubebuilder:printcolumn:name="Age",type=date,JSONPath=`.metadata.creationTimestamp`

// Incident is the Schema for the incidents API
type Incident struct {
	metav1.TypeMeta `json:",inline"`

	// metadata is a standard object metadata
	// +optional
	metav1.ObjectMeta `json:"metadata,omitzero"`

	// spec defines the desired state of Incident
	// +required
	Spec IncidentSpec `json:"spec"`

	// status defines the observed state of Incident
	// +optional
	Status IncidentStatus `json:"status,omitzero"`
}

// +kubebuilder:object:root=true

// IncidentList contains a list of Incident
type IncidentList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitzero"`
	Items           []Incident `json:"items"`
}

func init() {
	SchemeBuilder.Register(func(s *runtime.Scheme) error {
		s.AddKnownTypes(SchemeGroupVersion, &Incident{}, &IncidentList{})
		return nil
	})
}
