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

// Mode - the extent to which the operator acts independently.
// +kubebuilder:validation:Enum=DryRun;Approval;Auto
type Mode string

const (
	ModeDryRun   Mode = "DryRun"   // only suggests edit
	ModeApproval Mode = "Approval" // apply after person's confirmation
	ModeAuto     Mode = "Auto"     // apply independently
)

// Analyzer - resource that forms edit
// +kubebuilder:validation:Enum=Rules;External
type Analyzer string

const (
	AnalyzerRules    Analyzer = "Rules"
	AnalyzerExternal Analyzer = "External"
)

// CircuitBreaker - a safeguard against mass failures.
type CircuitBreaker struct {
	// maxActiveIncidents - threshold of concurrent incidents
	// +optional
	// +kubebuilder:validation:Minimum=1
	MaxActiveIncidents int32 `json:"maxActiveIncidents,omitempty"`
}

// RemediationPolicySpec defines the desired state of RemediationPolicy
type RemediationPolicySpec struct {
	// targetSelector - which pods in deployment.spec.template in namespace are covered by policy.
	// Required, but empty selector {} is acceptable
	// +required
	TargetSelector metav1.LabelSelector `json:"targetSelector"`

	// mode - extent
	// +optional
	// +kubebuilder:default=DryRun
	Mode Mode `json:"mode,omitempty"`

	// analyzer - type of analyzer that forms edit
	// +optional
	// +kubebuilder:default=Rules
	Analyzer Analyzer `json:"analyzer,omitempty"`

	// maxAttempts - threshold of attempts
	// +optional
	// +kubebuilder:default=3
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:validation:Maximum=10
	MaxAttempts int32 `json:"maxAttempts,omitempty"`

	// allowedPaths - fields that are acceptable to change
	// +required
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:items:XValidation:rule="self.startsWith('/spec/template')",message="path must be inside /spec/template"
	AllowedPaths []string `json:"allowedPaths"`

	// cooldown - pause between sessions
	// +optional
	// +kubebuilder:default="10m"
	Cooldown *metav1.Duration `json:"cooldown,omitempty"`

	// verifyTimeout - awaiting time until update result
	// +optional
	// +kubebuilder:default="5m"
	VerifyTimeout *metav1.Duration `json:"verifyTimeout,omitempty"`

	// mappingTTL - mapping table ttl
	// +optional
	// +kubebuilder:default="10m"
	// +kubebuilder:validation:XValidation:rule="duration(self) <= duration('1h')",message="mappingTTL must be at most 1h"
	MappingTTL *metav1.Duration `json:"mappingTTL,omitempty"`

	// circuitBreaker - a safeguard against mass failures.
	// +optional
	CircuitBreaker CircuitBreaker `json:"circuitBreaker,omitzero"`
}

// RemediationPolicyStatus defines the observed state of RemediationPolicy.
type RemediationPolicyStatus struct {
	// conditions - default conditions for kubebuilder
	// +optional
	// +listType=map
	// +listMapKey=type
	Conditions []metav1.Condition `json:"conditions,omitempty"`

	// matchedTargets - amount of Deployments matching policy
	// +optional
	MatchedTargets int32 `json:"matchedTargets,omitempty"`

	// activeIncidents - number of active incidents
	// +optional
	ActiveIncidents int32 `json:"activeIncidents,omitempty"`

	// observedGeneration - spec version
	// +optional
	ObservedGeneration int64 `json:"observedGeneration,omitempty"`
}

// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:printcolumn:name="Mode",type=string,JSONPath=`.spec.mode`
// +kubebuilder:printcolumn:name="Targets",type=integer,JSONPath=`.status.matchedTargets`
// +kubebuilder:printcolumn:name="Active",type=integer,JSONPath=`.status.activeIncidents`
// +kubebuilder:printcolumn:name="Age",type=date,JSONPath=`.metadata.creationTimestamp`

// RemediationPolicy is the Schema for the remediationpolicies API
type RemediationPolicy struct {
	metav1.TypeMeta `json:",inline"`

	// metadata is a standard object metadata
	// +optional
	metav1.ObjectMeta `json:"metadata,omitzero"`

	// spec defines the desired state of RemediationPolicy
	// +required
	Spec RemediationPolicySpec `json:"spec"`

	// status defines the observed state of RemediationPolicy
	// +optional
	Status RemediationPolicyStatus `json:"status,omitzero"`
}

// +kubebuilder:object:root=true

// RemediationPolicyList contains a list of RemediationPolicy
type RemediationPolicyList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitzero"`
	Items           []RemediationPolicy `json:"items"`
}

func init() {
	SchemeBuilder.Register(func(s *runtime.Scheme) error {
		s.AddKnownTypes(SchemeGroupVersion, &RemediationPolicy{}, &RemediationPolicyList{})
		return nil
	})
}
