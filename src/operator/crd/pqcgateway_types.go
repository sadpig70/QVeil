// Package crd defines the PqcGateway Custom Resource Definition types.
//
// API group: pqc.io
// API version: v1alpha1
// Kind: PqcGateway
//
// Usage with kubebuilder:
//   //go:generate controller-gen object:headerFile="hack/boilerplate.go.txt" paths="./..."
package crd

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// FallbackPolicy defines the TLS fallback behavior.
// +kubebuilder:validation:Enum=pqc_only;hybrid;classical_fallback
type FallbackPolicy string

const (
	// FallbackPolicyPqcOnly rejects clients that do not support PQC key exchange.
	FallbackPolicyPqcOnly FallbackPolicy = "pqc_only"
	// FallbackPolicyHybrid uses hybrid classical+PQC key exchange (recommended).
	FallbackPolicyHybrid FallbackPolicy = "hybrid"
	// FallbackPolicyClassicalFallback falls back to classical TLS when PQC unavailable.
	FallbackPolicyClassicalFallback FallbackPolicy = "classical_fallback"
)

// PqcGatewaySpec defines the desired state of PqcGateway.
type PqcGatewaySpec struct {
	// EnvoyImage is the PQC-enabled Envoy container image.
	// +kubebuilder:default="ghcr.io/pqc-gateway/envoy-pqc:latest"
	// +optional
	EnvoyImage string `json:"envoyImage,omitempty"`

	// FallbackPolicy controls how the gateway handles non-PQC clients.
	// +kubebuilder:default=hybrid
	FallbackPolicy FallbackPolicy `json:"fallbackPolicy"`

	// CertManagerRef references the cert-manager Certificate resource
	// that provides the TLS certificate for this gateway.
	// +optional
	CertManagerRef *LocalObjectReference `json:"certManagerRef,omitempty"`

	// HndlEnabled activates the HNDL (Harvest-Now-Decrypt-Later) anomaly detector.
	// When enabled, each new connection is scored by the HNDL FastAPI service.
	// +optional
	// +kubebuilder:default=false
	HndlEnabled bool `json:"hndlEnabled,omitempty"`

	// HndlServiceRef references the Kubernetes Service exposing the HNDL scoring API.
	// Required when HndlEnabled is true.
	// +optional
	HndlServiceRef *LocalObjectReference `json:"hndlServiceRef,omitempty"`

	// Replicas is the number of Envoy sidecar instances (for standalone mode).
	// +kubebuilder:default=1
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:validation:Maximum=100
	// +optional
	Replicas *int32 `json:"replicas,omitempty"`

	// ListenPort is the port on which the PQC Envoy proxy listens.
	// +kubebuilder:default=8443
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:validation:Maximum=65535
	// +optional
	ListenPort int32 `json:"listenPort,omitempty"`

	// UpstreamService is the backend service to proxy to.
	// +optional
	UpstreamService *ServiceReference `json:"upstreamService,omitempty"`
}

// LocalObjectReference contains enough information to let you locate the
// referenced object inside the same namespace.
type LocalObjectReference struct {
	// Name of the referenced object.
	Name string `json:"name"`
}

// ServiceReference holds a reference to a Kubernetes Service.
type ServiceReference struct {
	// Name is the name of the Service.
	Name string `json:"name"`
	// Port is the service port to forward traffic to.
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:validation:Maximum=65535
	Port int32 `json:"port"`
}

// PqcGatewayStatus defines the observed state of PqcGateway.
type PqcGatewayStatus struct {
	// Conditions represent the latest available observations of the PqcGateway state.
	// +optional
	// +listType=map
	// +listMapKey=type
	Conditions []metav1.Condition `json:"conditions,omitempty"`

	// Phase is the current lifecycle phase of the gateway.
	// +optional
	Phase PqcGatewayPhase `json:"phase,omitempty"`

	// ObservedGeneration is the most recent generation observed for this resource.
	// +optional
	ObservedGeneration int64 `json:"observedGeneration,omitempty"`

	// ReadyReplicas is the number of Envoy replicas that are ready.
	// +optional
	ReadyReplicas int32 `json:"readyReplicas,omitempty"`

	// CertificateExpiry is the expiry time of the current TLS certificate.
	// +optional
	CertificateExpiry *metav1.Time `json:"certificateExpiry,omitempty"`

	// LastRotationTime is when the TLS certificate was last rotated.
	// +optional
	LastRotationTime *metav1.Time `json:"lastRotationTime,omitempty"`
}

// PqcGatewayPhase represents the lifecycle phase of the gateway.
type PqcGatewayPhase string

const (
	// PqcGatewayPhasePending means the gateway is being provisioned.
	PqcGatewayPhasePending PqcGatewayPhase = "Pending"
	// PqcGatewayPhaseRunning means the gateway is running and healthy.
	PqcGatewayPhaseRunning PqcGatewayPhase = "Running"
	// PqcGatewayPhaseDegraded means the gateway is running but with reduced functionality.
	PqcGatewayPhaseDegraded PqcGatewayPhase = "Degraded"
	// PqcGatewayPhaseFailed means the gateway has failed to start.
	PqcGatewayPhaseFailed PqcGatewayPhase = "Failed"
)

// Condition types for PqcGateway
const (
	// ConditionReady indicates the gateway is fully operational.
	ConditionReady = "Ready"
	// ConditionCertIssued indicates a valid TLS certificate has been issued.
	ConditionCertIssued = "CertIssued"
	// ConditionSidecarInjected indicates the sidecar has been injected into target pods.
	ConditionSidecarInjected = "SidecarInjected"
)

// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:subresource:scale:specpath=.spec.replicas,statuspath=.status.readyReplicas
// +kubebuilder:resource:shortName=pqcgw,categories=pqc
// +kubebuilder:printcolumn:name="Phase",type=string,JSONPath=".status.phase"
// +kubebuilder:printcolumn:name="Ready",type=string,JSONPath=".status.conditions[?(@.type=='Ready')].status"
// +kubebuilder:printcolumn:name="Policy",type=string,JSONPath=".spec.fallbackPolicy"
// +kubebuilder:printcolumn:name="Age",type=date,JSONPath=".metadata.creationTimestamp"

// PqcGateway is the Schema for the pqcgateways API.
// It defines a PQC-enabled API gateway sidecar deployment.
type PqcGateway struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	Spec   PqcGatewaySpec   `json:"spec,omitempty"`
	Status PqcGatewayStatus `json:"status,omitempty"`
}

// +kubebuilder:object:root=true

// PqcGatewayList contains a list of PqcGateway resources.
type PqcGatewayList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []PqcGateway `json:"items"`
}

// DeepCopyInto copies all properties of this object into another object.
func (in *PqcGateway) DeepCopyInto(out *PqcGateway) {
	*out = *in
	out.TypeMeta = in.TypeMeta
	in.ObjectMeta.DeepCopyInto(&out.ObjectMeta)
	in.Spec.DeepCopyInto(&out.Spec)
	in.Status.DeepCopyInto(&out.Status)
}

// DeepCopy creates a deep copy of PqcGateway.
func (in *PqcGateway) DeepCopy() *PqcGateway {
	if in == nil {
		return nil
	}
	out := new(PqcGateway)
	in.DeepCopyInto(out)
	return out
}

// DeepCopyInto for PqcGatewaySpec
func (in *PqcGatewaySpec) DeepCopyInto(out *PqcGatewaySpec) {
	*out = *in
	if in.CertManagerRef != nil {
		ref := *in.CertManagerRef
		out.CertManagerRef = &ref
	}
	if in.HndlServiceRef != nil {
		ref := *in.HndlServiceRef
		out.HndlServiceRef = &ref
	}
	if in.Replicas != nil {
		r := *in.Replicas
		out.Replicas = &r
	}
	if in.UpstreamService != nil {
		svc := *in.UpstreamService
		out.UpstreamService = &svc
	}
}

// DeepCopyInto for PqcGatewayStatus
func (in *PqcGatewayStatus) DeepCopyInto(out *PqcGatewayStatus) {
	*out = *in
	if in.Conditions != nil {
		out.Conditions = make([]metav1.Condition, len(in.Conditions))
		copy(out.Conditions, in.Conditions)
	}
	if in.CertificateExpiry != nil {
		t := *in.CertificateExpiry
		out.CertificateExpiry = &t
	}
	if in.LastRotationTime != nil {
		t := *in.LastRotationTime
		out.LastRotationTime = &t
	}
}

func init() {
	// Register types with the scheme builder in production code
	// SchemeBuilder.Register(&PqcGateway{}, &PqcGatewayList{})
}
