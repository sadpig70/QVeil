// Package crd defines the PqcTcpTunnel Custom Resource Definition.
//
// API group:   pqc.io
// API version: v1alpha1
// Kind:        PqcTcpTunnel
//
// PqcTcpTunnel is the L4 counterpart of PqcGateway. It tells the operator
// to provision an Envoy listener that terminates PQC-hybrid TLS for a
// non-HTTP upstream (PostgreSQL, MySQL, Redis, Kafka, RabbitMQ, ...).

package crd

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// TcpProtocol is the upstream wire protocol the tunnel speaks.
// +kubebuilder:validation:Enum=postgresql;mysql;redis;kafka;amqp;smtp;imap;generic
type TcpProtocol string

const (
	TcpProtocolPostgreSQL TcpProtocol = "postgresql"
	TcpProtocolMySQL      TcpProtocol = "mysql"
	TcpProtocolRedis      TcpProtocol = "redis"
	TcpProtocolKafka      TcpProtocol = "kafka"
	TcpProtocolAMQP       TcpProtocol = "amqp"
	TcpProtocolSMTP       TcpProtocol = "smtp"
	TcpProtocolIMAP       TcpProtocol = "imap"
	TcpProtocolGeneric    TcpProtocol = "generic"
)

// TcpListenSpec defines the inbound side of the tunnel.
type TcpListenSpec struct {
	// Port is the TCP port the Envoy listener binds.
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:validation:Maximum=65535
	Port int32 `json:"port"`
}

// TcpUpstreamSpec defines the backend service.
type TcpUpstreamSpec struct {
	// Host is the upstream hostname (typically a Kubernetes Service DNS).
	Host string `json:"host"`
	// Port is the upstream port.
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:validation:Maximum=65535
	Port int32 `json:"port"`
}

// TcpTunnelTLSSpec controls the PQC TLS handshake.
type TcpTunnelTLSSpec struct {
	// FallbackPolicy reuses the same enum as PqcGateway.
	// +kubebuilder:default=hybrid
	FallbackPolicy FallbackPolicy `json:"fallbackPolicy"`
	// ClientCertRequired enforces mTLS.
	// +optional
	// +kubebuilder:default=false
	ClientCertRequired bool `json:"clientCertRequired,omitempty"`
	// CertManagerRef references the cert-manager Certificate.
	// +optional
	CertManagerRef *LocalObjectReference `json:"certManagerRef,omitempty"`
	// HandshakeTimeoutMs caps the TLS handshake duration.
	// +optional
	// +kubebuilder:default=5000
	// +kubebuilder:validation:Minimum=100
	// +kubebuilder:validation:Maximum=60000
	HandshakeTimeoutMs int32 `json:"handshakeTimeoutMs,omitempty"`
}

// PqcTcpTunnelSpec is the desired state of a PqcTcpTunnel.
type PqcTcpTunnelSpec struct {
	// Protocol selects per-protocol behavior.
	Protocol TcpProtocol `json:"protocol"`
	// Listen is the inbound listener config.
	Listen TcpListenSpec `json:"listen"`
	// Upstream is the backend connection config.
	Upstream TcpUpstreamSpec `json:"upstream"`
	// TLS controls the PQC handshake parameters.
	TLS TcpTunnelTLSSpec `json:"tls"`
	// EnvoyImage overrides the default PQC-enabled Envoy image.
	// +optional
	// +kubebuilder:default="ghcr.io/pqc-gateway/envoy-pqc:latest"
	EnvoyImage string `json:"envoyImage,omitempty"`
	// Replicas is the number of Envoy proxy replicas.
	// +optional
	// +kubebuilder:default=1
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:validation:Maximum=100
	Replicas *int32 `json:"replicas,omitempty"`
}

// PqcTcpTunnelStatus is the observed state.
type PqcTcpTunnelStatus struct {
	// Conditions reflect the latest observations.
	// +optional
	// +listType=map
	// +listMapKey=type
	Conditions []metav1.Condition `json:"conditions,omitempty"`
	// Phase is the current lifecycle phase.
	// +optional
	Phase PqcTcpTunnelPhase `json:"phase,omitempty"`
	// ObservedGeneration is the most recent generation observed.
	// +optional
	ObservedGeneration int64 `json:"observedGeneration,omitempty"`
	// ReadyReplicas is the number of ready Envoy proxy replicas.
	// +optional
	ReadyReplicas int32 `json:"readyReplicas,omitempty"`
	// DetectedProtocol is the protocol the runtime sniffer reported on the
	// most recent connection (helpful when spec.protocol == generic).
	// +optional
	DetectedProtocol string `json:"detectedProtocol,omitempty"`
	// HandshakesOK / HandshakesFailed are aggregate counters.
	// +optional
	HandshakesOK int64 `json:"handshakesOK,omitempty"`
	// +optional
	HandshakesFailed int64 `json:"handshakesFailed,omitempty"`
}

// PqcTcpTunnelPhase enumerates lifecycle phases.
type PqcTcpTunnelPhase string

const (
	PqcTcpTunnelPhasePending  PqcTcpTunnelPhase = "Pending"
	PqcTcpTunnelPhaseRunning  PqcTcpTunnelPhase = "Running"
	PqcTcpTunnelPhaseDegraded PqcTcpTunnelPhase = "Degraded"
	PqcTcpTunnelPhaseFailed   PqcTcpTunnelPhase = "Failed"
)

// Condition types specific to PqcTcpTunnel.
const (
	TunnelConditionReady           = "Ready"
	TunnelConditionUpstreamReached = "UpstreamReached"
	TunnelConditionCertIssued      = "CertIssued"
)

// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:subresource:scale:specpath=.spec.replicas,statuspath=.status.readyReplicas
// +kubebuilder:resource:shortName=pqctcp,categories=pqc
// +kubebuilder:printcolumn:name="Protocol",type=string,JSONPath=".spec.protocol"
// +kubebuilder:printcolumn:name="Listen",type=integer,JSONPath=".spec.listen.port"
// +kubebuilder:printcolumn:name="Upstream",type=string,JSONPath=".spec.upstream.host"
// +kubebuilder:printcolumn:name="Phase",type=string,JSONPath=".status.phase"
// +kubebuilder:printcolumn:name="Age",type=date,JSONPath=".metadata.creationTimestamp"

// PqcTcpTunnel is the Schema for the pqctcptunnels API.
type PqcTcpTunnel struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	Spec   PqcTcpTunnelSpec   `json:"spec,omitempty"`
	Status PqcTcpTunnelStatus `json:"status,omitempty"`
}

// +kubebuilder:object:root=true

// PqcTcpTunnelList is a list of PqcTcpTunnel.
type PqcTcpTunnelList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []PqcTcpTunnel `json:"items"`
}

// ─── DeepCopy implementations ────────────────────────────────────────────────

func (in *PqcTcpTunnel) DeepCopyInto(out *PqcTcpTunnel) {
	*out = *in
	out.TypeMeta = in.TypeMeta
	in.ObjectMeta.DeepCopyInto(&out.ObjectMeta)
	in.Spec.DeepCopyInto(&out.Spec)
	in.Status.DeepCopyInto(&out.Status)
}

func (in *PqcTcpTunnel) DeepCopy() *PqcTcpTunnel {
	if in == nil {
		return nil
	}
	out := new(PqcTcpTunnel)
	in.DeepCopyInto(out)
	return out
}

func (in *PqcTcpTunnelSpec) DeepCopyInto(out *PqcTcpTunnelSpec) {
	*out = *in
	out.Listen = in.Listen
	out.Upstream = in.Upstream
	out.TLS = in.TLS
	if in.TLS.CertManagerRef != nil {
		ref := *in.TLS.CertManagerRef
		out.TLS.CertManagerRef = &ref
	}
	if in.Replicas != nil {
		r := *in.Replicas
		out.Replicas = &r
	}
}

func (in *PqcTcpTunnelStatus) DeepCopyInto(out *PqcTcpTunnelStatus) {
	*out = *in
	if in.Conditions != nil {
		out.Conditions = make([]metav1.Condition, len(in.Conditions))
		copy(out.Conditions, in.Conditions)
	}
}

func (in *PqcTcpTunnelList) DeepCopyInto(out *PqcTcpTunnelList) {
	*out = *in
	out.TypeMeta = in.TypeMeta
	in.ListMeta.DeepCopyInto(&out.ListMeta)
	if in.Items != nil {
		out.Items = make([]PqcTcpTunnel, len(in.Items))
		for i := range in.Items {
			in.Items[i].DeepCopyInto(&out.Items[i])
		}
	}
}

func (in *PqcTcpTunnelList) DeepCopy() *PqcTcpTunnelList {
	if in == nil {
		return nil
	}
	out := new(PqcTcpTunnelList)
	in.DeepCopyInto(out)
	return out
}

func init() {
	// Production code:
	//   SchemeBuilder.Register(&PqcTcpTunnel{}, &PqcTcpTunnelList{})
}
