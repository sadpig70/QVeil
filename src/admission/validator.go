// Package main — Core admission validation logic.
package main

import (
	"encoding/json"
	"fmt"
	"strings"

	admissionv1 "k8s.io/api/admission/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

const (
	// AnnotationInject is the pod annotation that opts-in to PQC sidecar injection.
	AnnotationInject = "pqc.io/inject"
	// AnnotationExempt is the pod annotation that explicitly waives the gate
	// (used in conjunction with the policy exemption-reason field).
	AnnotationExempt = "pqc.io/exempt"
	// AnnotationExemptReason carries the operator-supplied justification.
	AnnotationExemptReason = "pqc.io/exempt-reason"
	// LabelPQCEnabled is a label that may also be used to opt-in.
	LabelPQCEnabled = "pqc.io/enabled"
)

// CommonTLSPorts is the set of TCP ports that we treat as TLS-bearing
// unless the container otherwise marks them.
var CommonTLSPorts = map[int32]struct{}{
	443:   {},
	853:   {}, // DNS over TLS
	993:   {}, // IMAPS
	995:   {}, // POP3S
	8443:  {},
	9443:  {},
	6443:  {}, // kube-apiserver
	15443: {}, // istio mTLS
}

// Validator runs admission decisions against a policy.
type Validator struct {
	Policy *PolicyConfig
}

// NewValidator constructs a Validator using the given policy.
func NewValidator(p *PolicyConfig) *Validator {
	if p == nil {
		p = DefaultPolicyConfig()
	}
	return &Validator{Policy: p}
}

// Validate inspects a single AdmissionRequest and returns an AdmissionResponse.
func (v *Validator) Validate(req *admissionv1.AdmissionRequest) *admissionv1.AdmissionResponse {
	if req == nil {
		return deny("nil admission request")
	}

	// Only gate CREATE operations — UPDATE/DELETE pass through.
	if req.Operation != admissionv1.Create {
		return allow("non-create operation")
	}

	// Namespace allowlist short-circuits before parsing.
	if v.Policy.IsNamespaceAllowed(req.Namespace) {
		return allow(fmt.Sprintf("namespace %q is on the system allowlist", req.Namespace))
	}

	switch strings.ToLower(req.Kind.Kind) {
	case "pod":
		return v.validatePod(req)
	case "deployment", "statefulset", "daemonset":
		return v.validatePodTemplateOwner(req)
	}
	// Other kinds — out of scope for this gate.
	return allow(fmt.Sprintf("kind %q not gated", req.Kind.Kind))
}

func (v *Validator) validatePod(req *admissionv1.AdmissionRequest) *admissionv1.AdmissionResponse {
	var pod corev1.Pod
	if err := json.Unmarshal(req.Object.Raw, &pod); err != nil {
		return deny(fmt.Sprintf("failed to decode Pod: %v", err))
	}

	exposes, ports := podExposesTLS(&pod, v.Policy)
	if !exposes {
		return allow("pod does not expose TLS ports")
	}

	if v.Policy.IsObjectExempt(pod.Namespace, pod.Labels, pod.Annotations) {
		return allow("pod is exempt by policy")
	}

	if podHasPQC(&pod.ObjectMeta) {
		return allow("pod opts in via pqc.io/inject")
	}

	return deny(fmt.Sprintf(
		"PQC migration gate: Pod %q exposes TLS ports %v but is missing the %q annotation. "+
			"Either set %q=\"true\" to inject the QVeil sidecar, or request an exemption "+
			"by adding %q + %q.",
		pod.Name, ports, AnnotationInject,
		AnnotationInject,
		AnnotationExempt, AnnotationExemptReason,
	))
}

// podTemplateBearer is a minimal type that captures the Pod template
// from Deployment/StatefulSet/DaemonSet without pulling in apps/v1 directly.
type podTemplateBearer struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`
	Spec              struct {
		Template corev1.PodTemplateSpec `json:"template"`
	} `json:"spec"`
}

func (v *Validator) validatePodTemplateOwner(req *admissionv1.AdmissionRequest) *admissionv1.AdmissionResponse {
	var owner podTemplateBearer
	if err := json.Unmarshal(req.Object.Raw, &owner); err != nil {
		return deny(fmt.Sprintf("failed to decode %s: %v", req.Kind.Kind, err))
	}

	pod := corev1.Pod{
		ObjectMeta: owner.Spec.Template.ObjectMeta,
		Spec:       owner.Spec.Template.Spec,
	}
	if pod.Namespace == "" {
		pod.Namespace = req.Namespace
	}

	exposes, ports := podExposesTLS(&pod, v.Policy)
	if !exposes {
		return allow(fmt.Sprintf("%s template does not expose TLS ports", req.Kind.Kind))
	}

	// Both the workload object itself and its template can opt-in / be exempt.
	if v.Policy.IsObjectExempt(req.Namespace, owner.Labels, owner.Annotations) ||
		v.Policy.IsObjectExempt(pod.Namespace, pod.Labels, pod.Annotations) {
		return allow(fmt.Sprintf("%s is exempt by policy", req.Kind.Kind))
	}
	if podHasPQC(&owner.ObjectMeta) || podHasPQC(&pod.ObjectMeta) {
		return allow("workload opts in via pqc.io/inject")
	}

	return deny(fmt.Sprintf(
		"PQC migration gate: %s %q exposes TLS ports %v but is missing %q on the pod template.",
		req.Kind.Kind, owner.Name, ports, AnnotationInject,
	))
}

// podExposesTLS returns true if the pod declares any port that the policy
// considers a TLS-bearing port. The matching port numbers are returned for
// inclusion in error messages.
func podExposesTLS(pod *corev1.Pod, p *PolicyConfig) (bool, []int32) {
	tlsPorts := p.MergedTLSPorts()
	var matched []int32
	for _, c := range pod.Spec.Containers {
		for _, port := range c.Ports {
			if _, ok := tlsPorts[port.ContainerPort]; ok {
				matched = append(matched, port.ContainerPort)
				continue
			}
			if strings.Contains(strings.ToLower(port.Name), "tls") ||
				strings.Contains(strings.ToLower(port.Name), "https") {
				matched = append(matched, port.ContainerPort)
			}
		}
	}
	return len(matched) > 0, matched
}

func podHasPQC(meta *metav1.ObjectMeta) bool {
	if meta == nil {
		return false
	}
	if v, ok := meta.Annotations[AnnotationInject]; ok && strings.EqualFold(v, "true") {
		return true
	}
	if v, ok := meta.Labels[LabelPQCEnabled]; ok && strings.EqualFold(v, "true") {
		return true
	}
	return false
}

func allow(reason string) *admissionv1.AdmissionResponse {
	return &admissionv1.AdmissionResponse{
		Allowed: true,
		Result: &metav1.Status{
			Code:    200,
			Message: reason,
		},
	}
}

func deny(reason string) *admissionv1.AdmissionResponse {
	return &admissionv1.AdmissionResponse{
		Allowed: false,
		Result: &metav1.Status{
			Code:    403,
			Reason:  metav1.StatusReasonForbidden,
			Message: reason,
		},
	}
}
