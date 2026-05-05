// Package webhook implements the PQC sidecar injection mutating admission webhook.
//
// When a Pod is admitted with annotation pqc.io/inject=true, this webhook
// injects two additional containers:
//   1. init container: pqc-cert-fetch — fetches the PQC certificate from SPIRE
//   2. sidecar:        pqc-envoy      — the PQC-enabled Envoy proxy
//
// Non-annotated Pods are passed through unchanged.
package webhook

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/webhook/admission"
)

const (
	// InjectAnnotation is the annotation that triggers sidecar injection.
	InjectAnnotation = "pqc.io/inject"
	// InjectedAnnotation is set on pods after injection to prevent re-injection.
	InjectedAnnotation = "pqc.io/injected"
	// DefaultEnvoyImage is the default PQC Envoy image.
	DefaultEnvoyImage = "ghcr.io/pqc-gateway/envoy-pqc:latest"
	// DefaultCertFetchImage is the default cert-fetch init container image.
	DefaultCertFetchImage = "ghcr.io/pqc-gateway/pqc-cert-fetch:latest"
)

// InjectorConfig controls sidecar injection behavior.
type InjectorConfig struct {
	// EnvoyImage is the PQC-enabled Envoy container image.
	EnvoyImage string
	// CertFetchImage is the init container image for certificate retrieval.
	CertFetchImage string
	// EnvoyListenPort is the port the sidecar Envoy listens on.
	EnvoyListenPort int32
	// SpireAgentSocket is the SPIRE agent Unix socket path.
	SpireAgentSocket string
	// FallbackPolicy is the default PQC fallback policy for injected sidecars.
	FallbackPolicy string
}

// DefaultInjectorConfig returns sensible injection defaults.
func DefaultInjectorConfig() *InjectorConfig {
	return &InjectorConfig{
		EnvoyImage:       DefaultEnvoyImage,
		CertFetchImage:   DefaultCertFetchImage,
		EnvoyListenPort:  8443,
		SpireAgentSocket: "/run/spire/sockets/agent.sock",
		FallbackPolicy:   "hybrid",
	}
}

// SidecarInjector is the mutating admission webhook handler.
type SidecarInjector struct {
	Client  client.Client
	Decoder *admission.Decoder
	Config  *InjectorConfig
}

// Handle processes Pod admission requests.
// Pods annotated with pqc.io/inject=true receive the PQC sidecar containers.
func (si *SidecarInjector) Handle(ctx context.Context, req admission.Request) admission.Response {
	pod := &corev1.Pod{}
	if err := si.Decoder.DecodeRaw(req.Object, pod); err != nil {
		return admission.Errored(http.StatusBadRequest,
			fmt.Errorf("decoding pod: %w", err))
	}

	// Skip if injection not requested
	if pod.Annotations[InjectAnnotation] != "true" {
		return admission.Allowed("pqc.io/inject annotation not set — skipping injection")
	}

	// Skip if already injected (prevents double-injection on updates)
	if pod.Annotations[InjectedAnnotation] == "true" {
		return admission.Allowed("pod already has PQC sidecar injected")
	}

	// Perform injection
	mutated := pod.DeepCopy()
	si.inject(mutated)

	// Build JSON patch
	marshaledPod, err := json.Marshal(mutated)
	if err != nil {
		return admission.Errored(http.StatusInternalServerError,
			fmt.Errorf("marshaling mutated pod: %w", err))
	}

	return admission.PatchResponseFromRaw(req.Object.Raw, marshaledPod)
}

// inject modifies the pod spec to add:
//   1. An init container that fetches the PQC certificate from SPIRE
//   2. An Envoy sidecar container for PQC TLS termination
//   3. Required volumes (SPIRE socket, cert mount, envoy config)
func (si *SidecarInjector) inject(pod *corev1.Pod) {
	if pod.Annotations == nil {
		pod.Annotations = make(map[string]string)
	}
	pod.Annotations[InjectedAnnotation] = "true"

	// Ensure cert volume exists
	pod.Spec.Volumes = appendIfNotExists(pod.Spec.Volumes, si.certVolume())
	pod.Spec.Volumes = appendIfNotExists(pod.Spec.Volumes, si.spireSocketVolume())
	pod.Spec.Volumes = appendIfNotExists(pod.Spec.Volumes, si.envoyConfigVolume(pod))

	// Prepend init container (runs before application containers)
	pod.Spec.InitContainers = append([]corev1.Container{si.certFetchContainer()},
		pod.Spec.InitContainers...)

	// Append sidecar container
	pod.Spec.Containers = append(pod.Spec.Containers, si.envoySidecarContainer())
}

// certFetchContainer returns the init container spec for PQC certificate retrieval.
func (si *SidecarInjector) certFetchContainer() corev1.Container {
	image := si.Config.CertFetchImage
	if image == "" {
		image = DefaultCertFetchImage
	}
	return corev1.Container{
		Name:  "pqc-cert-fetch",
		Image: image,
		Args: []string{
			"--spire-socket", si.Config.SpireAgentSocket,
			"--output-dir", "/etc/pqc/certs",
		},
		Env: []corev1.EnvVar{
			{Name: "SPIRE_AGENT_SOCKET", Value: si.Config.SpireAgentSocket},
		},
		VolumeMounts: []corev1.VolumeMount{
			{Name: "pqc-certs", MountPath: "/etc/pqc/certs"},
			{Name: "spire-agent-socket", MountPath: "/run/spire/sockets", ReadOnly: true},
		},
		Resources: corev1.ResourceRequirements{
			Requests: corev1.ResourceList{
				corev1.ResourceCPU:    resource.MustParse("10m"),
				corev1.ResourceMemory: resource.MustParse("32Mi"),
			},
			Limits: corev1.ResourceList{
				corev1.ResourceCPU:    resource.MustParse("50m"),
				corev1.ResourceMemory: resource.MustParse("64Mi"),
			},
		},
	}
}

// envoySidecarContainer returns the PQC Envoy sidecar container spec.
func (si *SidecarInjector) envoySidecarContainer() corev1.Container {
	image := si.Config.EnvoyImage
	if image == "" {
		image = DefaultEnvoyImage
	}
	listenPort := si.Config.EnvoyListenPort
	if listenPort == 0 {
		listenPort = 8443
	}
	return corev1.Container{
		Name:  "pqc-envoy",
		Image: image,
		Args: []string{
			"-c", "/etc/envoy/bootstrap.yaml",
			"--log-level", "info",
		},
		Ports: []corev1.ContainerPort{
			{Name: "pqc-https", ContainerPort: listenPort, Protocol: corev1.ProtocolTCP},
			{Name: "admin", ContainerPort: 9901, Protocol: corev1.ProtocolTCP},
		},
		Env: []corev1.EnvVar{
			{Name: "PQC_FALLBACK_POLICY", Value: si.Config.FallbackPolicy},
			{Name: "PQC_LISTEN_PORT", Value: fmt.Sprintf("%d", listenPort)},
		},
		VolumeMounts: []corev1.VolumeMount{
			{Name: "pqc-certs", MountPath: "/etc/pqc/certs", ReadOnly: true},
			{Name: "envoy-config", MountPath: "/etc/envoy", ReadOnly: true},
		},
		ReadinessProbe: &corev1.Probe{
			ProbeHandler: corev1.ProbeHandler{
				HTTPGet: &corev1.HTTPGetAction{
					Path:   "/ready",
					Port:   intstrFromInt(9901),
					Scheme: corev1.URISchemeHTTP,
				},
			},
			InitialDelaySeconds: 3,
			PeriodSeconds:       5,
			FailureThreshold:    3,
		},
		Resources: corev1.ResourceRequirements{
			Requests: corev1.ResourceList{
				corev1.ResourceCPU:    resource.MustParse("100m"),
				corev1.ResourceMemory: resource.MustParse("128Mi"),
			},
			Limits: corev1.ResourceList{
				corev1.ResourceCPU:    resource.MustParse("500m"),
				corev1.ResourceMemory: resource.MustParse("256Mi"),
			},
		},
	}
}

// Volume helpers
func (si *SidecarInjector) certVolume() corev1.Volume {
	return corev1.Volume{
		Name:         "pqc-certs",
		VolumeSource: corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{}},
	}
}

func (si *SidecarInjector) spireSocketVolume() corev1.Volume {
	return corev1.Volume{
		Name: "spire-agent-socket",
		VolumeSource: corev1.VolumeSource{
			HostPath: &corev1.HostPathVolumeSource{
				Path: "/run/spire/sockets",
				Type: hostPathTypePtr(corev1.HostPathDirectoryOrCreate),
			},
		},
	}
}

func (si *SidecarInjector) envoyConfigVolume(pod *corev1.Pod) corev1.Volume {
	cmName := fmt.Sprintf("%s-envoy-config",
		firstNonEmpty(pod.Labels["app"], pod.GenerateName, "default"))
	return corev1.Volume{
		Name: "envoy-config",
		VolumeSource: corev1.VolumeSource{
			ConfigMap: &corev1.ConfigMapVolumeSource{
				LocalObjectReference: corev1.LocalObjectReference{Name: cmName},
				Optional:             boolPtr(true),
			},
		},
	}
}

// appendIfNotExists adds the volume to the list only if no volume with the same name exists.
func appendIfNotExists(volumes []corev1.Volume, v corev1.Volume) []corev1.Volume {
	for _, existing := range volumes {
		if existing.Name == v.Name {
			return volumes
		}
	}
	return append(volumes, v)
}

func hostPathTypePtr(t corev1.HostPathType) *corev1.HostPathType { return &t }
func boolPtr(b bool) *bool                                        { return &b }
func intstrFromInt(i int32) interface{}                           { return i }

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return "unknown"
}
