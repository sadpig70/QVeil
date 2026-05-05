package main

import (
	"encoding/json"
	"strings"
	"testing"

	admissionv1 "k8s.io/api/admission/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
)

func mustMarshal(t *testing.T, v interface{}) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	return b
}

func newPodReq(t *testing.T, ns string, pod corev1.Pod) *admissionv1.AdmissionRequest {
	pod.Namespace = ns
	return &admissionv1.AdmissionRequest{
		Operation: admissionv1.Create,
		Namespace: ns,
		Kind:      metav1.GroupVersionKind{Group: "", Version: "v1", Kind: "Pod"},
		Object:    runtime.RawExtension{Raw: mustMarshal(t, pod)},
	}
}

func tlsPod(name string) corev1.Pod {
	return corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: name},
		Spec: corev1.PodSpec{
			Containers: []corev1.Container{{
				Name:  "app",
				Image: "example/app:latest",
				Ports: []corev1.ContainerPort{{ContainerPort: 443, Name: "https"}},
			}},
		},
	}
}

func TestValidator_AllowsNonTLSPod(t *testing.T) {
	v := NewValidator(DefaultPolicyConfig())
	pod := corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "plain"},
		Spec: corev1.PodSpec{
			Containers: []corev1.Container{{
				Name:  "app",
				Ports: []corev1.ContainerPort{{ContainerPort: 8080}},
			}},
		},
	}
	req := newPodReq(t, "default", pod)
	resp := v.Validate(req)
	if !resp.Allowed {
		t.Fatalf("expected allowed; got denied: %s", resp.Result.Message)
	}
}

func TestValidator_DeniesTLSPodWithoutAnnotation(t *testing.T) {
	v := NewValidator(DefaultPolicyConfig())
	req := newPodReq(t, "default", tlsPod("billing"))
	resp := v.Validate(req)
	if resp.Allowed {
		t.Fatalf("expected denial for TLS pod without annotation")
	}
	if !strings.Contains(resp.Result.Message, "PQC migration gate") {
		t.Fatalf("error should mention PQC gate: %q", resp.Result.Message)
	}
}

func TestValidator_AllowsWithInjectAnnotation(t *testing.T) {
	v := NewValidator(DefaultPolicyConfig())
	pod := tlsPod("billing")
	pod.Annotations = map[string]string{AnnotationInject: "true"}
	resp := v.Validate(newPodReq(t, "default", pod))
	if !resp.Allowed {
		t.Fatalf("expected allow for opt-in pod, got %q", resp.Result.Message)
	}
}

func TestValidator_AllowsWithEnabledLabel(t *testing.T) {
	v := NewValidator(DefaultPolicyConfig())
	pod := tlsPod("billing")
	pod.Labels = map[string]string{LabelPQCEnabled: "true"}
	resp := v.Validate(newPodReq(t, "default", pod))
	if !resp.Allowed {
		t.Fatalf("expected allow for label opt-in: %q", resp.Result.Message)
	}
}

func TestValidator_AllowlistedNamespace(t *testing.T) {
	v := NewValidator(DefaultPolicyConfig())
	resp := v.Validate(newPodReq(t, "kube-system", tlsPod("kube-controller")))
	if !resp.Allowed {
		t.Fatalf("expected allow for kube-system namespace, got %q", resp.Result.Message)
	}
}

func TestValidator_ExemptionRequiresReason(t *testing.T) {
	policy := DefaultPolicyConfig()
	policy.RequireExemptReason = true
	v := NewValidator(policy)

	pod := tlsPod("legacy-svc")
	pod.Annotations = map[string]string{AnnotationExempt: "true"} // missing reason
	resp := v.Validate(newPodReq(t, "default", pod))
	if resp.Allowed {
		t.Fatalf("expected denial when exempt annotation lacks reason")
	}

	pod.Annotations[AnnotationExemptReason] = "scheduled for sunset 2026-12-01"
	resp = v.Validate(newPodReq(t, "default", pod))
	if !resp.Allowed {
		t.Fatalf("expected allow with exempt + reason: %q", resp.Result.Message)
	}
}

func TestValidator_DeploymentTemplate(t *testing.T) {
	v := NewValidator(DefaultPolicyConfig())

	dep := map[string]interface{}{
		"apiVersion": "apps/v1",
		"kind":       "Deployment",
		"metadata":   map[string]interface{}{"name": "frontend", "namespace": "prod"},
		"spec": map[string]interface{}{
			"template": map[string]interface{}{
				"metadata": map[string]interface{}{},
				"spec": map[string]interface{}{
					"containers": []map[string]interface{}{{
						"name": "envoy",
						"ports": []map[string]interface{}{{
							"containerPort": 8443,
							"name":          "https",
						}},
					}},
				},
			},
		},
	}
	req := &admissionv1.AdmissionRequest{
		Operation: admissionv1.Create,
		Namespace: "prod",
		Kind:      metav1.GroupVersionKind{Group: "apps", Version: "v1", Kind: "Deployment"},
		Object:    runtime.RawExtension{Raw: mustMarshal(t, dep)},
	}
	resp := v.Validate(req)
	if resp.Allowed {
		t.Fatalf("expected denial for deployment with TLS port and no inject annotation")
	}
}

func TestValidator_NonCreateOperationAllowed(t *testing.T) {
	v := NewValidator(DefaultPolicyConfig())
	req := newPodReq(t, "default", tlsPod("billing"))
	req.Operation = admissionv1.Update
	resp := v.Validate(req)
	if !resp.Allowed {
		t.Fatalf("UPDATE ops must pass through, got denial: %q", resp.Result.Message)
	}
}

func TestValidator_MalformedPodDenied(t *testing.T) {
	v := NewValidator(DefaultPolicyConfig())
	req := &admissionv1.AdmissionRequest{
		Operation: admissionv1.Create,
		Namespace: "default",
		Kind:      metav1.GroupVersionKind{Kind: "Pod"},
		Object:    runtime.RawExtension{Raw: []byte("{not-json")},
	}
	resp := v.Validate(req)
	if resp.Allowed {
		t.Fatalf("malformed object must be denied")
	}
}

func TestPolicy_AdditionalTLSPorts(t *testing.T) {
	policy := DefaultPolicyConfig()
	policy.AdditionalTLSPorts = []int32{4443}
	v := NewValidator(policy)

	pod := corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "custom-tls"},
		Spec: corev1.PodSpec{
			Containers: []corev1.Container{{
				Name:  "app",
				Ports: []corev1.ContainerPort{{ContainerPort: 4443}},
			}},
		},
	}
	resp := v.Validate(newPodReq(t, "default", pod))
	if resp.Allowed {
		t.Fatalf("expected denial for custom TLS port 4443")
	}
}

func TestValidator_NilRequest(t *testing.T) {
	v := NewValidator(DefaultPolicyConfig())
	resp := v.Validate(nil)
	if resp.Allowed {
		t.Fatalf("nil request must be denied")
	}
}
