// Package controller implements the PqcGateway kubebuilder reconciler.
//
// The reconciler watches PqcGateway custom resources and ensures:
//   - An Envoy Deployment exists with the configured number of replicas
//   - A Service exposes the Envoy proxy
//   - The cert-manager Certificate resource is bound
//   - The status conditions reflect the current state
package controller

import (
	"context"
	"fmt"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/intstr"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/log"

	pqcv1alpha1 "github.com/pqc-gateway/operator/api/v1alpha1"
)

const (
	// RequeueAfter is the default requeue interval for healthy gateways.
	RequeueAfter = 30 * time.Second
	// EnvoyContainerName is the name of the Envoy sidecar container.
	EnvoyContainerName = "pqc-envoy"
	// DefaultEnvoyImage is the default PQC-enabled Envoy image.
	DefaultEnvoyImage = "ghcr.io/pqc-gateway/envoy-pqc:latest"
)

// PqcGatewayReconciler reconciles PqcGateway objects.
//
// +kubebuilder:rbac:groups=pqc.io,resources=pqcgateways,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=pqc.io,resources=pqcgateways/status,verbs=get;update;patch
// +kubebuilder:rbac:groups=pqc.io,resources=pqcgateways/finalizers,verbs=update
// +kubebuilder:rbac:groups=apps,resources=deployments,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=core,resources=services,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=cert-manager.io,resources=certificates,verbs=get;list;watch
type PqcGatewayReconciler struct {
	client.Client
	Scheme *runtime.Scheme
}

// Reconcile is called whenever a PqcGateway resource changes.
// It reconciles the actual cluster state to match the desired spec.
func (r *PqcGatewayReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	logger := log.FromContext(ctx).WithValues("pqcgateway", req.NamespacedName)

	// Fetch the PqcGateway resource
	gw := &pqcv1alpha1.PqcGateway{}
	if err := r.Get(ctx, req.NamespacedName, gw); err != nil {
		if errors.IsNotFound(err) {
			// Resource deleted — nothing to do
			return ctrl.Result{}, nil
		}
		return ctrl.Result{}, fmt.Errorf("getting PqcGateway: %w", err)
	}

	logger.Info("Reconciling PqcGateway",
		"fallbackPolicy", gw.Spec.FallbackPolicy,
		"hndlEnabled", gw.Spec.HndlEnabled)

	// Reconcile the Envoy Deployment
	if err := r.ensureDeployment(ctx, gw); err != nil {
		r.setCondition(ctx, gw, pqcv1alpha1.ConditionReady, metav1.ConditionFalse,
			"DeploymentFailed", err.Error())
		return ctrl.Result{RequeueAfter: 10 * time.Second}, err
	}

	// Reconcile the Service
	if err := r.ensureService(ctx, gw); err != nil {
		r.setCondition(ctx, gw, pqcv1alpha1.ConditionReady, metav1.ConditionFalse,
			"ServiceFailed", err.Error())
		return ctrl.Result{RequeueAfter: 10 * time.Second}, err
	}

	// Check if the cert is bound (if certManagerRef is set)
	if gw.Spec.CertManagerRef != nil {
		if err := r.bindCertificate(ctx, gw); err != nil {
			r.setCondition(ctx, gw, pqcv1alpha1.ConditionCertIssued, metav1.ConditionFalse,
				"CertBindFailed", err.Error())
			// Non-fatal: retry on next reconcile
		} else {
			r.setCondition(ctx, gw, pqcv1alpha1.ConditionCertIssued, metav1.ConditionTrue,
				"CertBound", "Certificate successfully bound")
		}
	}

	// Update status to Ready
	r.setCondition(ctx, gw, pqcv1alpha1.ConditionReady, metav1.ConditionTrue,
		"Reconciled", "PqcGateway reconciled successfully")

	gw.Status.Phase = pqcv1alpha1.PqcGatewayPhaseRunning
	gw.Status.ObservedGeneration = gw.Generation
	if err := r.Status().Update(ctx, gw); err != nil {
		logger.Error(err, "updating status")
	}

	return ctrl.Result{RequeueAfter: RequeueAfter}, nil
}

// ensureDeployment creates or updates the Envoy Deployment for this gateway.
func (r *PqcGatewayReconciler) ensureDeployment(ctx context.Context, gw *pqcv1alpha1.PqcGateway) error {
	desired := r.buildDeployment(gw)

	existing := &appsv1.Deployment{}
	err := r.Get(ctx, types.NamespacedName{
		Name:      desired.Name,
		Namespace: desired.Namespace,
	}, existing)

	if errors.IsNotFound(err) {
		// Create new Deployment
		if err := ctrl.SetControllerReference(gw, desired, r.Scheme); err != nil {
			return fmt.Errorf("setting controller reference: %w", err)
		}
		return r.Create(ctx, desired)
	}
	if err != nil {
		return fmt.Errorf("getting deployment: %w", err)
	}

	// Update existing Deployment
	existing.Spec.Replicas = desired.Spec.Replicas
	existing.Spec.Template.Spec.Containers = desired.Spec.Template.Spec.Containers
	return r.Update(ctx, existing)
}

// buildDeployment constructs the Envoy Deployment specification.
func (r *PqcGatewayReconciler) buildDeployment(gw *pqcv1alpha1.PqcGateway) *appsv1.Deployment {
	image := gw.Spec.EnvoyImage
	if image == "" {
		image = DefaultEnvoyImage
	}

	replicas := int32(1)
	if gw.Spec.Replicas != nil {
		replicas = *gw.Spec.Replicas
	}

	listenPort := int32(8443)
	if gw.Spec.ListenPort > 0 {
		listenPort = gw.Spec.ListenPort
	}

	labels := map[string]string{
		"app.kubernetes.io/name":       "pqc-envoy",
		"app.kubernetes.io/instance":   gw.Name,
		"app.kubernetes.io/managed-by": "pqc-operator",
	}

	return &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{
			Name:      fmt.Sprintf("%s-envoy", gw.Name),
			Namespace: gw.Namespace,
			Labels:    labels,
		},
		Spec: appsv1.DeploymentSpec{
			Replicas: &replicas,
			Selector: &metav1.LabelSelector{MatchLabels: labels},
			Template: corev1.PodTemplateSpec{
				ObjectMeta: metav1.ObjectMeta{Labels: labels},
				Spec: corev1.PodSpec{
					Containers: []corev1.Container{
						{
							Name:  EnvoyContainerName,
							Image: image,
							Ports: []corev1.ContainerPort{
								{Name: "https", ContainerPort: listenPort, Protocol: corev1.ProtocolTCP},
								{Name: "admin", ContainerPort: 9901, Protocol: corev1.ProtocolTCP},
							},
							Env: r.buildEnvVars(gw),
							VolumeMounts: []corev1.VolumeMount{
								{Name: "tls-certs", MountPath: "/etc/pqc", ReadOnly: true},
								{Name: "envoy-config", MountPath: "/etc/envoy", ReadOnly: true},
							},
							ReadinessProbe: &corev1.Probe{
								ProbeHandler: corev1.ProbeHandler{
									HTTPGet: &corev1.HTTPGetAction{
										Path:   "/ready",
										Port:   intstr.FromInt(9901),
										Scheme: corev1.URISchemeHTTP,
									},
								},
								InitialDelaySeconds: 5,
								PeriodSeconds:       10,
							},
						},
					},
					Volumes: []corev1.Volume{
						{
							Name: "tls-certs",
							VolumeSource: corev1.VolumeSource{
								Secret: &corev1.SecretVolumeSource{
									SecretName: certSecretName(gw),
								},
							},
						},
						{
							Name: "envoy-config",
							VolumeSource: corev1.VolumeSource{
								ConfigMap: &corev1.ConfigMapVolumeSource{
									LocalObjectReference: corev1.LocalObjectReference{
										Name: fmt.Sprintf("%s-envoy-config", gw.Name),
									},
								},
							},
						},
					},
				},
			},
		},
	}
}

// ensureService creates or updates the Service for this gateway.
func (r *PqcGatewayReconciler) ensureService(ctx context.Context, gw *pqcv1alpha1.PqcGateway) error {
	desired := r.buildService(gw)

	existing := &corev1.Service{}
	err := r.Get(ctx, types.NamespacedName{
		Name:      desired.Name,
		Namespace: desired.Namespace,
	}, existing)

	if errors.IsNotFound(err) {
		if err := ctrl.SetControllerReference(gw, desired, r.Scheme); err != nil {
			return fmt.Errorf("setting controller reference: %w", err)
		}
		return r.Create(ctx, desired)
	}
	if err != nil {
		return fmt.Errorf("getting service: %w", err)
	}

	existing.Spec.Ports = desired.Spec.Ports
	return r.Update(ctx, existing)
}

// buildService constructs the Service specification.
func (r *PqcGatewayReconciler) buildService(gw *pqcv1alpha1.PqcGateway) *corev1.Service {
	listenPort := int32(8443)
	if gw.Spec.ListenPort > 0 {
		listenPort = gw.Spec.ListenPort
	}

	return &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{
			Name:      fmt.Sprintf("%s-svc", gw.Name),
			Namespace: gw.Namespace,
			Labels: map[string]string{
				"app.kubernetes.io/name":     "pqc-envoy",
				"app.kubernetes.io/instance": gw.Name,
			},
		},
		Spec: corev1.ServiceSpec{
			Selector: map[string]string{
				"app.kubernetes.io/name":     "pqc-envoy",
				"app.kubernetes.io/instance": gw.Name,
			},
			Ports: []corev1.ServicePort{
				{
					Name:       "https",
					Port:       443,
					TargetPort: intstr.FromInt(int(listenPort)),
					Protocol:   corev1.ProtocolTCP,
				},
			},
			Type: corev1.ServiceTypeClusterIP,
		},
	}
}

// bindCertificate verifies the cert-manager Certificate exists.
func (r *PqcGatewayReconciler) bindCertificate(ctx context.Context, gw *pqcv1alpha1.PqcGateway) error {
	if gw.Spec.CertManagerRef == nil {
		return nil
	}
	// In production: fetch the cert-manager Certificate resource and verify it's Ready.
	// For now, just verify the referenced secret exists.
	secret := &corev1.Secret{}
	return r.Get(ctx, types.NamespacedName{
		Name:      gw.Spec.CertManagerRef.Name,
		Namespace: gw.Namespace,
	}, secret)
}

// setCondition sets a status condition on the PqcGateway.
func (r *PqcGatewayReconciler) setCondition(
	ctx context.Context,
	gw *pqcv1alpha1.PqcGateway,
	condType string,
	status metav1.ConditionStatus,
	reason, message string,
) {
	now := metav1.Now()
	cond := metav1.Condition{
		Type:               condType,
		Status:             status,
		Reason:             reason,
		Message:            message,
		LastTransitionTime: now,
		ObservedGeneration: gw.Generation,
	}

	for i, c := range gw.Status.Conditions {
		if c.Type == condType {
			if c.Status == status {
				return // no change
			}
			gw.Status.Conditions[i] = cond
			return
		}
	}
	gw.Status.Conditions = append(gw.Status.Conditions, cond)
}

// buildEnvVars builds environment variables for the Envoy container.
func (r *PqcGatewayReconciler) buildEnvVars(gw *pqcv1alpha1.PqcGateway) []corev1.EnvVar {
	envVars := []corev1.EnvVar{
		{Name: "PQC_FALLBACK_POLICY", Value: string(gw.Spec.FallbackPolicy)},
		{Name: "PQC_LISTEN_PORT", Value: fmt.Sprintf("%d", gw.Spec.ListenPort)},
	}
	if gw.Spec.HndlEnabled && gw.Spec.HndlServiceRef != nil {
		envVars = append(envVars, corev1.EnvVar{
			Name:  "PQC_HNDL_ENDPOINT",
			Value: fmt.Sprintf("http://%s:8001", gw.Spec.HndlServiceRef.Name),
		})
	}
	return envVars
}

func certSecretName(gw *pqcv1alpha1.PqcGateway) string {
	if gw.Spec.CertManagerRef != nil {
		return gw.Spec.CertManagerRef.Name
	}
	return fmt.Sprintf("%s-tls", gw.Name)
}

// SetupWithManager registers the reconciler with the controller-runtime Manager.
func (r *PqcGatewayReconciler) SetupWithManager(mgr ctrl.Manager) error {
	return ctrl.NewControllerManagedBy(mgr).
		For(&pqcv1alpha1.PqcGateway{}).
		Owns(&appsv1.Deployment{}).
		Owns(&corev1.Service{}).
		Complete(r)
}
