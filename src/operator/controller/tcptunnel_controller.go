// Package controller — PqcTcpTunnel reconciler.
//
// The reconciler watches PqcTcpTunnel resources and ensures:
//   - An Envoy Deployment runs with `tcp_pqc_filter.so` loaded
//   - A Service exposes the listener port
//   - The cert-manager Certificate (when referenced) exists
//   - status.phase reflects readiness
//
// It is structurally similar to PqcGatewayReconciler but generates a TCP
// listener bootstrap rather than an HTTP one.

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
	// TunnelRequeueAfter is the default requeue interval for healthy tunnels.
	TunnelRequeueAfter = 30 * time.Second
	// TunnelEnvoyContainerName is the name of the L4 Envoy container.
	TunnelEnvoyContainerName = "qveil-tcp-envoy"
	// TunnelDefaultEnvoyImage is the default PQC-enabled Envoy image.
	TunnelDefaultEnvoyImage = "ghcr.io/pqc-gateway/envoy-pqc:latest"
)

// PqcTcpTunnelReconciler reconciles PqcTcpTunnel objects.
//
// +kubebuilder:rbac:groups=pqc.io,resources=pqctcptunnels,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=pqc.io,resources=pqctcptunnels/status,verbs=get;update;patch
// +kubebuilder:rbac:groups=pqc.io,resources=pqctcptunnels/finalizers,verbs=update
// +kubebuilder:rbac:groups=apps,resources=deployments,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=core,resources=services;configmaps,verbs=get;list;watch;create;update;patch;delete
type PqcTcpTunnelReconciler struct {
	client.Client
	Scheme *runtime.Scheme
}

// Reconcile runs whenever a PqcTcpTunnel resource changes.
func (r *PqcTcpTunnelReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	logger := log.FromContext(ctx).WithValues("pqctcptunnel", req.NamespacedName)

	tun := &pqcv1alpha1.PqcTcpTunnel{}
	if err := r.Get(ctx, req.NamespacedName, tun); err != nil {
		if errors.IsNotFound(err) {
			return ctrl.Result{}, nil
		}
		return ctrl.Result{}, fmt.Errorf("getting PqcTcpTunnel: %w", err)
	}

	logger.Info("Reconciling PqcTcpTunnel",
		"protocol", tun.Spec.Protocol,
		"listen", tun.Spec.Listen.Port,
		"upstream", fmt.Sprintf("%s:%d", tun.Spec.Upstream.Host, tun.Spec.Upstream.Port),
		"fallbackPolicy", tun.Spec.TLS.FallbackPolicy)

	// 1. ConfigMap with rendered Envoy bootstrap.
	if err := r.ensureBootstrapConfigMap(ctx, tun); err != nil {
		r.setTunnelCondition(ctx, tun, pqcv1alpha1.TunnelConditionReady,
			metav1.ConditionFalse, "ConfigMapFailed", err.Error())
		return ctrl.Result{RequeueAfter: 10 * time.Second}, err
	}

	// 2. Envoy Deployment.
	if err := r.ensureTunnelDeployment(ctx, tun); err != nil {
		r.setTunnelCondition(ctx, tun, pqcv1alpha1.TunnelConditionReady,
			metav1.ConditionFalse, "DeploymentFailed", err.Error())
		return ctrl.Result{RequeueAfter: 10 * time.Second}, err
	}

	// 3. Service.
	if err := r.ensureTunnelService(ctx, tun); err != nil {
		r.setTunnelCondition(ctx, tun, pqcv1alpha1.TunnelConditionReady,
			metav1.ConditionFalse, "ServiceFailed", err.Error())
		return ctrl.Result{RequeueAfter: 10 * time.Second}, err
	}

	// 4. Cert binding (optional).
	if tun.Spec.TLS.CertManagerRef != nil {
		if err := r.bindTunnelCertificate(ctx, tun); err != nil {
			r.setTunnelCondition(ctx, tun, pqcv1alpha1.TunnelConditionCertIssued,
				metav1.ConditionFalse, "CertBindFailed", err.Error())
		} else {
			r.setTunnelCondition(ctx, tun, pqcv1alpha1.TunnelConditionCertIssued,
				metav1.ConditionTrue, "CertBound", "Certificate bound")
		}
	}

	r.setTunnelCondition(ctx, tun, pqcv1alpha1.TunnelConditionReady,
		metav1.ConditionTrue, "Reconciled", "PqcTcpTunnel reconciled successfully")

	tun.Status.Phase = pqcv1alpha1.PqcTcpTunnelPhaseRunning
	tun.Status.ObservedGeneration = tun.Generation
	if err := r.Status().Update(ctx, tun); err != nil {
		logger.Error(err, "updating tunnel status")
	}

	return ctrl.Result{RequeueAfter: TunnelRequeueAfter}, nil
}

// ensureBootstrapConfigMap renders the Envoy bootstrap into a ConfigMap.
func (r *PqcTcpTunnelReconciler) ensureBootstrapConfigMap(ctx context.Context, tun *pqcv1alpha1.PqcTcpTunnel) error {
	desired := r.buildBootstrapConfigMap(tun)

	existing := &corev1.ConfigMap{}
	err := r.Get(ctx, types.NamespacedName{
		Name: desired.Name, Namespace: desired.Namespace,
	}, existing)
	if errors.IsNotFound(err) {
		if err := ctrl.SetControllerReference(tun, desired, r.Scheme); err != nil {
			return fmt.Errorf("setting controller reference: %w", err)
		}
		return r.Create(ctx, desired)
	}
	if err != nil {
		return err
	}
	existing.Data = desired.Data
	return r.Update(ctx, existing)
}

func (r *PqcTcpTunnelReconciler) buildBootstrapConfigMap(tun *pqcv1alpha1.PqcTcpTunnel) *corev1.ConfigMap {
	// We render a minimal YAML bootstrap inline rather than importing the
	// tcp_config.go package to keep the operator binary slim. The schema
	// matches what BuildEnvoyBootstrap() produces in tcptunnel_config.go.
	yaml := fmt.Sprintf(`
admin:
  address:
    socket_address: { address: 0.0.0.0, port_value: 9901 }
static_resources:
  listeners:
    - name: qveil_tcp_listener_%d
      address:
        socket_address: { address: 0.0.0.0, port_value: %d }
      filter_chains:
        - filters:
            - name: qveil.tcp_pqc_filter
              typed_config:
                "@type": type.googleapis.com/qveil.tcp_tunnel.v1.TcpPqcFilter
                protocol: %s
                pqc_mode: %s
                cert_path: /etc/pqc/tls.crt
                key_path: /etc/pqc/tls.key
                ca_path: /etc/pqc/ca.crt
                client_cert_required: %t
                handshake_timeout_ms: %d
                starttls_mode: %t
            - name: envoy.filters.network.tcp_proxy
              typed_config:
                "@type": type.googleapis.com/envoy.extensions.filters.network.tcp_proxy.v3.TcpProxy
                stat_prefix: qveil_tcp_tunnel
                cluster: upstream_%s_%d
  clusters:
    - name: upstream_%s_%d
      type: STRICT_DNS
      connect_timeout: 5s
      load_assignment:
        cluster_name: upstream_%s_%d
        endpoints:
          - lb_endpoints:
              - endpoint:
                  address:
                    socket_address:
                      address: %s
                      port_value: %d
`,
		tun.Spec.Listen.Port,
		tun.Spec.Listen.Port,
		string(tun.Spec.Protocol),
		string(tun.Spec.TLS.FallbackPolicy),
		tun.Spec.TLS.ClientCertRequired,
		handshakeTimeoutOrDefault(tun.Spec.TLS.HandshakeTimeoutMs),
		isStarttlsProtocol(tun.Spec.Protocol),
		sanitize(tun.Spec.Upstream.Host), tun.Spec.Upstream.Port,
		sanitize(tun.Spec.Upstream.Host), tun.Spec.Upstream.Port,
		sanitize(tun.Spec.Upstream.Host), tun.Spec.Upstream.Port,
		tun.Spec.Upstream.Host, tun.Spec.Upstream.Port,
	)

	return &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{
			Name:      fmt.Sprintf("%s-tunnel-config", tun.Name),
			Namespace: tun.Namespace,
		},
		Data: map[string]string{
			"envoy.yaml": yaml,
		},
	}
}

// ensureTunnelDeployment creates / updates the Envoy Deployment.
func (r *PqcTcpTunnelReconciler) ensureTunnelDeployment(ctx context.Context, tun *pqcv1alpha1.PqcTcpTunnel) error {
	desired := r.buildTunnelDeployment(tun)

	existing := &appsv1.Deployment{}
	err := r.Get(ctx, types.NamespacedName{
		Name: desired.Name, Namespace: desired.Namespace,
	}, existing)
	if errors.IsNotFound(err) {
		if err := ctrl.SetControllerReference(tun, desired, r.Scheme); err != nil {
			return fmt.Errorf("setting controller reference: %w", err)
		}
		return r.Create(ctx, desired)
	}
	if err != nil {
		return err
	}
	existing.Spec.Replicas = desired.Spec.Replicas
	existing.Spec.Template.Spec.Containers = desired.Spec.Template.Spec.Containers
	return r.Update(ctx, existing)
}

func (r *PqcTcpTunnelReconciler) buildTunnelDeployment(tun *pqcv1alpha1.PqcTcpTunnel) *appsv1.Deployment {
	image := tun.Spec.EnvoyImage
	if image == "" {
		image = TunnelDefaultEnvoyImage
	}
	replicas := int32(1)
	if tun.Spec.Replicas != nil {
		replicas = *tun.Spec.Replicas
	}
	listenPort := tun.Spec.Listen.Port

	labels := map[string]string{
		"app.kubernetes.io/name":       "qveil-tcp-tunnel",
		"app.kubernetes.io/instance":   tun.Name,
		"app.kubernetes.io/managed-by": "pqc-operator",
		"qveil.io/protocol":            string(tun.Spec.Protocol),
	}

	return &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{
			Name:      fmt.Sprintf("%s-tunnel", tun.Name),
			Namespace: tun.Namespace,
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
							Name:  TunnelEnvoyContainerName,
							Image: image,
							Args: []string{
								"-c", "/etc/envoy/envoy.yaml",
								"--component-log-level", "filter:info,connection:warn",
							},
							Ports: []corev1.ContainerPort{
								{Name: "tcp", ContainerPort: listenPort, Protocol: corev1.ProtocolTCP},
								{Name: "admin", ContainerPort: 9901, Protocol: corev1.ProtocolTCP},
							},
							Env: []corev1.EnvVar{
								{Name: "QVEIL_PROTOCOL", Value: string(tun.Spec.Protocol)},
								{Name: "QVEIL_PQC_MODE", Value: string(tun.Spec.TLS.FallbackPolicy)},
							},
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
									SecretName: tunnelCertSecretName(tun),
								},
							},
						},
						{
							Name: "envoy-config",
							VolumeSource: corev1.VolumeSource{
								ConfigMap: &corev1.ConfigMapVolumeSource{
									LocalObjectReference: corev1.LocalObjectReference{
										Name: fmt.Sprintf("%s-tunnel-config", tun.Name),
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

func (r *PqcTcpTunnelReconciler) ensureTunnelService(ctx context.Context, tun *pqcv1alpha1.PqcTcpTunnel) error {
	desired := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{
			Name:      fmt.Sprintf("%s-tunnel-svc", tun.Name),
			Namespace: tun.Namespace,
			Labels: map[string]string{
				"app.kubernetes.io/name":     "qveil-tcp-tunnel",
				"app.kubernetes.io/instance": tun.Name,
			},
		},
		Spec: corev1.ServiceSpec{
			Selector: map[string]string{
				"app.kubernetes.io/name":     "qveil-tcp-tunnel",
				"app.kubernetes.io/instance": tun.Name,
			},
			Ports: []corev1.ServicePort{
				{
					Name:       "tcp",
					Port:       tun.Spec.Listen.Port,
					TargetPort: intstr.FromInt(int(tun.Spec.Listen.Port)),
					Protocol:   corev1.ProtocolTCP,
				},
			},
			Type: corev1.ServiceTypeClusterIP,
		},
	}

	existing := &corev1.Service{}
	err := r.Get(ctx, types.NamespacedName{
		Name: desired.Name, Namespace: desired.Namespace,
	}, existing)
	if errors.IsNotFound(err) {
		if err := ctrl.SetControllerReference(tun, desired, r.Scheme); err != nil {
			return fmt.Errorf("setting controller reference: %w", err)
		}
		return r.Create(ctx, desired)
	}
	if err != nil {
		return err
	}
	existing.Spec.Ports = desired.Spec.Ports
	return r.Update(ctx, existing)
}

func (r *PqcTcpTunnelReconciler) bindTunnelCertificate(ctx context.Context, tun *pqcv1alpha1.PqcTcpTunnel) error {
	if tun.Spec.TLS.CertManagerRef == nil {
		return nil
	}
	secret := &corev1.Secret{}
	return r.Get(ctx, types.NamespacedName{
		Name: tun.Spec.TLS.CertManagerRef.Name, Namespace: tun.Namespace,
	}, secret)
}

func (r *PqcTcpTunnelReconciler) setTunnelCondition(
	_ context.Context,
	tun *pqcv1alpha1.PqcTcpTunnel,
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
		ObservedGeneration: tun.Generation,
	}
	for i, c := range tun.Status.Conditions {
		if c.Type == condType {
			if c.Status == status {
				return
			}
			tun.Status.Conditions[i] = cond
			return
		}
	}
	tun.Status.Conditions = append(tun.Status.Conditions, cond)
}

// SetupWithManager registers the reconciler with the Manager.
func (r *PqcTcpTunnelReconciler) SetupWithManager(mgr ctrl.Manager) error {
	return ctrl.NewControllerManagedBy(mgr).
		For(&pqcv1alpha1.PqcTcpTunnel{}).
		Owns(&appsv1.Deployment{}).
		Owns(&corev1.Service{}).
		Owns(&corev1.ConfigMap{}).
		Complete(r)
}

// ─── helpers ────────────────────────────────────────────────────────────────

func tunnelCertSecretName(tun *pqcv1alpha1.PqcTcpTunnel) string {
	if tun.Spec.TLS.CertManagerRef != nil {
		return tun.Spec.TLS.CertManagerRef.Name
	}
	return fmt.Sprintf("%s-tls", tun.Name)
}

func handshakeTimeoutOrDefault(v int32) int32 {
	if v <= 0 {
		return 5000
	}
	return v
}

func isStarttlsProtocol(p pqcv1alpha1.TcpProtocol) bool {
	switch p {
	case pqcv1alpha1.TcpProtocolPostgreSQL,
		pqcv1alpha1.TcpProtocolMySQL,
		pqcv1alpha1.TcpProtocolSMTP,
		pqcv1alpha1.TcpProtocolIMAP:
		return true
	}
	return false
}

func sanitize(s string) string {
	out := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z',
			c >= 'A' && c <= 'Z',
			c >= '0' && c <= '9',
			c == '_':
			out = append(out, c)
		default:
			out = append(out, '_')
		}
	}
	return string(out)
}
