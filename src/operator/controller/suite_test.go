// Package controller — test suite setup for the PqcGateway reconciler.
// Uses envtest (controller-runtime's embedded Kubernetes API server for testing).
package controller

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/scheme"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/log/zap"

	pqcv1alpha1 "github.com/pqc-gateway/operator/api/v1alpha1"
)

var (
	testEnv   *envtest.Environment
	k8sClient client.Client
	ctx       context.Context
	cancel    context.CancelFunc
)

func TestControllers(t *testing.T) {
	RegisterFailHandler(Fail)
	RunSpecs(t, "PqcGateway Controller Suite")
}

var _ = BeforeSuite(func() {
	logf.SetLogger(zap.New(zap.WriteTo(GinkgoWriter), zap.UseDevMode(true)))

	ctx, cancel = context.WithCancel(context.Background())

	testEnv = &envtest.Environment{
		CRDDirectoryPaths: []string{
			filepath.Join("..", "..", "crd", "manifests"),
		},
		ErrorIfCRDPathMissing: false, // Don't fail if CRDs not found in test
	}

	cfg, err := testEnv.Start()
	Expect(err).NotTo(HaveOccurred())
	Expect(cfg).NotTo(BeNil())

	// Register types
	err = pqcv1alpha1.AddToScheme(scheme.Scheme)
	Expect(err).NotTo(HaveOccurred())

	k8sClient, err = client.New(cfg, client.Options{Scheme: scheme.Scheme})
	Expect(err).NotTo(HaveOccurred())
	Expect(k8sClient).NotTo(BeNil())

	// Start the reconciler manager
	mgr, err := ctrl.NewManager(cfg, ctrl.Options{
		Scheme: scheme.Scheme,
	})
	Expect(err).NotTo(HaveOccurred())

	err = (&PqcGatewayReconciler{
		Client: mgr.GetClient(),
		Scheme: mgr.GetScheme(),
	}).SetupWithManager(mgr)
	Expect(err).NotTo(HaveOccurred())

	go func() {
		defer GinkgoRecover()
		err = mgr.Start(ctx)
		Expect(err).NotTo(HaveOccurred())
	}()
})

var _ = AfterSuite(func() {
	cancel()
	err := testEnv.Stop()
	Expect(err).NotTo(HaveOccurred())
})

// ─── Reconciler Tests ─────────────────────────────────────────────────────────

var _ = Describe("PqcGateway Controller", func() {
	const (
		testNamespace = "default"
		testGWName    = "test-gateway"
		timeout       = 30 * time.Second
		interval      = 500 * time.Millisecond
	)

	Context("When creating a PqcGateway", func() {
		It("should create an Envoy Deployment and Service", func() {
			gw := &pqcv1alpha1.PqcGateway{
				ObjectMeta: metav1.ObjectMeta{
					Name:      testGWName,
					Namespace: testNamespace,
				},
				Spec: pqcv1alpha1.PqcGatewaySpec{
					FallbackPolicy: pqcv1alpha1.FallbackPolicyHybrid,
					EnvoyImage:     DefaultEnvoyImage,
					ListenPort:     8443,
				},
			}

			Expect(k8sClient.Create(ctx, gw)).Should(Succeed())

			// Verify Deployment is created
			deploymentKey := types.NamespacedName{
				Name:      testGWName + "-envoy",
				Namespace: testNamespace,
			}
			deployment := &appsv1.Deployment{}
			Eventually(func() error {
				return k8sClient.Get(ctx, deploymentKey, deployment)
			}, timeout, interval).Should(Succeed())

			Expect(deployment.Spec.Template.Spec.Containers).To(HaveLen(1))
			Expect(deployment.Spec.Template.Spec.Containers[0].Name).To(Equal(EnvoyContainerName))

			// Verify Service is created
			serviceKey := types.NamespacedName{
				Name:      testGWName + "-svc",
				Namespace: testNamespace,
			}
			svc := &corev1.Service{}
			Eventually(func() error {
				return k8sClient.Get(ctx, serviceKey, svc)
			}, timeout, interval).Should(Succeed())

			Expect(svc.Spec.Ports).To(HaveLen(1))
			Expect(svc.Spec.Ports[0].Port).To(Equal(int32(443)))
		})

		It("should reach Ready condition within 30s", func() {
			gwKey := types.NamespacedName{Name: testGWName, Namespace: testNamespace}
			gw := &pqcv1alpha1.PqcGateway{}

			Eventually(func() bool {
				if err := k8sClient.Get(ctx, gwKey, gw); err != nil {
					return false
				}
				for _, cond := range gw.Status.Conditions {
					if cond.Type == pqcv1alpha1.ConditionReady &&
						cond.Status == metav1.ConditionTrue {
						return true
					}
				}
				return false
			}, timeout, interval).Should(BeTrue())
		})

		It("should delete Deployment when PqcGateway is deleted", func() {
			gwKey := types.NamespacedName{Name: testGWName, Namespace: testNamespace}
			gw := &pqcv1alpha1.PqcGateway{}
			Expect(k8sClient.Get(ctx, gwKey, gw)).Should(Succeed())
			Expect(k8sClient.Delete(ctx, gw)).Should(Succeed())

			deploymentKey := types.NamespacedName{
				Name:      testGWName + "-envoy",
				Namespace: testNamespace,
			}
			Eventually(func() bool {
				dep := &appsv1.Deployment{}
				err := k8sClient.Get(ctx, deploymentKey, dep)
				return err != nil // should be NotFound
			}, timeout, interval).Should(BeTrue())
		})
	})
})
