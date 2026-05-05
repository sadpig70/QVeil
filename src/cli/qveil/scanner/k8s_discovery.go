package scanner

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"os"
	"strings"

	corev1 "k8s.io/api/core/v1"
	netv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/tools/clientcmd"
)

// DiscoverFromKubeconfig walks every Service and Ingress in the cluster
// pointed to by kubeconfigPath and returns the TLS-bearing endpoints.
//
// A Service is considered TLS-bearing if any of its ports is named
// "https" or has port 443 / 8443. An Ingress contributes one endpoint
// per host listed in its spec.tls section.
func DiscoverFromKubeconfig(ctx context.Context, kubeconfigPath string) ([]Endpoint, error) {
	cfg, err := clientcmd.BuildConfigFromFlags("", kubeconfigPath)
	if err != nil {
		return nil, fmt.Errorf("kubeconfig %s: %w", kubeconfigPath, err)
	}
	cs, err := kubernetes.NewForConfig(cfg)
	if err != nil {
		return nil, fmt.Errorf("kubernetes client: %w", err)
	}
	return discoverWithClient(ctx, cs)
}

func discoverWithClient(ctx context.Context, cs kubernetes.Interface) ([]Endpoint, error) {
	out := []Endpoint{}

	svcs, err := cs.CoreV1().Services("").List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, fmt.Errorf("list services: %w", err)
	}
	for i := range svcs.Items {
		out = append(out, endpointsFromService(&svcs.Items[i])...)
	}

	ings, err := cs.NetworkingV1().Ingresses("").List(ctx, metav1.ListOptions{})
	if err != nil {
		// Ingress may not be installed in the cluster; surface the
		// services we already have.
		return out, nil //nolint:nilerr
	}
	for i := range ings.Items {
		out = append(out, endpointsFromIngress(&ings.Items[i])...)
	}
	return out, nil
}

func endpointsFromService(svc *corev1.Service) []Endpoint {
	out := []Endpoint{}
	host := fmt.Sprintf("%s.%s.svc.cluster.local", svc.Name, svc.Namespace)
	for _, p := range svc.Spec.Ports {
		if !looksTLS(p) {
			continue
		}
		out = append(out, Endpoint{
			Name:     fmt.Sprintf("svc/%s/%s:%d", svc.Namespace, svc.Name, p.Port),
			HostPort: net.JoinHostPort(host, fmt.Sprintf("%d", p.Port)),
			SNI:      host,
		})
	}
	return out
}

func looksTLS(p corev1.ServicePort) bool {
	if p.Port == 443 || p.Port == 8443 {
		return true
	}
	n := strings.ToLower(p.Name)
	return n == "https" || strings.HasSuffix(n, "-https") || n == "tls"
}

func endpointsFromIngress(ing *netv1.Ingress) []Endpoint {
	out := []Endpoint{}
	for _, t := range ing.Spec.TLS {
		for _, h := range t.Hosts {
			out = append(out, Endpoint{
				Name:     fmt.Sprintf("ing/%s/%s/%s", ing.Namespace, ing.Name, h),
				HostPort: net.JoinHostPort(h, "443"),
				SNI:      h,
			})
		}
	}
	return out
}

// LoadEndpointsFile parses a plain-text endpoints file (one host:port
// per line, '#' for comments). An optional ` conn/min=N` suffix on the
// line records the traffic hint used by Top-N reporting.
func LoadEndpointsFile(path string) ([]Endpoint, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	out := []Endpoint{}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		ep := Endpoint{Name: line, HostPort: line}
		if i := strings.Index(line, " "); i > 0 {
			ep.HostPort = line[:i]
			ep.Name = ep.HostPort
			tail := strings.TrimSpace(line[i+1:])
			if strings.HasPrefix(tail, "conn/min=") {
				var n int
				fmt.Sscanf(tail, "conn/min=%d", &n)
				ep.ConnPerMin = n
			}
		}
		out = append(out, ep)
	}
	return out, sc.Err()
}
