// Copyright 2026 Florian Krutzler
// SPDX-License-Identifier: Apache-2.0

package kubernetes

import (
	"conqueror/internal/domain/events"
	"context"
	"fmt"
	"net"
	"os"
	"time"

	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
)

var instance *KubernetesClient

type KubernetesClient struct {
	clientset *kubernetes.Clientset
}

func Init() bool {
	client, err := GetKubernetesClient()
	if err != nil {
		events.HandleError("could not load kubernetes client", err)
		return false
	} else {
		instance = client
		return true
	}
}

func GetKubernetesClient() (*KubernetesClient, error) {
	config, err := rest.InClusterConfig()
	if err != nil {
		config, err = ephemeralClusterConfig()
		if err != nil {
			return nil, fmt.Errorf("error creating config for kubernetes-client: %w", err)
		}
	}
	config.QPS = 50    // allow 50 requests in parallel.
	config.Burst = 100 // allow spikes of 100 requests in parallel.
	clientset, err := kubernetes.NewForConfig(config)
	if err != nil {
		return nil, fmt.Errorf("error creating clientset for kubernetes-client: %w", err)
	}
	return &KubernetesClient{clientset: clientset}, nil
}

// set a default timeout for all API calls:
func DefaultCtx() (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), 500*time.Millisecond)
}

// config for ephemeral/debug containers:
func ephemeralClusterConfig() (*rest.Config, error) {
	const (
		tokenFile  = "/proc/1/root/var/run/secrets/kubernetes.io/serviceaccount/token"
		rootCAFile = "/proc/1/root/var/run/secrets/kubernetes.io/serviceaccount/ca.crt"
	)
	if _, err := os.Stat(tokenFile); err != nil {
		return nil, fmt.Errorf("in-cluster config failed and no ephemeral token found: %w", err)
	}
	host := os.Getenv("KUBERNETES_SERVICE_HOST")
	port := os.Getenv("KUBERNETES_SERVICE_PORT")
	if host == "" {
		host = "kubernetes.default.svc"
		port = "443"
	}
	return &rest.Config{
		Host:            "https://" + net.JoinHostPort(host, port),
		BearerTokenFile: tokenFile,
		TLSClientConfig: rest.TLSClientConfig{
			CAFile: rootCAFile,
		},
	}, nil
}
