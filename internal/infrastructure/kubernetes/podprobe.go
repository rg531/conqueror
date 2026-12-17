// Copyright 2026 Florian Krutzler
// SPDX-License-Identifier: Apache-2.0

package kubernetes

import (
	"os"
	"path/filepath"
)

const NAMESPACE_FILE = "/var/run/secrets/kubernetes.io/serviceaccount/namespace"
const TOKEN_FILE = "/var/run/secrets/kubernetes.io/serviceaccount/token"

func HasApiToken() (string, bool) {
	tokenBytes, err := readFile(TOKEN_FILE)
	token := string(tokenBytes)
	if err != nil {
		return "did not find " + TOKEN_FILE, false
	} else {
		if len(token) <= 16 {
			if len(token) <= 4 {
				return "*********", true
			}
			return "*********" + token[len(token)-2:], true
		}
		return token[0:10] + "*********" + token[len(token)-6:], true
	}
}

func HasNamespace() (string, bool) {
	namespace, err := readFile(NAMESPACE_FILE)
	if err != nil {
		return "did not find " + NAMESPACE_FILE, false
	} else {
		return string(namespace), true
	}
}

func HasEnv() (string, bool) {
	if os.Getenv("KUBERNETES_SERVICE_HOST") != "" {
		return "KUBERNETES_SERVICE_HOST:" + os.Getenv("KUBERNETES_SERVICE_HOST"), true
	} else {
		return "KUBERNETES_SERVICE_HOST", false
	}
}

// read file ephemeral-container safe:
func readFile(path string) ([]byte, error) {
	if data, err := os.ReadFile(path); err == nil {
		return data, nil
	}
	return os.ReadFile(filepath.Join("/proc/1/root", path))
}
