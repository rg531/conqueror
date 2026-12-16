// Copyright 2026 Florian Krutzler
// SPDX-License-Identifier: Apache-2.0

package linux

import (
	"bytes"
	"os"
	"strings"
)

func GetAllEnvNames() []string {
	redacted_env := []string{}
	env := getEnv()
	for _, env := range env {
		// split on first "=":
		pair := strings.SplitN(env, "=", 2)
		if len(pair) < 2 {
			continue // ignore garbage
		}
		key := pair[0]
		redacted_env = append(redacted_env, key) // collect only the keys as we won't show sensitive values anywhere.
	}
	return redacted_env
}

func getEnv() []string {
	data, err := os.ReadFile("/proc/1/environ")
	if err != nil {
		return os.Environ()
	}
	var env []string
	for _, entry := range bytes.Split(data, []byte{0}) {
		if len(entry) > 0 {
			env = append(env, string(entry))
		}
	}
	return env
}

func GetEnvValueByName(name string) string {
	v := os.Getenv(name)
	if v != "" {
		return v
	} else {
		return ""
	}
}
