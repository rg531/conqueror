// Copyright 2026 Florian Krutzler
// SPDX-License-Identifier: Apache-2.0

package linux

import (
	"os"
	"strings"
)

func GetEnv() []string {
	redacted_env := []string{}
	env := os.Environ()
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
