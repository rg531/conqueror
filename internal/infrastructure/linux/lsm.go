// Copyright 2026 Florian Krutzler
// SPDX-License-Identifier: Apache-2.0

package linux

import (
	"os"
	"strconv"
	"strings"
)

func GetSeccomp() int {
	data, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return -1
	}

	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(line, "Seccomp:") {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				if val, err := strconv.Atoi(fields[1]); err == nil {
					return val
				}
			}
		}
	}
	return -1
}

func GetMAC() string {
	paths := []string{
		"/proc/self/attr/apparmor/current",
		"/proc/self/attr/current",
	}

	for _, p := range paths {
		if data, err := os.ReadFile(p); err == nil {
			mac := strings.TrimSpace(strings.TrimRight(string(data), "\x00\n\r"))
			if mac != "" {
				return strings.ToLower(mac)
			}
		}
	}
	return "unconfined"
}
