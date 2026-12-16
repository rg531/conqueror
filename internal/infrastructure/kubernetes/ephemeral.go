// Copyright 2026 Florian Krutzler
// SPDX-License-Identifier: Apache-2.0

package kubernetes

import (
	"os"
	"path/filepath"
	"strings"
)

//
// helper class to encapsulate ephemeral containers.
//

func IsEphemeralContainer() bool {
	selfRoot, err1 := os.Stat("/")
	pid1Root, err2 := os.Stat("/proc/1/root")
	return err1 == nil && err2 == nil && !os.SameFile(selfRoot, pid1Root)
}

// add /proc/1/root to directories/paths:
func ToEphemeralDirs(dirs []string) []string {
	cleanedDirs := make([]string, 0, len(dirs))
	for _, d := range dirs {
		cleanedDirs = append(cleanedDirs, filepath.Join("/proc/1/root", d))
	}
	return cleanedDirs
}
func ToEphemeralDir(dir string) string {
	return filepath.Join("/proc/1/root", dir)
}
func ToEphemeralMap(paths map[string]struct{}) map[string]struct{} {
	cleanedMap := make(map[string]struct{}, len(paths))
	for p := range paths {
		cleanedMap[filepath.Join("/proc/1/root", p)] = struct{}{}
	}
	return cleanedMap
}

// remove /proc/1/root from directories/paths:
func FromEphemeralDir(dir string) string {
	cleaned := strings.TrimPrefix(dir, "/proc/1/root")
	if cleaned == "" {
		return "/"
	}
	return cleaned
}
