package linux

import (
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
)

var suidTargetDirs = []string{
	"/bin",
	"/sbin",
	"/usr/bin",
	"/usr/sbin",
	"/usr/local/bin",
	"/usr/local/sbin",
	"/opt",
	"/tmp",
	"/var/tmp",
}

var suidAllowlist = map[string]struct{}{
	"/bin/su":              {},
	"/usr/bin/su":          {},
	"/bin/mount":           {},
	"/usr/bin/mount":       {},
	"/bin/umount":          {},
	"/usr/bin/umount":      {},
	"/bin/ping":            {},
	"/usr/bin/ping":        {},
	"/bin/ping6":           {},
	"/usr/bin/ping6":       {},
	"/usr/bin/sudo":        {},
	"/usr/bin/passwd":      {},
	"/usr/bin/chsh":        {},
	"/usr/bin/chfn":        {},
	"/usr/bin/gpasswd":     {},
	"/usr/bin/newgrp":      {},
	"/usr/bin/pkexec":      {},
	"/usr/bin/fusermount":  {},
	"/usr/bin/fusermount3": {},
	"/usr/bin/bwrap":       {},
}

func FindSUIDBins() []string {
	var results []string
	visited := make(map[string]struct{})
	for _, dir := range suidTargetDirs {
		// resolve symbolic links:
		realDir, err := filepath.EvalSymlinks(dir)
		if err != nil {
			continue
		}
		if _, seen := visited[realDir]; seen {
			continue
		}
		visited[realDir] = struct{}{}
		_ = filepath.WalkDir(realDir, func(path string, d fs.DirEntry, err error) error {
			// error or no regular file:
			if err != nil || !d.Type().IsRegular() {
				return nil
			}
			// check allow-list:
			if _, allowed := suidAllowlist[path]; allowed {
				return nil
			}
			// check bitmask for SUID bit:
			info, err := d.Info()
			if err != nil || info.Mode()&os.ModeSetuid == 0 {
				return nil
			}
			// check if root-owned:
			if stat, ok := info.Sys().(*syscall.Stat_t); ok && stat.Uid != 0 {
				return nil
			}
			results = append(results, path)
			return nil
		})
	}
	return results
}
