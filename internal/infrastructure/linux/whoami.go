// Copyright 2026 Florian Krutzler
// SPDX-License-Identifier: Apache-2.0

package linux

import (
	"conqueror/internal/infrastructure/kubernetes"
	_ "conqueror/internal/logger"
	"net"
	"os"
	"os/user"
	"strconv"
	"strings"
)

func GetUser() string {
	// check /proc and lookup in passwd file:
	if uid, success := effecticeID("Uid:"); success {
		uidStr := strconv.Itoa(uid)
		if kubernetes.IsEphemeralContainer() {
			if name, found := lookupName("/proc/1/root/etc/passwd", uidStr); found {
				return name
			}
			return "unknown:" + uidStr
		}
		if name, found := lookupName("/etc/passwd", uidStr); found {
			return name
		}
		return "unknown:" + uidStr
	}
	// fallback, use os/user lib for username:
	u, err := user.Current()
	if err != nil {
		// 2. fallback: use os lib for UID:
		return "unknown:" + strconv.Itoa(os.Getuid())
	}
	return u.Username
}

func GetGroups() ([]string, error) {
	// start with /proc for ephemeral support:
	var groups []string
	if gid, ok := effecticeID("Gid:"); ok {
		groups = append(groups, strconv.Itoa(gid))
	}
	if extra, ok := supplementaryGIDs(); ok {
		for _, g := range extra {
			gStr := strconv.Itoa(g)
			if len(groups) == 0 || groups[0] != gStr {
				groups = append(groups, gStr)
			}
		}
	}
	// use os/user libs:
	if len(groups) == 0 {
		if u, err := user.Current(); err == nil {
			groups, _ = u.GroupIds()
		} else if rawGids, err := os.Getgroups(); err == nil {
			for _, id := range rawGids {
				groups = append(groups, strconv.Itoa(id))
			}
		} else {
			return nil, err
		}
	}
	// translate GIDs:
	for i, id := range groups {
		if name, found := lookupName("/proc/1/root/etc/group", id); found {
			groups[i] = name
		} else if g, err := user.LookupGroupId(id); err == nil {
			groups[i] = g.Name
		}
	}
	return groups, nil
}

func GetHostname() string {
	hostname, err := os.Hostname()
	if err != nil {
		hostname = "unknown-host"
	}
	return hostname
}

func GetIpv4Addr() string {
	ipv4Addr := "no-ip"
	addrs, err := net.InterfaceAddrs()
	if err == nil {
		for _, addr := range addrs {
			// no loopback and only IPv4:
			if ipnet, ok := addr.(*net.IPNet); ok && !ipnet.IP.IsLoopback() {
				if ipnet.IP.To4() != nil {
					ipv4Addr = ipnet.IP.String()
					break // take first match.
				}
			}
		}
	}
	return ipv4Addr
}

// ephemeral-safe way of getting UID:
func effecticeID(prefix string) (int, bool) {
	data, err := os.ReadFile("/proc/1/status")
	if err != nil {
		return 0, false
	}
	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(line, prefix) {
			fields := strings.Fields(line)
			if len(fields) >= 3 {
				// fields[1] = Real ID, fields[2] = Effective ID
				if id, err := strconv.Atoi(fields[2]); err == nil {
					return id, true
				}
			}
		}
	}
	return 0, false
}

func supplementaryGIDs() ([]int, bool) {
	data, err := os.ReadFile("/proc/1/status")
	if err != nil {
		return nil, false
	}
	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(line, "Groups:") {
			var gids []int
			for _, f := range strings.Fields(line)[1:] {
				if id, err := strconv.Atoi(f); err == nil {
					gids = append(gids, id)
				}
			}
			return gids, true
		}
	}
	return nil, false
}

func lookupName(filePath, targetId string) (string, bool) {
	data, err := os.ReadFile(filePath)
	if err != nil {
		return "", false
	}
	for _, line := range strings.Split(string(data), "\n") {
		parts := strings.Split(line, ":")
		// root:x:0:0:root:/root:/bin/bash
		if len(parts) >= 3 && parts[2] == targetId {
			return parts[0], true
		}
	}
	return "", false
}
