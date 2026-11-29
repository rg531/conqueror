package sockets

import (
	"net"
	"strings"
	"time"
)

func PortScan(ipv4 string, ports []string) string {
	openPorts := []string{}
	for _, port := range ports {
		if hasTcpPort(ipv4, port) {
			openPorts = append(openPorts, port)
		}
	}
	return strings.Join(openPorts, ",")
}

func hasTcpPort(ipv4 string, port string) bool {
	addr := ipv4 + ":" + port
	timeout := 300 * time.Millisecond
	conn, err := net.DialTimeout("tcp", addr, timeout)
	if err == nil {
		conn.Close()
		return true
	}
	return false
}
