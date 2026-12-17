// Copyright 2026 Florian Krutzler
// SPDX-License-Identifier: Apache-2.0

package container

import (
	"conqueror/internal/domain/events"
	"conqueror/internal/infrastructure/container"
	"conqueror/internal/infrastructure/sockets"
	_ "conqueror/internal/logger"
)

var DANGEROUS_TCP_PORTS = []string{"22", "80", "443", "2222", "2375", "2376", "2377", "3000", "5000", "7946", "8080", "8443", "9000", "9090", "9100", "9443"}

func GetHostIp() {
	hostIp := container.GetLinuxGatewayIP()
	if hostIp != container.DEFAULT_GATEWAY_IP {
		events.HandleInfo("found gateway/host IP", hostIp)
		events.HandleMetaInfo("gateway_host", hostIp)
	} else {
		events.HandleInfo("did not find gateway/host IP", "")
	}
}

func IsDockerEnv() bool {
	proof, success := container.IsDockerEnv()
	if success {
		events.HandleMetaInfo("environment", "docker")
		events.HandleInfo("docker environment found", proof)
	} else {
		events.HandleInfo("no docker environment found", proof)
	}
	return success
}
func HasDockerSocket() {
	proof, success := container.HasDockerSocket()
	if success {
		events.HandleVulnerability(events.Docker, "docker socket found", "has_docker_socket", proof)
	} else {
		events.HandleInfo("no docker socket found", proof)
	}
}
func IsContainerdEnv() bool {
	proof, success := container.IsContainerdEnv()
	if success {
		events.HandleMetaInfo("environment", "containerd") // at this point it can be kubernetes as well, in this case we overwrite it later.
		events.HandleInfo("containerd environment found", proof)
	} else {
		events.HandleInfo("no containerd environment found", proof)
	}
	return success
}
func HasContainerdSocket() {
	proof, success := container.HasContainerdSocket()
	if success {
		events.HandleVulnerability(events.Docker, "containerd socket found", "has_containerd_socket", proof)
	} else {
		events.HandleInfo("no containerd socket found", proof)
	}
}

func HasContainerRuntimeServices() {
	hostIp := container.GetLinuxGatewayIP()
	if hostIp != container.DEFAULT_GATEWAY_IP {
		openPorts := sockets.PortScan(hostIp, DANGEROUS_TCP_PORTS)
		if openPorts != "" {
			proof := "ip=" + hostIp + ", ports=" + openPorts
			events.HandleVulnerability(events.Docker, "container-host TCP ports reachable inside container", "cri_tcp_ports_reachable", proof)
		} else {
			events.HandleInfo("did not find any common container-host TCP ports reachable in container", "container-host IP is "+hostIp)
		}
	}
}
