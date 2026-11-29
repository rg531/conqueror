// Copyright 2026 Florian Krutzler
// SPDX-License-Identifier: Apache-2.0

package container

import (
	"conqueror/internal/domain/events"
	"conqueror/internal/infrastructure/container"
	_ "conqueror/internal/logger"
	"strings"
)

func GetHostIp() {
	hostIp := container.GetLinuxGatewayIP()
	if hostIp != container.DEFAULT_GATEWAY_IP {
		events.HandleInfo("found gateway/host IP", hostIp)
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

// TODO could be reduced to a simple portscan result and move understanding of ports to a later stage so results are compact:
func HasDockerNetworkServices() {
	hasDockerDaemon()
	hasDockerTLSDaemon()
	hasDockerSwarm()
	hasDockerOverlayNetwork()
	hasSSHService()
}
func hasDockerDaemon() {
	hasSocket, details := container.HasLocalPort("2375")
	if hasSocket {
		events.HandleVulnerability(events.Docker, "docker daemon found", "has_docker_daemon", details)
	} else {
		gateway_ip := strings.Split(details, ":")[0]
		events.HandleInfo("found gateway IP for docker host", gateway_ip)
		events.HandleInfo("no docker daemon found", details)
	}
}
func hasDockerTLSDaemon() {
	hasSocket, details := container.HasLocalPort("2376")
	if hasSocket {
		events.HandleVulnerability(events.Docker, "docker TLS daemon found", "has_docker_tls_daemon", details)
	} else {
		events.HandleInfo("no docker TLS daemon found", details)
	}
}
func hasDockerSwarm() {
	hasSocket, details := container.HasLocalPort("2377")
	if hasSocket {
		events.HandleVulnerability(events.Docker, "docker swarm found", "has_docker_swarm", details)
	} else {
		events.HandleInfo("no docker swarm found", details)
	}
}
func hasDockerOverlayNetwork() {
	hasSocket, details := container.HasLocalPort("7946")
	if hasSocket {
		events.HandleVulnerability(events.Docker, "docker overlay network found", "has_docker_overlay_network", details)
	} else {
		events.HandleInfo("no docker overlay network found", details)
	}
}
func hasSSHService() {
	hasSocket1, details1 := container.HasLocalPort("22")
	hasSocket2, details2 := container.HasLocalPort("2222")
	if hasSocket1 {
		events.HandleVulnerability(events.Docker, "SSH service found", "has_ssh_service", details1)
	}
	if hasSocket2 {
		events.HandleVulnerability(events.Docker, "SSH service found", "has_ssh_service", details2)
	}
	if !hasSocket1 && !hasSocket2 {
		events.HandleInfo("no SSH service found", "ports 22,2222 not available")
	}
}
