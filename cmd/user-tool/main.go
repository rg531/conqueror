// Copyright 2026 Florian Krutzler
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"conqueror/internal/domain/cloud"
	"conqueror/internal/domain/container"
	"conqueror/internal/domain/events"
	"conqueror/internal/domain/kubernetes"
	"conqueror/internal/domain/local"
	cloud_provider "conqueror/internal/infrastructure/cloud"
	_ "conqueror/internal/logger"
	"time"
)

func main() {
	startTime := time.Now().UTC().Format(time.RFC3339)
	mode := GetMode()
	events.SetMode(mode)

	events.HandleInfo("----- CONQUEROR v1.3.0 -----", "")
	events.HandleInfo("", "")
	events.HandleInfo("----- [ OS Checks ] -----", "")
	local.GetSystemIdentity()
	local.CheckKernelVersion()
	local.RunningAsRoot()
	local.GetGroups()
	local.IsReadOnlyRootFS()
	local.Capsh()
	local.IsPrivileged()
	local.GetCmdline()
	local.GetEnv()

	events.HandleInfo("", "")
	events.HandleInfo("----- [ Container Checks ] -----", "")
	container.GetHostIp()
	container.HasContainerRuntimeServices()
	isDockerNative := container.IsDockerEnv()
	if isDockerNative {
		container.HasDockerSocket()
	}
	isContainerd := container.IsContainerdEnv()
	if isContainerd {
		container.HasContainerdSocket()
	}

	events.HandleInfo("", "")
	events.HandleInfo("----- [ Kubernetes Checks ] -----", "")
	service := kubernetes.NewService()
	if service.IsKubernetesEnv() {
		service.DiscoverNodeServices()
		if service.HasApiToken() {
			service.HasDangerousServiceAccount()
			service.HasDangerousRBAC()
		}
	}

	events.HandleInfo("", "")
	events.HandleInfo("----- [ Cloud Checks ] -----", "")
	isRunningInCloud, provider := cloud.IsRunningInCloud()
	if isRunningInCloud {
		cloud.CheckEnv()
		cloud.CheckIMDSEndpoints(provider)
		if provider == cloud_provider.AWS {
			cloud.CheckECSEndpoints()
		}
	}

	events.HandleMetaInfo("starttime", startTime)
	events.HandleMetaInfo("endtime", time.Now().UTC().Format(time.RFC3339))

	if mode == events.Json {
		events.PrintJson()
	}
}
