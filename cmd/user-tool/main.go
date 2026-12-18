// Copyright 2026 Florian Krutzler
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"conqueror/internal/domain/cloud"
	"conqueror/internal/domain/container"
	"conqueror/internal/domain/events"
	"conqueror/internal/domain/kubernetes"
	"conqueror/internal/domain/local"
	_ "conqueror/internal/logger"
	"time"
)

func main() {
	startTime := time.Now().UTC().Format(time.RFC3339)
	mode := GetMode()
	events.SetMode(mode)

	version := "1.6.0"
	events.HandleMetaInfo("conqueror_version", version)
	events.HandleInfo("----- CONQUEROR v"+version+" -----", "")
	events.HandleInfo("", "")
	events.HandleInfo("----- [ OS Checks ] -----", "")
	local.GetSystemIdentity()
	local.CheckKernelVersion()
	local.CheckLsm()
	local.RunningAsRoot()
	local.GetGroups()
	local.IsReadOnlyRootFS()
	local.Capsh()
	local.IsPrivileged()
	local.GetCmdline()
	local.GetEnv()
	local.CheckSUIDBins()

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
		if service.HasApiToken() && service.LoadApiClient() {
			service.HasDangerousServiceAccount()
			service.HasDangerousRBAC()
		}
	}

	events.HandleInfo("", "")
	events.HandleInfo("----- [ Cloud Checks ] -----", "")
	cloud.CheckEnv() // check ENV before we make any outgoing traffic.
	hasIMDS, provider := cloud.EnumerateProviderIMDS()
	if hasIMDS {
		cloud.CheckIMDSEndpoints(provider)
	} else {
		cloud.CheckECSEndpoints() // not running on an IMDS instance (no Azure/AKS, AWS/EKS, GCP or Openstack) -- check for AWS ECS.
	}

	events.HandleMetaInfo("starttime", startTime)
	events.HandleMetaInfo("endtime", time.Now().UTC().Format(time.RFC3339))

	if mode == events.Json {
		events.PrintJson()
	}
}
