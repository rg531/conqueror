// Copyright 2026 Florian Krutzler
// SPDX-License-Identifier: Apache-2.0

package cloud

import (
	"conqueror/internal/domain/events"
	"conqueror/internal/infrastructure/cloud"
	"conqueror/internal/infrastructure/linux"
	"regexp"
)

var IMDSEndpoints = []string{
	// AWS
	"/latest/meta-data/",
	"/latest/meta-data/iam/security-credentials/",
	"/latest/user-data",
	"/latest/meta-data/public-keys/0/openssh-key",
	"/latest/meta-data/identity-credentials/ec2/security-credentials/ec2-instance",

	// GCP
	"/computeMetadata/v1/instance/service-accounts/",
	"/computeMetadata/v1/instance/service-accounts/default/token",
	"/computeMetadata/v1/instance/service-accounts/default/scopes",
	"/computeMetadata/v1/instance/attributes/kube-env",
	"/computeMetadata/v1/instance/attributes/user-data",

	// Azure
	"/metadata/instance?api-version=2021-02-01",
	"/metadata/instance/compute/userData?api-version=2021-02-01&format=text",
	"/metadata/identity/oauth2/token?api-version=2018-02-01&resource=https://azure.com",

	// OpenStack
	"/openstack/latest/meta_data.json",
	"/openstack/latest/user_data",

	// DigitalOcean
	"/metadata/v1.json",
}

func IsRunningInCloud() bool {
	inCloud, provider, url := cloud.GetProvider()
	if inCloud {
		events.HandleMetaInfo("environment", "cloud")
		events.HandleMetaInfo("cloud_provider", provider)
		events.HandleVulnerability(events.Cloud, "cloud provider found", "cloud_provider_found", provider+" at "+url)
	} else {
		events.HandleInfo("no cloud provider found", "could not reach "+url)
	}
	return inCloud
}

func CheckEnv() {
	env := linux.GetEnv()
	if len(env) == 0 {
		events.HandleInfo("no environment variables found", "")
		return
	}
	var secretPattern = regexp.MustCompile(`(?i)(` +
		// general
		`pass(word|wd)?|secret|token|api[-_]?key|cred(ential|s)?|private|auth|bearer|cert|dsn|connection[-_]?string|signing[-_]?key|encryption[-_]?key|bucket|` +
		// AWS
		`aws[-_]?(access[-_]?key([-_]?id)?|role[-_]?arn|kms[-_]?key|account[-_]?id)|` +
		// GCP / Google Cloud
		`(google|gcp)[-_]?(application[-_]?cred(ential|s)?|service[-_]?account|api[-_]?key|project([-_]?id)?)|` +
		// Azure
		`azure[-_]?(client[-_]?id|tenant[-_]?id|subscription[-_]?id|storage[-_]?key|container)|` +
		// others
		`(vault|consul|nomad|tf|cloudflare|cf|digitalocean|do|stripe|github|gh|gitlab)[-_]?(token|key|secret|id|addr)` +
		`)`)
	for _, key := range env {
		if secretPattern.MatchString(key) {
			maskedValue := "**************"
			events.HandleVulnerability(events.OS, "found possible cloud-provider secret in environment variable", "has_cloud_secret_in_env", key+":"+maskedValue)
		}
	}
}

func CheckIMDSEndpoints() {
	for _, endpoint := range IMDSEndpoints {
		isReachable := cloud.IsReachableEndpoint(endpoint)
		if isReachable {
			events.HandleVulnerability(events.Cloud, "found IMDS endpoint", "found_cloud_imds_endpoint", cloud.BASE_URL+"endpoint")
		}
	}
}
