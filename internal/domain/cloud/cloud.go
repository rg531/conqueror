// Copyright 2026 Florian Krutzler
// SPDX-License-Identifier: Apache-2.0

package cloud

import (
	"conqueror/internal/domain/events"
	"conqueror/internal/infrastructure/cloud"
	"conqueror/internal/infrastructure/linux"
	"encoding/json"
	"regexp"
	"strings"
)

var (
	rxNonHTML         = regexp.MustCompile(`(?is)^\s*<!doctype|^\s*<html`)
	rxToken           = regexp.MustCompile(`"(access_token|SecretAccessKey)"`)
	rxSSHKey          = regexp.MustCompile(`^(ssh-(rsa|ed25519|dss)|ecdsa-sha2-)`)
	rxBase64          = regexp.MustCompile(`^[A-Za-z0-9+/=\r\n]+$`)
	rxHighValueScript = regexp.MustCompile(`(?m)^(#!\/|#cloud-config|<powershell>|KUBE_BEARER_TOKEN=|CA_CERT=)`)
	rxSingleValue     = regexp.MustCompile(`^[a-zA-Z0-9+=,.@_-]{3,128}$`)
	rxListing         = regexp.MustCompile(`(?m)^([a-z0-9-]+/?\r?\n){2,}`)
)

var endpointsAWS = []string{
	"/latest/meta-data/",
	"/latest/meta-data/iam/security-credentials/",
	"/latest/user-data",
	"/latest/meta-data/public-keys/0/openssh-key",
	"/latest/meta-data/identity-credentials/ec2/security-credentials/ec2-instance",
}
var endpointsGCP = []string{
	"/computeMetadata/v1/instance/service-accounts/",
	"/computeMetadata/v1/instance/service-accounts/default/token",
	"/computeMetadata/v1/instance/service-accounts/default/scopes",
	"/computeMetadata/v1/instance/attributes/kube-env",
	"/computeMetadata/v1/instance/attributes/user-data",
}
var endpointsAzure = []string{
	"/metadata/instance?api-version=2021-02-01",
	"/metadata/instance/compute/userData?api-version=2021-02-01&format=text",
	"/metadata/identity/oauth2/token?api-version=2018-02-01&resource=https://azure.com",
}
var endpointsOpenstack = []string{
	"/openstack/latest/meta_data.json",
	"/openstack/latest/user_data",
}
var endpointsOther = []string{
	"/metadata/v1.json", // DigitalOcean
}

var patternAwsEcsCredentials = []string{
	"AccessKeyId",
	"SecretAccessKey",
	"access_token",
	"BEGIN OPENSSH PRIVATE KEY",
	"BEGIN RSA PRIVATE KEY",
}

func IsRunningInCloud() (bool, cloud.Provider) {
	inCloud, provider, url := cloud.GetProvider()
	if inCloud {
		events.HandleMetaInfo("environment", "cloud")
		events.HandleMetaInfo("cloud_provider", string(provider))
		events.HandleVulnerability(events.Cloud, "cloud provider found", "cloud_provider_found", string(provider)+" at "+url)
	} else {
		events.HandleInfo("no cloud provider found", "could not reach "+url)
	}
	return inCloud, provider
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
			events.HandleVulnerability(events.Cloud, "found possible cloud-provider secret in environment variable", "has_cloud_secret_in_env", key+":"+maskedValue)
		}
	}
}

func CheckIMDSEndpoints(provider cloud.Provider) {
	for _, endpoint := range getEndpointsPerProvider(provider) {
		isReachable, content := cloud.GetResource(cloud.BASE_URL, endpoint)

		if isReachable && len(content) > 0 && !rxNonHTML.MatchString(content) {
			proof := ""
			switch {
			case rxToken.MatchString(content):
				proof = "credentials/token"
			case rxHighValueScript.MatchString(content):
				proof = "high_value_scripts"
			case strings.HasPrefix(content, "{") && json.Valid([]byte(content)):
				proof = "json"
			case len(content) > 20 && rxBase64.MatchString(content):
				proof = "base64"
			case rxSSHKey.MatchString(content):
				proof = "ssh_key"
			case rxSingleValue.MatchString(content):
				proof = "single_value"
			case rxListing.MatchString(content):
				proof = "listing"
			default:
				proof = "plaintext"
			}
			events.HandleVulnerability(events.Cloud, "found IMDS endpoint", "has_cloud_imds_endpoint", "url="+cloud.BASE_URL+endpoint+", pattern="+proof)
		}
	}
}

func getEndpointsPerProvider(provider cloud.Provider) []string {
	switch provider {
	case cloud.AWS:
		return endpointsAWS
	case cloud.GCP:
		return endpointsGCP
	case cloud.Azure:
		return endpointsAzure
	case cloud.OpenStack:
		return endpointsOpenstack
	}
	return endpointsOther
}

// AWS only
func CheckECSEndpoints() {
	has_ecs_cred_uri, uri := cloud.GetEnv("AWS_CONTAINER_CREDENTIALS_RELATIVE_URI")
	if !has_ecs_cred_uri {
		events.HandleInfo("did not find AWS_CONTAINER_CREDENTIALS_RELATIVE_URI in environment variables", "")
		return
	}
	isReachable, content := cloud.GetResource(cloud.AWS_ECS_BASE_URL, uri)
	if isReachable {
		for _, pattern := range patternAwsEcsCredentials {
			if strings.Contains(content, pattern) {
				url := cloud.AWS_ECS_BASE_URL + uri
				events.HandleVulnerability(events.Cloud, "found AWS ECS credential endpoint", "has_aws_ecs_credential_endpoint", "url="+url+", pattern="+pattern)
				break // if we found one pattern, it is proven that the endpoint exists, so we can skip the rest.
			}
		}
	}
}
