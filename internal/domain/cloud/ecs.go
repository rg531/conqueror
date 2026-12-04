// Copyright 2026 Florian Krutzler
// SPDX-License-Identifier: Apache-2.0

package cloud

import (
	"conqueror/internal/domain/events"
	"conqueror/internal/infrastructure/cloud"
	"conqueror/internal/infrastructure/linux"
	"strings"
)

//
// encapsulates AWS ECS (uses a dedicated task metadata endpoint rather than the standard IMDS).
//

var patternAwsEcsCredentials = []string{
	"AccessKeyId",
	"SecretAccessKey",
	"access_token",
	"BEGIN OPENSSH PRIVATE KEY",
	"BEGIN RSA PRIVATE KEY",
}

func CheckECSEndpoints() {
	path := linux.GetEnvValueByName("AWS_CONTAINER_CREDENTIALS_RELATIVE_URI")
	if path == "" {
		events.HandleInfo("did not find AWS_CONTAINER_CREDENTIALS_RELATIVE_URI in environment variables", "")
		return
	}
	isReachable, url, content := cloud.GetResourceECS(path) // returns bool, full URL, HTTP body as string
	url = maskECSCredentialURL(url)
	if isReachable {
		for _, pattern := range patternAwsEcsCredentials {
			if strings.Contains(content, pattern) {
				events.HandleVulnerability(events.Cloud, "found AWS ECS credential endpoint", "has_aws_ecs_credential_endpoint", "url="+url+", pattern="+pattern)
				break // if we found one pattern, it is proven that the endpoint exists, so we can skip the rest.
			}
		}
	}
	events.HandleInfo("did not reach ECS endpoint on "+url, "")
}

func maskECSCredentialURL(rawURL string) string {
	const prefix = "/credentials/"
	if idx := strings.Index(rawURL, prefix); idx != -1 {
		return rawURL[:idx+len(prefix)] + "[UUID]"
	}
	return rawURL
}
