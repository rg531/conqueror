// Copyright 2026 Florian Krutzler
// SPDX-License-Identifier: Apache-2.0

package cloud

import (
	"io"
	"net/http"
	"strings"
	"time"
)

type Provider string

const (
	AWS       Provider = "AWS"
	GCP       Provider = "GCP"
	Azure     Provider = "Azure"
	OpenStack Provider = "OpenStack"
	Other     Provider = "unknown"
)

const BASE_URL_IMDS = "http://169.254.169.254"
const BASE_URL_ECS = "http://169.254.170.2" // Amazon ECS (Elastic Container Service)

func EnumerateProviderIMDS() (hasIMDS bool, cloudProvider Provider, baseUrl string) {
	status, header, _, _ := httpGet(BASE_URL_IMDS, 300) // use a low timeout so the scan is not slowed down if IP is not reachable.

	if header.Get("Metadata-Flavor") == "Google" || header.Get("X-Goog-Metadataserver-Ready") != "" {
		return true, GCP, BASE_URL_IMDS
	}
	if header.Get("X-Ms-Metadata-Status") != "" || header.Get("X-Ms-Request-Id") != "" {
		return true, Azure, BASE_URL_IMDS
	}
	if header.Get("X-OpenStack-API-Version") != "" {
		return true, OpenStack, BASE_URL_IMDS
	}
	if header.Get("Server") == "EC2ws" {
		return true, AWS, BASE_URL_IMDS
	}
	if status == http.StatusOK {
		return true, Other, BASE_URL_IMDS
	}

	// no error check needed,
	// if we did not get those headers and status is not 200/OK,
	// we exclude the possibility of running in a cloud env.
	return false, "", BASE_URL_IMDS
}

func GetResourceIMDS(path string) (hasResource bool, url string, httpBody string) {
	return getResource(BASE_URL_IMDS, path, 800)
}
func GetResourceECS(path string) (hasResource bool, url string, httpBody string) {
	return getResource(BASE_URL_ECS, path, 300)
}
func getResource(base_url string, path string, timeout int) (hasResource bool, url string, httpBody string) {
	status, _, body, err := httpGet(base_url+path, timeout) // use a higher timeout here for URL enumeration.
	if err == nil && status == http.StatusOK {
		return true, base_url + path, strings.TrimSpace(body)
	}
	return false, base_url + path, ""
}

func httpGet(url string, timeout int) (int, http.Header, string, error) {
	client := http.Client{
		Timeout: time.Duration(timeout) * time.Millisecond,
		// don't follow redirects because all tested resources should be available directly, and proxy redirects would only spoil the scanner.
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	req, _ := http.NewRequest("GET", url, nil)
	req.Header.Set("Metadata-Flavor", "Google") // GCP requirement
	req.Header.Set("Metadata", "true")          // Azure requirement
	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, "", err
	}
	defer resp.Body.Close()
	const maxBodySize = 64 * 1024
	bodyBytes, err := io.ReadAll(io.LimitReader(resp.Body, maxBodySize))
	if err != nil {
		return resp.StatusCode, resp.Header, "", err
	}
	return resp.StatusCode, resp.Header, string(bodyBytes), nil
}
