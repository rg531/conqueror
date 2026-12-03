// Copyright 2026 Florian Krutzler
// SPDX-License-Identifier: Apache-2.0

package cloud

import (
	"io"
	"net/http"
	"os"
	"strings"
	"time"
)

type Provider string

const (
	AWS       Provider = "AWS"
	GCP       Provider = "GCP"
	Azure     Provider = "Azure"
	OpenStack Provider = "OpenStack"
	Other     Provider = "Other"
)

const BASE_URL = "http://169.254.169.254"

const AWS_ECS_BASE_URL = "http://169.254.170.2"

func GetProvider() (bool, Provider, string) {
	status, header, _, _ := httpGet(BASE_URL, 300) // use a low timeout cause we do this on every scan.

	if header.Get("Metadata-Flavor") == "Google" || header.Get("X-Goog-Metadataserver-Ready") != "" {
		return true, GCP, BASE_URL
	}
	if header.Get("X-Ms-Metadata-Status") != "" || header.Get("X-Ms-Request-Id") != "" {
		return true, Azure, BASE_URL
	}
	if header.Get("X-OpenStack-API-Version") != "" {
		return true, OpenStack, BASE_URL
	}
	if header.Get("Server") == "EC2ws" {
		return true, AWS, BASE_URL
	}
	if status == http.StatusOK {
		return true, Other, BASE_URL
	}

	// no error check needed,
	// if we did not get those headers and status is not 200/OK,
	// we exclude the possibility of running in a cloud env.
	return false, "", BASE_URL
}

func GetResource(base_url string, path string) (bool, string) {
	status, _, body, err := httpGet(base_url+path, 800) // use a higher timeout here for URL enumeration.
	if err == nil && status == http.StatusOK {
		return true, strings.TrimSpace(body)
	}
	return false, ""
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

func GetEnv(name string) (bool, string) {
	cred_uri := os.Getenv(name)
	if cred_uri != "" {
		return true, cred_uri
	} else {
		return false, ""
	}
}
