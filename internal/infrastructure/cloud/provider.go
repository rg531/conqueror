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
	Other     Provider = "Other"
)

const BASE_URL = "http://192.168.8.143:8000" // 169.254.169.254"

func GetProvider() (bool, Provider, string) {
	status, header, _, _ := httpGet(BASE_URL)

	if header.Get("Metadata-Flavor") == "Google" || header.Get("X-Goog-Metadatasever-Ready") != "" {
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

func Is200Endpoint(path string) (bool, string) {
	status, _, body, err := httpGet(BASE_URL + path)
	if err == nil && status == http.StatusOK {
		return true, strings.TrimSpace(body)
	}
	return false, ""
}

func httpGet(url string) (int, http.Header, string, error) {
	client := http.Client{
		Timeout: 800 * time.Millisecond,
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
