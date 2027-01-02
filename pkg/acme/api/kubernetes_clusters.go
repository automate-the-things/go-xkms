// Copyright (c) 2026 Automate The Things, LLC
//
// This file is part of go-xkms.
//
// go-xkms is dual-licensed:
//
//  1. GNU Affero General Public License v3.0 (AGPL-3.0)
//     See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
//
//  2. Commercial License
//     Contact licensing@automatethethings.com for commercial licensing options.

package api

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/url"

	"github.com/jeremyhahn/go-xkms/pkg/acme/admin"
	caerrors "github.com/jeremyhahn/go-xkms/pkg/acme/errors"
)

// KubernetesClustersPath is the path of a tenant's Kubernetes clusters.
func KubernetesClustersPath(tenantID string) string {
	return TenantPath(tenantID) + "/kubernetes/clusters"
}

// KubernetesClusterPath is the path of one of a tenant's Kubernetes clusters.
func KubernetesClusterPath(tenantID, cluster string) string {
	return KubernetesClustersPath(tenantID) + "/" + url.PathEscape(cluster)
}

// KubernetesClusterProblem returns the typed error that the problem document
// of a refused Kubernetes cluster CA request carries. It leaves the body of
// resp readable, and returns nil when resp is a success or names no such
// refusal.
func KubernetesClusterProblem(resp *http.Response) error {
	if resp.StatusCode < http.StatusBadRequest {
		return nil
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return caerrors.ConnectionFailureError("failed to read response body: %v", err)
	}
	CloseResponseBody(resp)
	resp.Body = io.NopCloser(bytes.NewReader(body))

	var problem admin.ProblemDetail
	if json.Unmarshal(body, &problem) != nil {
		return nil
	}
	return admin.KubernetesClusterErrorFromMessage(problem.Detail)
}
