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

// maxKubernetesClusterNameLen is the longest cluster name the tenant service
// admits.
const maxKubernetesClusterNameLen = 49

// KubernetesClustersPath is the path of a tenant's Kubernetes clusters. It
// refuses a tenant ID that is no plain path segment: escaping one is not
// enough, because a router cleans the decoded path and redirects to the
// result, and an HTTP client follows a redirected DELETE with a GET, whose
// answer then reads as a deletion.
func KubernetesClustersPath(tenantID string) (string, error) {
	if tenantID == "" || tenantID == "." || tenantID == ".." || url.PathEscape(tenantID) != tenantID {
		return "", caerrors.MalformedError("admin: invalid input - tenant_id: the tenant ID must be one plain path segment")
	}
	return TenantPath(tenantID) + "/kubernetes/clusters", nil
}

// KubernetesClusterPath is the path of one of a tenant's Kubernetes clusters.
// It refuses a cluster name the tenant service would not admit, for the reason
// KubernetesClustersPath gives.
func KubernetesClusterPath(tenantID, cluster string) (string, error) {
	clusters, err := KubernetesClustersPath(tenantID)
	if err != nil {
		return "", err
	}
	valid := cluster != "" && len(cluster) <= maxKubernetesClusterNameLen &&
		cluster[0] != '-' && cluster[len(cluster)-1] != '-'
	for _, c := range cluster {
		valid = valid && (c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-')
	}
	if !valid {
		return "", caerrors.MalformedError("admin: invalid input - cluster_name: the cluster name must be 1 to %d lower-case letters, digits or '-', beginning and ending with a letter or digit", maxKubernetesClusterNameLen)
	}
	return clusters + "/" + cluster, nil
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
