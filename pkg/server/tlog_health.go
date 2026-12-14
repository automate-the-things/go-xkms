package server

import (
	"context"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"

	"github.com/jeremyhahn/go-xkms/pkg/ca/tlog"
)

// TransparencyLogHealthCheck names the health check that reports whether
// the CA's events reach the transparency log.
const TransparencyLogHealthCheck = "transparency-log"

// transparencyLogHealth reports the CA transparency log's state. A CA key
// no log checkpoint can be signed with (RSA, ECDSA P-384/P-521) turns the
// log off while the CA keeps issuing: the node is degraded, so the gap
// shows in the health output and not only in one startup warning. keys is
// nil on a node with no transparency log.
func transparencyLogHealth(ctx context.Context, keys tlog.KeyTypeSource) qrdbsdk.HealthCheckResult {
	res := qrdbsdk.HealthCheckResult{Name: TransparencyLogHealthCheck, Status: qrdbsdk.HealthCheckStatusHealthy}
	if keys == nil {
		res.Message = "No transparency log on this node"
		return res
	}
	if _, err := keys.KeyType(ctx); tlog.IsUnsupportedKey(err) {
		res.Status = qrdbsdk.HealthCheckStatusDegraded
		res.Message = "Transparency log off: the CA key cannot sign a log checkpoint; CA issuance, revocation and image signing are not logged"
		res.Error = err.Error()
		return res
	}
	res.Message = "CA events are written to the transparency log"
	return res
}

// registerTransparencyLogHealth adds the transparency-log check to the
// server's health checker.
func (s *Server) registerTransparencyLogHealth() {
	s.healthChecker.RegisterCheck(TransparencyLogHealthCheck, func(ctx context.Context) qrdbsdk.HealthCheckResult {
		var keys tlog.KeyTypeSource
		if s.transparencyLog() != nil {
			keys = s.headSignerProvider
		}
		return transparencyLogHealth(ctx, keys)
	})
}
