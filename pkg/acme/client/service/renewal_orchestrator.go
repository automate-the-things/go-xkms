// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
//
// This file is part of go-xkms.
//
// go-xkms is dual-licensed:
//
// 1. GNU Affero General Public License v3.0 (AGPL-3.0)
//    See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
//
// 2. Commercial License
//    Contact licensing@automatethethings.com for commercial licensing options.

package service

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"
)

const defaultCheckInterval = 24 * time.Hour

// RenewalResult holds the outcome of a single certificate renewal attempt.
type RenewalResult struct {
	Name    string
	Renewed bool
	Error   error
}

// RenewalOrchestrator monitors managed certificates and automatically renews
// those approaching expiration based on their renewal configuration.
type RenewalOrchestrator struct {
	config       *Config
	certificates CertificateManager
	logger       *slog.Logger
	running      atomic.Bool
	stopChan     chan struct{}
	wg           sync.WaitGroup
}

// NewRenewalOrchestrator creates a new RenewalOrchestrator.
func NewRenewalOrchestrator(config *Config, certificates CertificateManager, logger *slog.Logger) *RenewalOrchestrator {
	return &RenewalOrchestrator{
		config:       config,
		certificates: certificates,
		logger:       logger,
		stopChan:     make(chan struct{}),
	}
}

// Start begins the renewal monitoring loop. It checks certificates at the
// configured interval and renews those approaching expiration.
// The default check interval is 24 hours.
func (ro *RenewalOrchestrator) Start(ctx context.Context) error {
	if !ro.running.CompareAndSwap(false, true) {
		return &ErrValidation{Field: "orchestrator", Reason: "already running"}
	}

	ro.wg.Add(1)
	go func() {
		defer ro.wg.Done()

		ticker := time.NewTicker(defaultCheckInterval)
		defer ticker.Stop()

		ro.logger.InfoContext(ctx, "renewal orchestrator started",
			slog.Duration("check_interval", defaultCheckInterval),
		)

		for {
			select {
			case <-ticker.C:
				results := ro.CheckAndRenew(ctx)
				for _, r := range results {
					if r.Error != nil {
						ro.logger.WarnContext(ctx, "certificate renewal failed",
							slog.String("name", r.Name),
							slog.String("error", r.Error.Error()),
						)
						continue
					}
					if r.Renewed {
						ro.logger.InfoContext(ctx, "certificate renewed successfully",
							slog.String("name", r.Name),
						)
					}
				}
			case <-ro.stopChan:
				ro.logger.InfoContext(ctx, "renewal orchestrator stopping")
				return
			case <-ctx.Done():
				ro.logger.InfoContext(ctx, "renewal orchestrator context cancelled")
				return
			}
		}
	}()

	return nil
}

// Stop gracefully shuts down the renewal orchestrator and waits for the
// monitoring goroutine to complete. Stop is safe to call concurrently or
// more than once: only the caller that wins the running-flag CAS closes
// stopChan, so a second Stop (concurrent or subsequent) is a no-op rather
// than a double-close of the channel.
func (ro *RenewalOrchestrator) Stop() error {
	if !ro.running.CompareAndSwap(true, false) {
		return nil
	}
	close(ro.stopChan)
	ro.wg.Wait()
	return nil
}

// Running returns whether the orchestrator is currently active.
func (ro *RenewalOrchestrator) Running() bool {
	return ro.running.Load()
}

// renew orders a certificate for the spec name.
func (ro *RenewalOrchestrator) renew(ctx context.Context, name string) RenewalResult {
	_, err := ro.certificates.Renew(ctx, name)
	return RenewalResult{Name: name, Renewed: err == nil, Error: err}
}

// finishDeployment brings a certificate that was issued and never deployed to
// the paths of its spec. While this process holds the key it deploys again and
// orders nothing. When the key ended with another process and the files of the
// spec already are this certificate and its key, only the post hook and the
// record were left, and it finishes these. Otherwise a replacement is ordered.
func (ro *RenewalOrchestrator) finishDeployment(ctx context.Context, name string, info *ManagedCertInfo) RenewalResult {
	if len(info.KeyPEM) == 0 {
		if finisher, ok := ro.certificates.(deploymentFinisher); ok {
			if deployed, err := finisher.deployFromDisk(ctx, name); deployed || err != nil {
				return RenewalResult{Name: name, Error: err}
			}
		}
		ro.logger.WarnContext(ctx, "certificate was not deployed and its key is gone, ordering a replacement",
			slog.String("name", name),
		)
		return ro.renew(ctx, name)
	}
	ro.logger.InfoContext(ctx, "certificate was not deployed, deploying it again",
		slog.String("name", name),
	)
	return RenewalResult{Name: name, Error: ro.certificates.Deploy(ctx, name)}
}

// deploymentClaimer is a certificate manager that can claim the deployment of
// a spec across processes, as the one of this package does.
type deploymentClaimer interface {
	claimDeployment(ctx context.Context, name string) (context.Context, func(), error)
}

// deploymentFinisher is a certificate manager that can finish a deployment
// whose files are written, as the one of this package does.
type deploymentFinisher interface {
	deployFromDisk(ctx context.Context, name string) (bool, error)
}

// nextStep reads the record of name and returns what brings its certificate up
// to date, or nil when nothing has to be done.
func (ro *RenewalOrchestrator) nextStep(ctx context.Context, name string, spec *CertificateSpec) (func(context.Context) RenewalResult, error) {
	info, err := ro.certificates.Show(ctx, name)
	var notIssued ErrNoIssuedCertificate
	if errors.As(err, &notIssued) {
		// Certificate not yet issued; attempt initial request via renewal.
		return func(ctx context.Context) RenewalResult {
			ro.logger.InfoContext(ctx, "certificate not yet issued, renewing",
				slog.String("name", name),
			)
			return ro.renew(ctx, name)
		}, nil
	}
	if err != nil {
		return nil, err
	}

	if info.revoked {
		// Its record is still there only because it could not be deleted.
		return func(ctx context.Context) RenewalResult {
			ro.logger.InfoContext(ctx, "certificate is revoked, ordering a replacement",
				slog.String("name", name),
			)
			return ro.renew(ctx, name)
		}, nil
	}

	threshold := time.Duration(spec.Renewal.DaysBefore) * 24 * time.Hour
	if info.ExpiresAt.Before(time.Now().Add(threshold)) {
		return func(ctx context.Context) RenewalResult {
			ro.logger.InfoContext(ctx, "certificate approaching expiration, renewing",
				slog.String("name", name),
				slog.Time("expires_at", info.ExpiresAt),
				slog.Int("days_before", spec.Renewal.DaysBefore),
			)
			return ro.renew(ctx, name)
		}, nil
	}

	if spec.Deploy != nil && info.DeployedAt == nil {
		// The files still hold the certificate before this one, if any.
		return func(ctx context.Context) RenewalResult {
			return ro.finishDeployment(ctx, name, info)
		}, nil
	}

	ro.logger.DebugContext(ctx, "certificate does not need renewal",
		slog.String("name", name),
		slog.Time("expires_at", info.ExpiresAt),
	)
	return nil, nil
}

// check brings the certificate of name up to date and reports whether there
// was anything to do. For a spec with a deploy section it claims the deployment
// first and then reads the record again: until the claim is held, another
// process may still order or deploy that certificate.
func (ro *RenewalOrchestrator) check(ctx context.Context, name string, spec *CertificateSpec) (RenewalResult, bool) {
	step, err := ro.nextStep(ctx, name, spec)
	if claimer, ok := ro.certificates.(deploymentClaimer); ok && err == nil && step != nil && spec.Deploy != nil {
		claimed, release, claimErr := claimer.claimDeployment(ctx, name)
		var busy deploymentClaimedError
		if errors.As(claimErr, &busy) {
			ro.logger.InfoContext(ctx, "another process is deploying the certificate, leaving it alone",
				slog.String("name", name),
			)
			return RenewalResult{}, false
		}
		if err = claimErr; err == nil {
			defer release()
			ctx = claimed
			step, err = ro.nextStep(ctx, name, spec)
		}
	}
	if err != nil {
		// Whether a certificate was issued is unknown. An order now would
		// be repeated at every check for as long as the state is unreadable.
		ro.logger.ErrorContext(ctx, "certificate state cannot be read, not renewing",
			slog.String("name", name),
			slog.String("error", err.Error()),
		)
		return RenewalResult{Name: name, Error: err}, true
	}
	if step == nil {
		return RenewalResult{}, false
	}
	return step(ctx), true
}

// CheckAndRenew performs a single renewal check across all auto-renewable
// certificates. This is useful for testing or manual triggering. A certificate
// with a deploy section and no recorded deployment is deployed again, or
// replaced when its key is gone and not on disk either. A revoked certificate is replaced and never
// deployed. A deployment alone is a result with neither
// Renewed nor, when it succeeds, Error set. A certificate that another process
// orders or deploys is left alone and has no result.
func (ro *RenewalOrchestrator) CheckAndRenew(ctx context.Context) []RenewalResult {
	var results []RenewalResult
	for name, spec := range ro.config.Certificates {
		if spec.Renewal == nil || !spec.Renewal.Auto {
			continue
		}
		if result, acted := ro.check(ctx, name, spec); acted {
			results = append(results, result)
		}
	}
	return results
}
