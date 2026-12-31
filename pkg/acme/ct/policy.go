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

package ct

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/jeremyhahn/go-xkms/pkg/errs"
)

// CTPolicy implements CT policy enforcement with multi-operator SCT requirements.
type CTPolicy struct {
	config    PolicyConfig
	submitter LogSubmitter
	mu        sync.RWMutex
}

// NewCTPolicy creates a new CT policy with the given configuration.
// The submitter is used to submit precertificates to CT logs.
func NewCTPolicy(config PolicyConfig, submitter LogSubmitter) (*CTPolicy, error) {
	if err := validatePolicyConfig(&config); err != nil {
		return nil, err
	}

	return &CTPolicy{
		config:    config,
		submitter: submitter,
	}, nil
}

// validatePolicyConfig validates the policy configuration and applies its
// defaults. A negative duration or count fails with ErrInvalidPolicyConfig.
func validatePolicyConfig(config *PolicyConfig) error {
	if config.MinSCTs < 1 {
		return NewPolicyViolationError("MinSCTs", config.MinSCTs, 1)
	}

	if config.MinOperators < 1 {
		return NewPolicyViolationError("MinOperators", config.MinOperators, 1)
	}

	for _, limit := range []struct {
		name     string
		negative bool
	}{
		{"SubmissionTimeout", config.SubmissionTimeout < 0},
		{"StaggerDelay", config.StaggerDelay < 0},
		{"MaxParallelSubmissions", config.MaxParallelSubmissions < 0},
	} {
		if limit.negative {
			return &errs.Detail{Err: ErrInvalidPolicyConfig, Detail: limit.name + " must not be negative"}
		}
	}

	// Validate a copy so deriving log IDs never writes to the caller's slice.
	logs := make([]LogGroup, 0, len(config.LogGroups))
	for _, log := range config.LogGroups {
		if err := log.validate(); err != nil {
			return err
		}
		if err := checkDuplicateLog(logs, log); err != nil {
			return err
		}
		logs = append(logs, log)
	}
	config.LogGroups = logs

	if !config.Enabled() {
		return ErrNoLogsConfigured
	}

	// Set defaults if not specified
	if config.SubmissionTimeout == 0 {
		config.SubmissionTimeout = 10 * time.Second
	}

	if config.MaxParallelSubmissions == 0 {
		config.MaxParallelSubmissions = 10
	}

	return nil
}

// checkDuplicateLog refuses log when a log in logs has its URL or log ID.
func checkDuplicateLog(logs []LogGroup, log LogGroup) error {
	for _, existing := range logs {
		if existing.URL == log.URL || existing.LogID == log.LogID {
			return NewLogConfigError(log, ErrDuplicateLog)
		}
	}
	return nil
}

// Submit submits precertDER, with the issuing chain (issuer first), to every
// enabled log whose temporal window holds expiry (RFC 6962 §4.2
// add-pre-chain) and waits for every log to answer or time out. The
// Submission holds one SCT or one failure for each of those logs.
//
// Submit succeeds when the verified SCTs meet MinSCTs, MinOperators and
// RequireRFC6962Log. Otherwise it returns the Submission with a
// PolicyViolationError, or ErrNoRFC6962Log, joined with each log's
// CTSubmissionError: its SCTs do not meet the policy and must not be embedded.
// When the logs have fewer than MinOperators operators, none is sent anything
// and each fails with the PolicyViolationError. The Submission is nil only
// for an empty precertDER and for ErrNoEligibleLogs.
//
// When ctx ends first, the logs whose SCT was not yet accepted fail with its
// error. An SCT not verified within SubmissionTimeout does not count, and its
// log fails with ErrCTSubmissionTimeout. A log whose MaxChainLength is shorter
// than the precertificate and chain is not sent them and fails with
// ErrCTSubmissionFailed. The configuration is read once, so a change to it
// applies to the next call.
func (p *CTPolicy) Submit(ctx context.Context, precertDER []byte, chain [][]byte, expiry time.Time) (*Submission, error) {
	if len(precertDER) == 0 {
		return nil, ErrNilInput
	}

	config := p.Config()

	// Filter logs by temporal validity
	eligibleLogs := filterEligibleLogs(config.LogGroups, expiry)
	if len(eligibleLogs) == 0 {
		return nil, ErrNoEligibleLogs
	}

	// Check if we can potentially meet requirements
	operators := countOperators(eligibleLogs)
	if operators < config.MinOperators {
		var refusal error = NewPolicyViolationError("available operators", operators, config.MinOperators)
		if ctxErr := ctx.Err(); ctxErr != nil {
			refusal = &errs.Joined{Lead: ctxErr, Cause: refusal}
		}
		submission := &Submission{}
		for _, log := range eligibleLogs {
			submission.Failures = append(submission.Failures, NewCTSubmissionError(log.Name, log.URL, refusal))
		}
		return submission, joinFailures(refusal, submission.Failures)
	}

	results := p.submitToLogs(ctx, config, precertDER, chain, eligibleLogs)
	return collectSCTs(results, config)
}

// filterEligibleLogs returns the enabled logs that are temporally valid for a
// certificate with the given expiry.
func filterEligibleLogs(logs []LogGroup, expiry time.Time) []LogGroup {
	var eligible []LogGroup
	for _, log := range logs {
		if log.Enabled && log.IsTemporallyValid(expiry) {
			eligible = append(eligible, log)
		}
	}
	return eligible
}

// countOperators returns the number of distinct operators in the log list.
func countOperators(logs []LogGroup) int {
	operators := make(map[string]struct{})
	for _, log := range logs {
		operators[log.Operator] = struct{}{}
	}
	return len(operators)
}

// submitToLogs submits the precertificate to logs concurrently, under the
// limits in config, and returns one result for each of them.
func (p *CTPolicy) submitToLogs(ctx context.Context, config PolicyConfig, precertDER []byte, chain [][]byte, logs []LogGroup) <-chan SCTResult {
	// Buffered for every log, so no result waits for a reader.
	results := make(chan SCTResult, len(logs))

	// Semaphore for limiting concurrent submissions
	slots := make(chan struct{}, config.MaxParallelSubmissions)

	var wg sync.WaitGroup
	for i, log := range logs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			// Stagger submissions to prevent thundering herd
			delay := time.Duration(i) * config.StaggerDelay
			sct, err := p.submitToLog(ctx, slots, delay, config.SubmissionTimeout, precertDER, chain, log)
			results <- SCTResult{SCT: sct, Log: log, Error: err}
		}()
	}
	wg.Wait()
	close(results)
	return results
}

// submitToLog waits for delay and then for a slot, and submits the
// precertificate to log within timeout. When ctx ends before the SCT is
// accepted, the error matches ctx's and not ErrCTSubmissionTimeout: the log is
// not to blame for the caller's deadline. An SCT returned after timeout, or a
// submission that timeout ended, is ErrCTSubmissionTimeout and
// context.DeadlineExceeded.
func (p *CTPolicy) submitToLog(ctx context.Context, slots chan struct{}, delay, timeout time.Duration, precertDER []byte, chain [][]byte, log LogGroup) (*SignedCertificateTimestamp, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := log.checkChainLength(chain); err != nil {
		return nil, err
	}

	if delay > 0 {
		timer := time.NewTimer(delay)
		defer timer.Stop()
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-timer.C:
		}
	}

	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case slots <- struct{}{}:
	}
	defer func() { <-slots }()

	// The select may take a free slot although ctx has ended.
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	submitCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	sct, err := p.submitter.SubmitPrecert(submitCtx, precertDER, chain, log)
	return submissionResult(ctx, submitCtx, time.Now(), sct, err)
}

// submissionResult decides what counts of sct and err, which the submitter
// returned at the time returned. submitCtx is the context it was given: ctx
// limited by the log's submission timeout. submitToLog documents the errors.
func submissionResult(ctx, submitCtx context.Context, returned time.Time, sct *SignedCertificateTimestamp, err error) (*SignedCertificateTimestamp, error) {
	// Read before ctx's error, so that when ctx is still active only the
	// log's own deadline can have ended submitCtx.
	submitErr := contextErrAt(submitCtx, returned)
	ctxErr := contextErrAt(ctx, returned)
	switch {
	case ctxErr == nil && submitErr != nil && err == nil:
		return nil, &errs.Joined{Lead: ErrCTSubmissionTimeout, Detail: "accepting the SCT", Cause: submitErr}
	case ctxErr == nil && submitErr != nil && errors.Is(err, submitErr) && !errors.Is(err, ErrCTSubmissionTimeout):
		return nil, &errs.Joined{Lead: ErrCTSubmissionTimeout, Cause: err}
	case ctxErr == nil:
		return sct, err
	case err == nil:
		return nil, ctxErr
	case errors.Is(err, ErrCTSubmissionTimeout):
		// The submitter cannot tell the caller's deadline from the log's, so
		// only the text of its error is kept.
		return nil, &errs.Detail{Err: ctxErr, Detail: err.Error()}
	case errors.Is(err, ctxErr):
		return nil, err
	default:
		return nil, &errs.Joined{Lead: ctxErr, Cause: err}
	}
}

// contextErrAt returns the error with which ctx had ended at the time at. A
// deadline is compared with at and not read from ctx's error: a timer sets
// that error, and it can run after the deadline, or between at and this call.
// A cancellation has no recorded time, so one that ctx reports counts.
func contextErrAt(ctx context.Context, at time.Time) error {
	err := ctx.Err()
	deadline, ok := ctx.Deadline()
	switch {
	case !ok || (err != nil && !errors.Is(err, context.DeadlineExceeded)):
		return err
	case at.Before(deadline):
		return nil
	default:
		return context.DeadlineExceeded
	}
}

// collectSCTs collects results into a Submission, and returns it with an
// error when its SCTs do not meet the policy.
func collectSCTs(results <-chan SCTResult, config PolicyConfig) (*Submission, error) {
	submission := &Submission{}
	operators := make(map[string]struct{})
	hasRFC6962 := false

	for result := range results {
		if result.Error != nil || result.SCT == nil {
			cause := result.Error
			if cause == nil {
				cause = ErrInvalidSCT
			}
			submission.Failures = append(submission.Failures,
				NewCTSubmissionError(result.Log.Name, result.Log.URL, cause))
			continue
		}
		submission.SCTs = append(submission.SCTs, *result.SCT)
		operators[result.Log.Operator] = struct{}{}
		if result.Log.IsRFC6962Compliant() {
			hasRFC6962 = true
		}
	}

	var violation error
	switch {
	case len(submission.SCTs) < config.MinSCTs:
		violation = NewPolicyViolationError("SCTs", len(submission.SCTs), config.MinSCTs)
	case len(operators) < config.MinOperators:
		violation = NewPolicyViolationError("operators", len(operators), config.MinOperators)
	case config.RequireRFC6962Log && !hasRFC6962:
		violation = ErrNoRFC6962Log
	}
	if violation != nil {
		return submission, joinFailures(violation, submission.Failures)
	}
	return submission, nil
}

// joinFailures joins refusal with the failure of each log.
func joinFailures(refusal error, failures []*CTSubmissionError) error {
	causes := []error{refusal}
	for _, failure := range failures {
		causes = append(causes, failure)
	}
	return errors.Join(causes...)
}

// Config returns a copy of the current policy configuration.
func (p *CTPolicy) Config() PolicyConfig {
	p.mu.RLock()
	defer p.mu.RUnlock()

	config := p.config
	config.LogGroups = make([]LogGroup, len(p.config.LogGroups))
	copy(config.LogGroups, p.config.LogGroups)
	return config
}

// UpdateConfig updates the policy configuration.
func (p *CTPolicy) UpdateConfig(config PolicyConfig) error {
	if err := validatePolicyConfig(&config); err != nil {
		return err
	}

	p.mu.Lock()
	p.config = config
	p.mu.Unlock()

	return nil
}

// AddLog adds a new log to the policy.
func (p *CTPolicy) AddLog(log LogGroup) error {
	if err := log.validate(); err != nil {
		return err
	}

	p.mu.Lock()
	defer p.mu.Unlock()

	if err := checkDuplicateLog(p.config.LogGroups, log); err != nil {
		return err
	}

	p.config.LogGroups = append(p.config.LogGroups, log)
	return nil
}

// RemoveLog removes a log from the policy by URL.
func (p *CTPolicy) RemoveLog(url string) {
	p.mu.Lock()
	defer p.mu.Unlock()

	for i, log := range p.config.LogGroups {
		if log.URL == url {
			p.config.LogGroups = append(p.config.LogGroups[:i], p.config.LogGroups[i+1:]...)
			return
		}
	}
}

// EligibleLogs returns the logs eligible for a certificate with the given expiry.
func (p *CTPolicy) EligibleLogs(expiry time.Time) []LogGroup {
	p.mu.RLock()
	defer p.mu.RUnlock()

	return filterEligibleLogs(p.config.LogGroups, expiry)
}

// Operators returns the distinct operators in the configured logs.
func (p *CTPolicy) Operators() []string {
	p.mu.RLock()
	defer p.mu.RUnlock()

	opSet := make(map[string]struct{})
	for _, log := range p.config.LogGroups {
		opSet[log.Operator] = struct{}{}
	}

	operators := make([]string, 0, len(opSet))
	for op := range opSet {
		operators = append(operators, op)
	}
	return operators
}
