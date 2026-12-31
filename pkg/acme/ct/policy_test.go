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
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNewCTPolicy(t *testing.T) {
	t.Run("valid config", func(t *testing.T) {
		config := PolicyConfig{
			MinSCTs:      2,
			MinOperators: 2,
			LogGroups:    createTestLogGroups(t),
		}

		submitter := NewMockLogSubmitter()
		policy, err := NewCTPolicy(config, submitter)
		require.NoError(t, err)
		require.NotNil(t, policy)
	})

	t.Run("no logs", func(t *testing.T) {
		config := PolicyConfig{
			MinSCTs:      2,
			MinOperators: 2,
			LogGroups:    nil,
		}

		submitter := NewMockLogSubmitter()
		_, err := NewCTPolicy(config, submitter)
		assert.ErrorIs(t, err, ErrNoLogsConfigured)
	})

	t.Run("invalid MinSCTs", func(t *testing.T) {
		config := PolicyConfig{
			MinSCTs:      0,
			MinOperators: 2,
			LogGroups:    createTestLogGroups(t),
		}

		submitter := NewMockLogSubmitter()
		_, err := NewCTPolicy(config, submitter)
		assert.Error(t, err)
	})

	t.Run("invalid MinOperators", func(t *testing.T) {
		config := PolicyConfig{
			MinSCTs:      2,
			MinOperators: 0,
			LogGroups:    createTestLogGroups(t),
		}

		submitter := NewMockLogSubmitter()
		_, err := NewCTPolicy(config, submitter)
		assert.Error(t, err)
	})

	t.Run("defaults applied", func(t *testing.T) {
		config := PolicyConfig{
			MinSCTs:      1,
			MinOperators: 1,
			LogGroups:    createTestLogGroups(t),
			// SubmissionTimeout and MaxParallelSubmissions are 0
		}

		submitter := NewMockLogSubmitter()
		policy, err := NewCTPolicy(config, submitter)
		require.NoError(t, err)

		cfg := policy.Config()
		assert.NotZero(t, cfg.SubmissionTimeout)
		assert.NotZero(t, cfg.MaxParallelSubmissions)
	})
}

func TestCTPolicy_Submit(t *testing.T) {
	t.Run("success", func(t *testing.T) {
		logs := createTestLogGroups(t)
		config := PolicyConfig{
			MinSCTs:           2,
			MinOperators:      2,
			LogGroups:         logs,
			SubmissionTimeout: 5 * time.Second,
		}

		submitter := NewMockLogSubmitter()
		policy, err := NewCTPolicy(config, submitter)
		require.NoError(t, err)

		ctx := context.Background()
		precertDER := []byte("test-precert")
		expiry := time.Now().AddDate(1, 0, 0)

		submission, err := policy.Submit(ctx, precertDER, nil, expiry)
		require.NoError(t, err)
		assert.GreaterOrEqual(t, len(submission.SCTs), 2)
	})

	t.Run("nil precert", func(t *testing.T) {
		policy, err := NewCTPolicy(PolicyConfig{
			MinSCTs:      2,
			MinOperators: 2,
			LogGroups:    createTestLogGroups(t),
		}, NewMockLogSubmitter())
		require.NoError(t, err)

		_, err = policy.Submit(context.Background(), nil, nil, time.Now())
		assert.ErrorIs(t, err, ErrNilInput)
	})

	t.Run("no eligible logs", func(t *testing.T) {
		// Create logs that are temporally invalid
		logs := []LogGroup{
			{
				Name:      "Log1",
				Operator:  "Op1",
				URL:       "https://log1.example.com",
				StartTime: time.Now().AddDate(-2, 0, 0),
				EndTime:   time.Now().AddDate(-1, 0, 0), // Ended a year ago
			},
		}

		config := PolicyConfig{
			MinSCTs:      1,
			MinOperators: 1,
			LogGroups:    enableLogs(t, logs),
		}

		submitter := NewMockLogSubmitter()
		policy, err := NewCTPolicy(config, submitter)
		require.NoError(t, err)

		// Certificate expires next year, but log ended a year ago
		expiry := time.Now().AddDate(1, 0, 0)
		_, err = policy.Submit(context.Background(), []byte("test"), nil, expiry)
		assert.ErrorIs(t, err, ErrNoEligibleLogs)
	})

	t.Run("insufficient operators", func(t *testing.T) {
		// Only one operator, but require two
		logs := []LogGroup{
			{
				Name:      "Log1",
				Operator:  "Op1",
				URL:       "https://log1.example.com",
				StartTime: time.Now().AddDate(-1, 0, 0),
			},
			{
				Name:      "Log2",
				Operator:  "Op1", // Same operator
				URL:       "https://log2.example.com",
				StartTime: time.Now().AddDate(-1, 0, 0),
			},
		}

		config := PolicyConfig{
			MinSCTs:      2,
			MinOperators: 2, // Require 2 operators
			LogGroups:    enableLogs(t, logs),
		}

		submitter := NewMockLogSubmitter()
		policy, err := NewCTPolicy(config, submitter)
		require.NoError(t, err)

		expiry := time.Now().AddDate(1, 0, 0)
		_, err = policy.Submit(context.Background(), []byte("test"), nil, expiry)
		assert.Error(t, err)
	})

	t.Run("submission errors handled", func(t *testing.T) {
		logs := createTestLogGroups(t)
		config := PolicyConfig{
			MinSCTs:           2,
			MinOperators:      2,
			LogGroups:         logs,
			SubmissionTimeout: 5 * time.Second,
		}

		submitter := NewMockLogSubmitter()
		// Set error for first log
		submitter.SetError(logs[0].URL, errors.New("submission failed"))

		policy, err := NewCTPolicy(config, submitter)
		require.NoError(t, err)

		expiry := time.Now().AddDate(1, 0, 0)
		submission, err := policy.Submit(context.Background(), []byte("test"), nil, expiry)
		// Should still succeed with remaining logs
		require.NoError(t, err)
		assert.GreaterOrEqual(t, len(submission.SCTs), 2)
	})

	t.Run("context cancellation", func(t *testing.T) {
		logs := createTestLogGroups(t)
		config := PolicyConfig{
			MinSCTs:           2,
			MinOperators:      2,
			LogGroups:         logs,
			SubmissionTimeout: 5 * time.Second,
		}

		submitter := NewMockLogSubmitter()
		submitter.Delay = 2 * time.Second // Slow submissions

		policy, err := NewCTPolicy(config, submitter)
		require.NoError(t, err)

		ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
		defer cancel()

		expiry := time.Now().AddDate(1, 0, 0)
		_, err = policy.Submit(ctx, []byte("test"), nil, expiry)
		assert.Error(t, err) // Should fail due to timeout
	})

	t.Run("require RFC6962 log success", func(t *testing.T) {
		logs := []LogGroup{
			{
				Name:      "RFC6962 Log",
				Operator:  "Op1",
				URL:       "https://rfc6962.example.com",
				StartTime: time.Now().AddDate(-1, 0, 0),
				IsTiled:   false, // RFC6962 compliant
			},
			{
				Name:      "Tiled Log",
				Operator:  "Op2",
				URL:       "https://tiled.example.com",
				StartTime: time.Now().AddDate(-1, 0, 0),
				IsTiled:   true, // Not RFC6962 compliant
			},
		}

		config := PolicyConfig{
			MinSCTs:           2,
			MinOperators:      2,
			LogGroups:         enableLogs(t, logs),
			RequireRFC6962Log: true,
			SubmissionTimeout: 5 * time.Second,
		}

		submitter := NewMockLogSubmitter()
		policy, err := NewCTPolicy(config, submitter)
		require.NoError(t, err)

		expiry := time.Now().AddDate(1, 0, 0)
		submission, err := policy.Submit(context.Background(), []byte("test"), nil, expiry)
		require.NoError(t, err)
		assert.Len(t, submission.SCTs, 2)
	})

	t.Run("require RFC6962 log failure", func(t *testing.T) {
		logs := []LogGroup{
			{
				Name:      "Tiled Log 1",
				Operator:  "Op1",
				URL:       "https://tiled1.example.com",
				StartTime: time.Now().AddDate(-1, 0, 0),
				IsTiled:   true, // Not RFC6962 compliant
			},
			{
				Name:      "Tiled Log 2",
				Operator:  "Op2",
				URL:       "https://tiled2.example.com",
				StartTime: time.Now().AddDate(-1, 0, 0),
				IsTiled:   true, // Not RFC6962 compliant
			},
		}

		config := PolicyConfig{
			MinSCTs:           2,
			MinOperators:      2,
			LogGroups:         enableLogs(t, logs),
			RequireRFC6962Log: true,
			SubmissionTimeout: 5 * time.Second,
		}

		submitter := NewMockLogSubmitter()
		policy, err := NewCTPolicy(config, submitter)
		require.NoError(t, err)

		expiry := time.Now().AddDate(1, 0, 0)
		_, err = policy.Submit(context.Background(), []byte("test"), nil, expiry)
		assert.ErrorIs(t, err, ErrNoRFC6962Log)
	})

	t.Run("insufficient SCTs after all submissions", func(t *testing.T) {
		logs := []LogGroup{
			{
				Name:      "Log1",
				Operator:  "Op1",
				URL:       "https://log1.example.com",
				StartTime: time.Now().AddDate(-1, 0, 0),
			},
			{
				Name:      "Log2",
				Operator:  "Op2",
				URL:       "https://log2.example.com",
				StartTime: time.Now().AddDate(-1, 0, 0),
			},
		}

		config := PolicyConfig{
			MinSCTs:           3, // Require 3 SCTs but only 2 logs available
			MinOperators:      2,
			LogGroups:         enableLogs(t, logs),
			SubmissionTimeout: 5 * time.Second,
		}

		submitter := NewMockLogSubmitter()
		policy, err := NewCTPolicy(config, submitter)
		require.NoError(t, err)

		expiry := time.Now().AddDate(1, 0, 0)
		_, err = policy.Submit(context.Background(), []byte("test"), nil, expiry)
		assert.Error(t, err)
	})

	t.Run("insufficient operators after submissions", func(t *testing.T) {
		logs := []LogGroup{
			{
				Name:      "Log1",
				Operator:  "Op1",
				URL:       "https://log1.example.com",
				StartTime: time.Now().AddDate(-1, 0, 0),
			},
			{
				Name:      "Log2",
				Operator:  "Op1", // Same operator
				URL:       "https://log2.example.com",
				StartTime: time.Now().AddDate(-1, 0, 0),
			},
			{
				Name:      "Log3",
				Operator:  "Op2",
				URL:       "https://log3.example.com",
				StartTime: time.Now().AddDate(-1, 0, 0),
			},
		}

		config := PolicyConfig{
			MinSCTs:           2,
			MinOperators:      2,
			LogGroups:         enableLogs(t, logs),
			SubmissionTimeout: 5 * time.Second,
		}

		submitter := NewMockLogSubmitter()
		// Make both non-Op1 logs fail
		submitter.SetError("https://log3.example.com", errors.New("failed"))

		policy, err := NewCTPolicy(config, submitter)
		require.NoError(t, err)

		expiry := time.Now().AddDate(1, 0, 0)
		_, err = policy.Submit(context.Background(), []byte("test"), nil, expiry)
		// Should fail because we can only get SCTs from one operator
		assert.Error(t, err)
	})

	t.Run("stagger delay", func(t *testing.T) {
		logs := createTestLogGroups(t)
		config := PolicyConfig{
			MinSCTs:           2,
			MinOperators:      2,
			LogGroups:         logs,
			StaggerDelay:      10 * time.Millisecond,
			SubmissionTimeout: 5 * time.Second,
		}

		submitter := NewMockLogSubmitter()
		policy, err := NewCTPolicy(config, submitter)
		require.NoError(t, err)

		start := time.Now()
		expiry := time.Now().AddDate(1, 0, 0)
		submission, err := policy.Submit(context.Background(), []byte("test"), nil, expiry)
		elapsed := time.Since(start)

		require.NoError(t, err)
		assert.GreaterOrEqual(t, len(submission.SCTs), 2)
		// With stagger delay, should take at least some time
		assert.GreaterOrEqual(t, elapsed, 10*time.Millisecond)
	})

	t.Run("with certificate chain", func(t *testing.T) {
		logs := createTestLogGroups(t)
		config := PolicyConfig{
			MinSCTs:           2,
			MinOperators:      2,
			LogGroups:         logs,
			SubmissionTimeout: 5 * time.Second,
		}

		submitter := NewMockLogSubmitter()
		policy, err := NewCTPolicy(config, submitter)
		require.NoError(t, err)

		ctx := context.Background()
		precertDER := []byte("test-precert")
		chain := [][]byte{
			[]byte("issuer-cert"),
			[]byte("root-cert"),
		}
		expiry := time.Now().AddDate(1, 0, 0)

		submission, err := policy.Submit(ctx, precertDER, chain, expiry)
		require.NoError(t, err)
		assert.GreaterOrEqual(t, len(submission.SCTs), 2)

		// Verify chain was passed to submitter
		submissions := submitter.GetSubmissions()
		for _, sub := range submissions {
			assert.Equal(t, chain, sub.Chain)
		}
	})

	t.Run("empty precert", func(t *testing.T) {
		policy, err := NewCTPolicy(PolicyConfig{
			MinSCTs:      2,
			MinOperators: 2,
			LogGroups:    createTestLogGroups(t),
		}, NewMockLogSubmitter())
		require.NoError(t, err)

		_, err = policy.Submit(context.Background(), []byte{}, nil, time.Now())
		assert.ErrorIs(t, err, ErrNilInput)
	})

	t.Run("context cancelled during stagger delay", func(t *testing.T) {
		logs := createTestLogGroups(t)
		config := PolicyConfig{
			MinSCTs:                2,
			MinOperators:           2,
			LogGroups:              logs,
			StaggerDelay:           500 * time.Millisecond, // Long stagger delay
			SubmissionTimeout:      5 * time.Second,
			MaxParallelSubmissions: 1, // Sequential to ensure stagger delay is hit
		}

		submitter := NewMockLogSubmitter()
		policy, err := NewCTPolicy(config, submitter)
		require.NoError(t, err)

		ctx, cancel := context.WithCancel(context.Background())
		// Cancel after short time to trigger cancel during stagger
		go func() {
			time.Sleep(20 * time.Millisecond)
			cancel()
		}()

		expiry := time.Now().AddDate(1, 0, 0)
		_, _ = policy.Submit(ctx, []byte("test"), nil, expiry)
		// May or may not get enough SCTs depending on timing
		// The important thing is it doesn't hang
	})

	t.Run("context cancelled during semaphore acquisition", func(t *testing.T) {
		logs := createTestLogGroups(t)
		config := PolicyConfig{
			MinSCTs:                4, // Need all 4 logs
			MinOperators:           4, // Need all 4 operators
			LogGroups:              logs,
			StaggerDelay:           0,
			SubmissionTimeout:      5 * time.Second,
			MaxParallelSubmissions: 1, // Only 1 at a time to trigger semaphore wait
		}

		submitter := NewMockLogSubmitter()
		submitter.Delay = 200 * time.Millisecond // Slow submissions

		policy, err := NewCTPolicy(config, submitter)
		require.NoError(t, err)

		ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
		defer cancel()

		expiry := time.Now().AddDate(1, 0, 0)
		_, err = policy.Submit(ctx, []byte("test"), nil, expiry)
		// Should fail because context cancelled while waiting for semaphore
		assert.Error(t, err)
	})

	t.Run("context cancelled after semaphore acquired", func(t *testing.T) {
		logs := createTestLogGroups(t)
		config := PolicyConfig{
			MinSCTs:                2,
			MinOperators:           2,
			LogGroups:              logs,
			StaggerDelay:           0,
			SubmissionTimeout:      5 * time.Second,
			MaxParallelSubmissions: 4, // All can run in parallel
		}

		submitter := NewMockLogSubmitter()
		submitter.Delay = 500 * time.Millisecond // Slow submissions

		policy, err := NewCTPolicy(config, submitter)
		require.NoError(t, err)

		// Cancel context after semaphore acquired but during submission
		ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
		defer cancel()

		expiry := time.Now().AddDate(1, 0, 0)
		_, err = policy.Submit(ctx, []byte("test"), nil, expiry)
		assert.Error(t, err)
	})

	t.Run("all logs fail", func(t *testing.T) {
		logs := []LogGroup{
			{
				Name:      "Log1",
				Operator:  "Op1",
				URL:       "https://log1.example.com",
				StartTime: time.Now().AddDate(-1, 0, 0),
			},
			{
				Name:      "Log2",
				Operator:  "Op2",
				URL:       "https://log2.example.com",
				StartTime: time.Now().AddDate(-1, 0, 0),
			},
		}

		config := PolicyConfig{
			MinSCTs:           2,
			MinOperators:      2,
			LogGroups:         enableLogs(t, logs),
			SubmissionTimeout: 5 * time.Second,
		}

		submitter := NewMockLogSubmitter()
		log1Err := errors.New("log1 failed")
		log2Err := errors.New("log2 failed")
		submitter.SetError("https://log1.example.com", log1Err)
		submitter.SetError("https://log2.example.com", log2Err)

		policy, err := NewCTPolicy(config, submitter)
		require.NoError(t, err)

		expiry := time.Now().AddDate(1, 0, 0)
		_, err = policy.Submit(context.Background(), []byte("test"), nil, expiry)
		require.Error(t, err)

		// The policy violation ("not enough SCTs") is reported...
		var policyErr *PolicyViolationError
		assert.ErrorAs(t, err, &policyErr)
		// ...and so is why: both per-log submission failures are joined in
		// rather than silently dropped, so an operator can see which logs
		// rejected the precert and why.
		assert.ErrorIs(t, err, log1Err)
		assert.ErrorIs(t, err, log2Err)
	})

	t.Run("RFC6962 log fails but tiled logs succeed", func(t *testing.T) {
		// This tests the specific case where RequireRFC6962Log is true
		// but the RFC6962 log fails, while tiled logs succeed
		logs := []LogGroup{
			{
				Name:      "RFC6962 Log",
				Operator:  "Op1",
				URL:       "https://rfc6962.example.com",
				StartTime: time.Now().AddDate(-1, 0, 0),
				IsTiled:   false, // RFC6962 compliant
			},
			{
				Name:      "Tiled Log 1",
				Operator:  "Op2",
				URL:       "https://tiled1.example.com",
				StartTime: time.Now().AddDate(-1, 0, 0),
				IsTiled:   true, // Not RFC6962 compliant
			},
			{
				Name:      "Tiled Log 2",
				Operator:  "Op3",
				URL:       "https://tiled2.example.com",
				StartTime: time.Now().AddDate(-1, 0, 0),
				IsTiled:   true, // Not RFC6962 compliant
			},
		}

		config := PolicyConfig{
			MinSCTs:           2,
			MinOperators:      2,
			LogGroups:         enableLogs(t, logs),
			RequireRFC6962Log: true,
			SubmissionTimeout: 5 * time.Second,
		}

		submitter := NewMockLogSubmitter()
		// Make the RFC6962 log fail
		submitter.SetError("https://rfc6962.example.com", errors.New("failed"))

		policy, err := NewCTPolicy(config, submitter)
		require.NoError(t, err)

		expiry := time.Now().AddDate(1, 0, 0)
		_, err = policy.Submit(context.Background(), []byte("test"), nil, expiry)
		// Should fail because no RFC6962 log returned an SCT
		assert.ErrorIs(t, err, ErrNoRFC6962Log)
	})

	t.Run("sending result blocked by context done", func(t *testing.T) {
		// This tests the case where sending result to channel is blocked
		// because context was cancelled
		logs := []LogGroup{
			{
				Name:      "Log1",
				Operator:  "Op1",
				URL:       "https://log1.example.com",
				StartTime: time.Now().AddDate(-1, 0, 0),
			},
		}

		config := PolicyConfig{
			MinSCTs:           1,
			MinOperators:      1,
			LogGroups:         enableLogs(t, logs),
			StaggerDelay:      0,
			SubmissionTimeout: 5 * time.Second,
		}

		submitter := NewMockLogSubmitter()
		// Instant success
		policy, err := NewCTPolicy(config, submitter)
		require.NoError(t, err)

		ctx, cancel := context.WithCancel(context.Background())
		cancel() // Cancel immediately

		expiry := time.Now().AddDate(1, 0, 0)
		// Context is already cancelled
		_, err = policy.Submit(ctx, []byte("test"), nil, expiry)
		// Should fail because context is cancelled
		assert.Error(t, err)
	})
}

func TestCTPolicy_EligibleLogs(t *testing.T) {
	now := time.Now()
	logs := []LogGroup{
		{
			Name:      "Active Log",
			Operator:  "Op1",
			URL:       "https://active.example.com",
			StartTime: now.AddDate(-1, 0, 0),
			// No end time - still active
		},
		{
			Name:      "Sharded Log 2024",
			Operator:  "Op2",
			URL:       "https://shard2024.example.com",
			StartTime: now.AddDate(-1, 0, 0),
			EndTime:   now.AddDate(0, 6, 0), // Ends in 6 months
		},
		{
			Name:      "Expired Log",
			Operator:  "Op3",
			URL:       "https://expired.example.com",
			StartTime: now.AddDate(-3, 0, 0),
			EndTime:   now.AddDate(-1, 0, 0), // Ended a year ago
		},
	}
	logs = append(enableLogs(t, logs), LogGroup{
		Name:      "Disabled Log",
		Operator:  "Op4",
		URL:       "https://disabled.example.com",
		StartTime: now.AddDate(-1, 0, 0),
		PublicKey: newP256Key(t).Public(),
	})

	config := PolicyConfig{
		MinSCTs:      2,
		MinOperators: 2,
		LogGroups:    logs,
	}

	policy, err := NewCTPolicy(config, NewMockLogSubmitter())
	require.NoError(t, err)

	t.Run("cert expires in 3 months", func(t *testing.T) {
		expiry := now.AddDate(0, 3, 0)
		eligible := policy.EligibleLogs(expiry)
		assert.Len(t, eligible, 2) // Active and Sharded 2024
	})

	t.Run("cert expires in 1 year", func(t *testing.T) {
		expiry := now.AddDate(1, 0, 0)
		eligible := policy.EligibleLogs(expiry)
		assert.Len(t, eligible, 1) // Only Active log
	})

	t.Run("disabled log is never eligible", func(t *testing.T) {
		for _, log := range policy.EligibleLogs(now.AddDate(0, 1, 0)) {
			assert.NotEqual(t, "Disabled Log", log.Name)
		}
	})
}

func TestCTPolicy_Operators(t *testing.T) {
	logs := []LogGroup{
		{Operator: "Google", URL: "https://google1.example.com"},
		{Operator: "Cloudflare", URL: "https://cloudflare.example.com"},
		{Operator: "Google", URL: "https://google2.example.com"}, // Duplicate operator
		{Operator: "DigiCert", URL: "https://digicert.example.com"},
	}

	config := PolicyConfig{
		MinSCTs:      1,
		MinOperators: 1,
		LogGroups:    enableLogs(t, logs),
	}

	policy, err := NewCTPolicy(config, NewMockLogSubmitter())
	require.NoError(t, err)

	operators := policy.Operators()
	assert.Len(t, operators, 3) // Google, Cloudflare, DigiCert
}

func TestCTPolicy_AddRemoveLog(t *testing.T) {
	config := PolicyConfig{
		MinSCTs:      1,
		MinOperators: 1,
		LogGroups:    createTestLogGroups(t),
	}

	policy, err := NewCTPolicy(config, NewMockLogSubmitter())
	require.NoError(t, err)

	initialCount := len(policy.Config().LogGroups)

	// Add log
	newLog := LogGroup{
		Name:      "New Log",
		Operator:  "NewOp",
		URL:       "https://new.example.com",
		PublicKey: newP256Key(t).Public(),
		Enabled:   true,
	}
	err = policy.AddLog(newLog)
	require.NoError(t, err)
	assert.Len(t, policy.Config().LogGroups, initialCount+1)

	// Add duplicate should fail
	err = policy.AddLog(newLog)
	assert.ErrorIs(t, err, ErrInvalidLogConfig)
	assert.ErrorIs(t, err, ErrDuplicateLog)

	// The same key under another URL is the same log
	sameKey := newLog
	sameKey.URL = "https://alias.example.com"
	err = policy.AddLog(sameKey)
	assert.ErrorIs(t, err, ErrDuplicateLog)

	// A log without a key cannot verify its SCTs
	keyless := LogGroup{Name: "Keyless", URL: "https://keyless.example.com", Enabled: true}
	err = policy.AddLog(keyless)
	assert.ErrorIs(t, err, ErrLogPublicKeyMissing)
	assert.Len(t, policy.Config().LogGroups, initialCount+1)

	// Remove log
	policy.RemoveLog("https://new.example.com")
	assert.Len(t, policy.Config().LogGroups, initialCount)

	// Remove non-existent log (should be no-op)
	policy.RemoveLog("https://nonexistent.example.com")
	assert.Len(t, policy.Config().LogGroups, initialCount)
}

func TestCTPolicy_UpdateConfig(t *testing.T) {
	config := PolicyConfig{
		MinSCTs:      1,
		MinOperators: 1,
		LogGroups:    createTestLogGroups(t),
	}

	policy, err := NewCTPolicy(config, NewMockLogSubmitter())
	require.NoError(t, err)

	t.Run("valid update", func(t *testing.T) {
		newConfig := PolicyConfig{
			MinSCTs:      2,
			MinOperators: 2,
			LogGroups:    createTestLogGroups(t),
		}

		err := policy.UpdateConfig(newConfig)
		require.NoError(t, err)

		cfg := policy.Config()
		assert.Equal(t, 2, cfg.MinSCTs)
		assert.Equal(t, 2, cfg.MinOperators)
	})

	t.Run("invalid update MinSCTs", func(t *testing.T) {
		newConfig := PolicyConfig{
			MinSCTs:      0,
			MinOperators: 1,
			LogGroups:    createTestLogGroups(t),
		}

		err := policy.UpdateConfig(newConfig)
		assert.Error(t, err)
	})

	t.Run("invalid update MinOperators", func(t *testing.T) {
		newConfig := PolicyConfig{
			MinSCTs:      1,
			MinOperators: 0,
			LogGroups:    createTestLogGroups(t),
		}

		err := policy.UpdateConfig(newConfig)
		assert.Error(t, err)
	})

	t.Run("invalid update no logs", func(t *testing.T) {
		newConfig := PolicyConfig{
			MinSCTs:      1,
			MinOperators: 1,
			LogGroups:    nil,
		}

		err := policy.UpdateConfig(newConfig)
		assert.ErrorIs(t, err, ErrNoLogsConfigured)
	})
}

func TestLogGroup_IsTemporallyValid(t *testing.T) {
	now := time.Now()

	t.Run("no end time (always valid)", func(t *testing.T) {
		log := LogGroup{
			StartTime: now.AddDate(-1, 0, 0),
			// No EndTime
		}

		// Any future expiry should be valid
		assert.True(t, log.IsTemporallyValid(now.AddDate(1, 0, 0)))
		assert.True(t, log.IsTemporallyValid(now.AddDate(10, 0, 0)))
	})

	t.Run("with end time", func(t *testing.T) {
		log := LogGroup{
			StartTime: now.AddDate(-1, 0, 0),
			EndTime:   now.AddDate(0, 6, 0), // Ends in 6 months
		}

		// Expiry within window
		assert.True(t, log.IsTemporallyValid(now.AddDate(0, 3, 0)))

		// Expiry at end time
		assert.True(t, log.IsTemporallyValid(now.AddDate(0, 6, 0)))

		// Expiry after end time
		assert.False(t, log.IsTemporallyValid(now.AddDate(1, 0, 0)))
	})

	t.Run("expiry before start time", func(t *testing.T) {
		log := LogGroup{
			StartTime: now,
		}

		// Expiry before start time
		assert.False(t, log.IsTemporallyValid(now.AddDate(0, -1, 0)))
	})
}

func TestLogGroup_IsRFC6962Compliant(t *testing.T) {
	t.Run("RFC6962 compliant", func(t *testing.T) {
		log := LogGroup{IsTiled: false}
		assert.True(t, log.IsRFC6962Compliant())
	})

	t.Run("tiled (not RFC6962)", func(t *testing.T) {
		log := LogGroup{IsTiled: true}
		assert.False(t, log.IsRFC6962Compliant())
	})
}

func TestDefaultPolicyConfig(t *testing.T) {
	config := DefaultPolicyConfig()

	assert.Equal(t, 2, config.MinSCTs)
	assert.Equal(t, 2, config.MinOperators)
	assert.True(t, config.RequireRFC6962Log)
	assert.NotZero(t, config.StaggerDelay)
	assert.NotZero(t, config.SubmissionTimeout)
	assert.NotZero(t, config.MaxParallelSubmissions)
}

func TestCollectSCTs(t *testing.T) {
	google := LogGroup{Name: "google", URL: "https://google.example/", Operator: "Google"}
	cloudflare := LogGroup{Name: "cloudflare", URL: "https://cloudflare.example/", Operator: "Cloudflare"}
	refused := errors.New("log refused the chain")
	feed := func(results ...SCTResult) <-chan SCTResult {
		ch := make(chan SCTResult, len(results))
		for _, result := range results {
			ch <- result
		}
		close(ch)
		return ch
	}

	t.Run("policy met reports the failed log", func(t *testing.T) {
		config := PolicyConfig{MinSCTs: 1, MinOperators: 1}
		submission, err := collectSCTs(feed(
			SCTResult{Log: google, SCT: &SignedCertificateTimestamp{Timestamp: 1}},
			SCTResult{Log: cloudflare, Error: refused},
		), config)
		require.NoError(t, err)
		require.Len(t, submission.SCTs, 1)
		require.Len(t, submission.Failures, 1)
		assert.Equal(t, "cloudflare", submission.Failures[0].LogName)
		assert.ErrorIs(t, submission.Failures[0], refused)
	})

	t.Run("policy unmet joins every failure", func(t *testing.T) {
		config := PolicyConfig{MinSCTs: 2, MinOperators: 1}
		submission, err := collectSCTs(feed(
			SCTResult{Log: google, SCT: &SignedCertificateTimestamp{Timestamp: 1}},
			SCTResult{Log: cloudflare, Error: refused},
		), config)
		var violation *PolicyViolationError
		require.ErrorAs(t, err, &violation)
		require.NotNil(t, submission, "the SCT that did arrive is lost")
		assert.Equal(t, []SignedCertificateTimestamp{{Timestamp: 1}}, submission.SCTs)
		require.Len(t, submission.Failures, 1)
		assert.ErrorIs(t, submission.Failures[0], refused)
		assert.ErrorIs(t, err, refused)
		var submissionErr *CTSubmissionError
		require.ErrorAs(t, err, &submissionErr)
		assert.Equal(t, "cloudflare", submissionErr.LogName)
	})

	t.Run("operators unmet", func(t *testing.T) {
		config := PolicyConfig{MinSCTs: 1, MinOperators: 2}
		_, err := collectSCTs(feed(SCTResult{Log: google, SCT: &SignedCertificateTimestamp{}}), config)
		var violation *PolicyViolationError
		require.ErrorAs(t, err, &violation)
	})

	t.Run("RFC 6962 log required", func(t *testing.T) {
		tiled := google
		tiled.IsTiled = true
		config := PolicyConfig{MinSCTs: 1, MinOperators: 1, RequireRFC6962Log: true}
		_, err := collectSCTs(feed(SCTResult{Log: tiled, SCT: &SignedCertificateTimestamp{}}), config)
		assert.ErrorIs(t, err, ErrNoRFC6962Log)
	})

	t.Run("a result with neither SCT nor error is a failure", func(t *testing.T) {
		config := PolicyConfig{MinSCTs: 1, MinOperators: 1}
		_, err := collectSCTs(feed(SCTResult{Log: google}), config)
		assert.ErrorIs(t, err, ErrInvalidSCT)
	})
}

func TestCountOperators(t *testing.T) {
	t.Run("empty logs", func(t *testing.T) {
		count := countOperators(nil)
		assert.Equal(t, 0, count)

		count = countOperators([]LogGroup{})
		assert.Equal(t, 0, count)
	})

	t.Run("single operator", func(t *testing.T) {
		logs := []LogGroup{
			{Operator: "Google"},
			{Operator: "Google"},
		}
		count := countOperators(logs)
		assert.Equal(t, 1, count)
	})

	t.Run("multiple operators", func(t *testing.T) {
		logs := []LogGroup{
			{Operator: "Google"},
			{Operator: "Cloudflare"},
			{Operator: "DigiCert"},
		}
		count := countOperators(logs)
		assert.Equal(t, 3, count)
	})

	t.Run("mixed duplicates", func(t *testing.T) {
		logs := []LogGroup{
			{Operator: "Google"},
			{Operator: "Cloudflare"},
			{Operator: "Google"},
			{Operator: "DigiCert"},
			{Operator: "Cloudflare"},
		}
		count := countOperators(logs)
		assert.Equal(t, 3, count)
	})
}

// submitterFunc adapts a function to LogSubmitter.
type submitterFunc func(ctx context.Context, log LogGroup) (*SignedCertificateTimestamp, error)

func (f submitterFunc) SubmitPrecert(ctx context.Context, _ []byte, _ [][]byte, log LogGroup) (*SignedCertificateTimestamp, error) {
	return f(ctx, log)
}

// logFailures returns the cause of each log's CTSubmissionError in err, by
// log URL.
func logFailures(t *testing.T, err error) map[string]error {
	t.Helper()
	joined, ok := err.(interface{ Unwrap() []error })
	require.True(t, ok, "error %v does not join the logs' failures", err)
	failures := make(map[string]error)
	for _, cause := range joined.Unwrap() {
		var failure *CTSubmissionError
		if errors.As(cause, &failure) {
			failures[failure.LogURL] = failure.Cause
		}
	}
	return failures
}

func TestNewCTPolicy_NegativeValues(t *testing.T) {
	valid := func(t *testing.T) PolicyConfig {
		return PolicyConfig{MinSCTs: 1, MinOperators: 1, LogGroups: createTestLogGroups(t)}
	}
	tests := []struct {
		name string
		edit func(*PolicyConfig)
		want error
		text string
	}{
		{"max parallel submissions", func(c *PolicyConfig) { c.MaxParallelSubmissions = -1 }, ErrInvalidPolicyConfig, "MaxParallelSubmissions must not be negative"},
		{"submission timeout", func(c *PolicyConfig) { c.SubmissionTimeout = -1 }, ErrInvalidPolicyConfig, "SubmissionTimeout must not be negative"},
		{"stagger delay", func(c *PolicyConfig) { c.StaggerDelay = -1 }, ErrInvalidPolicyConfig, "StaggerDelay must not be negative"},
		{"log max chain length", func(c *PolicyConfig) { c.LogGroups[0].MaxChainLength = -1 }, ErrInvalidLogConfig, "MaxChainLength must not be negative"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			config := valid(t)
			tt.edit(&config)
			_, err := NewCTPolicy(config, NewMockLogSubmitter())
			assert.ErrorIs(t, err, tt.want)
			assert.ErrorContains(t, err, tt.text)

			policy, err := NewCTPolicy(valid(t), NewMockLogSubmitter())
			require.NoError(t, err)
			before := policy.Config()
			assert.ErrorIs(t, policy.UpdateConfig(config), tt.want)
			assert.Equal(t, before, policy.Config(), "a refused update changed the policy")
		})
	}

	t.Run("added log", func(t *testing.T) {
		policy, err := NewCTPolicy(valid(t), NewMockLogSubmitter())
		require.NoError(t, err)
		log := LogGroup{URL: "https://log.example.com", PublicKey: newP256Key(t).Public(), MaxChainLength: -1}
		err = policy.AddLog(log)
		assert.ErrorContains(t, err, "MaxChainLength must not be negative")
		assert.ErrorIs(t, err, ErrInvalidLogConfig)
		assert.Len(t, policy.Config().LogGroups, 4)
	})
}

// TestSubmit_WhileLogsChange submits while the logs and limits change. Each
// submission uses one configuration from start to end; -race reports a read
// of the live one.
func TestSubmit_WhileLogsChange(t *testing.T) {
	config := PolicyConfig{
		MinSCTs:                1,
		MinOperators:           1,
		MaxParallelSubmissions: 4,
		LogGroups:              createTestLogGroups(t),
	}
	policy, err := NewCTPolicy(config, NewMockLogSubmitter())
	require.NoError(t, err)

	const rounds = 200
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		first := config.LogGroups[0]
		for i := range rounds {
			policy.RemoveLog(first.URL)
			assert.NoError(t, policy.AddLog(first))
			update := policy.Config()
			update.MaxParallelSubmissions = 1 + i%4
			assert.NoError(t, policy.UpdateConfig(update))
		}
	}()

	expiry := time.Now().AddDate(0, 3, 0)
	for range rounds {
		submission, err := policy.Submit(context.Background(), []byte("precert"), nil, expiry)
		if !assert.NoError(t, err) {
			break
		}
		assert.Empty(t, submission.Failures)
		logIDs := make(map[[32]byte]struct{})
		for _, sct := range submission.SCTs {
			logIDs[sct.LogID] = struct{}{}
		}
		assert.Len(t, logIDs, len(submission.SCTs), "a log was submitted to twice")
		assert.Contains(t, []int{3, 4}, len(submission.SCTs))
	}
	wg.Wait()
}

// TestSubmit_WhileConfigChanges replaces the whole configuration during each
// submission. The logs of one configuration cannot meet the requirements of
// the other, and each has its own timeout, so a submission that takes its logs
// from one and any of these limits from the other fails.
func TestSubmit_WhileConfigChanges(t *testing.T) {
	logs := createTestLogGroups(t)
	// Three tiled logs, all needed: the RFC 6962 log alone gives one SCT.
	tiled := PolicyConfig{MinSCTs: 3, MinOperators: 3, SubmissionTimeout: time.Hour, LogGroups: logs[:3]}
	for i := range tiled.LogGroups {
		tiled.LogGroups[i].IsTiled = true
	}
	// One RFC 6962 log, required: the tiled logs give no such SCT.
	compliant := PolicyConfig{
		MinSCTs: 1, MinOperators: 1, RequireRFC6962Log: true, SubmissionTimeout: 3 * time.Hour, LogGroups: logs[3:],
	}
	expiry := time.Now().AddDate(0, 3, 0)

	// submit makes one submission and checks it is all of one configuration.
	submit := func(t *testing.T, policy *CTPolicy) bool {
		t.Helper()
		submission, err := policy.Submit(context.Background(), []byte("precert"), nil, expiry)
		return assert.NoError(t, err) && assert.Empty(t, submission.Failures) &&
			assert.Contains(t, []int{1, 3}, len(submission.SCTs))
	}
	answer := func(ctx context.Context, log LogGroup) (*SignedCertificateTimestamp, error) {
		deadline, ok := ctx.Deadline()
		assert.True(t, ok)
		assert.Equal(t, log.IsTiled, time.Until(deadline) <= time.Hour, "another configuration's timeout")
		sct := createTestSCT(1)
		return &sct, nil
	}

	t.Run("while a log answers", func(t *testing.T) {
		var policy *CTPolicy
		policy, err := NewCTPolicy(tiled, submitterFunc(func(ctx context.Context, log LogGroup) (*SignedCertificateTimestamp, error) {
			next := tiled
			if log.IsTiled {
				next = compliant
			}
			assert.NoError(t, policy.UpdateConfig(next))
			return answer(ctx, log)
		}))
		require.NoError(t, err)
		for range 4 {
			if !submit(t, policy) {
				break
			}
		}
	})

	t.Run("at any time", func(t *testing.T) {
		policy, err := NewCTPolicy(tiled, submitterFunc(answer))
		require.NoError(t, err)
		stop := make(chan struct{})
		var wg sync.WaitGroup
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				for _, config := range []PolicyConfig{compliant, tiled} {
					select {
					case <-stop:
						return
					default:
						assert.NoError(t, policy.UpdateConfig(config))
					}
				}
			}
		}()
		for range 200 {
			if !submit(t, policy) {
				break
			}
		}
		close(stop)
		wg.Wait()
	})
}

func TestSubmit_Cancelled(t *testing.T) {
	expiry := time.Now().AddDate(0, 3, 0)
	newPolicy := func(t *testing.T, config PolicyConfig, submitter LogSubmitter) *CTPolicy {
		t.Helper()
		config.MinSCTs, config.MinOperators = 1, 1
		config.LogGroups = createTestLogGroups(t)
		policy, err := NewCTPolicy(config, submitter)
		require.NoError(t, err)
		return policy
	}

	t.Run("before the first submission", func(t *testing.T) {
		submitter := NewMockLogSubmitter()
		policy := newPolicy(t, PolicyConfig{}, submitter)
		ctx, cancel := context.WithCancel(context.Background())
		cancel()

		_, err := policy.Submit(ctx, []byte("precert"), nil, expiry)
		assert.ErrorIs(t, err, context.Canceled)
		failures := logFailures(t, err)
		assert.Len(t, failures, 4)
		for url, cause := range failures {
			assert.ErrorIs(t, cause, context.Canceled, url)
		}
		assert.Empty(t, submitter.GetSubmissions())
	})

	t.Run("while logs wait for a slot", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		policy := newPolicy(t, PolicyConfig{MaxParallelSubmissions: 1},
			submitterFunc(func(ctx context.Context, _ LogGroup) (*SignedCertificateTimestamp, error) {
				cancel()
				<-ctx.Done()
				// A submitter that reports the failure without its cause.
				return nil, errors.New("connection closed")
			}))

		_, err := policy.Submit(ctx, []byte("precert"), nil, expiry)
		failures := logFailures(t, err)
		assert.Len(t, failures, 4)
		for url, cause := range failures {
			assert.ErrorIs(t, cause, context.Canceled, url)
		}
	})

	t.Run("before a log's SCT is accepted", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		policy := newPolicy(t, PolicyConfig{StaggerDelay: time.Hour},
			submitterFunc(func(context.Context, LogGroup) (*SignedCertificateTimestamp, error) {
				cancel()
				sct := createTestSCT(1)
				return &sct, nil
			}))

		submission, err := policy.Submit(ctx, []byte("precert"), nil, expiry)
		assert.ErrorIs(t, err, context.Canceled)
		require.NotNil(t, submission)
		assert.Empty(t, submission.SCTs)
		assert.Len(t, submission.Failures, 4)
		for _, failure := range submission.Failures {
			assert.ErrorIs(t, failure, context.Canceled)
		}
	})

	t.Run("after a log's SCT is accepted", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		want := createTestSCT(1)
		var calls atomic.Int32
		// With one slot, the second log is asked only once the first log's
		// SCT is accepted.
		policy := newPolicy(t, PolicyConfig{MaxParallelSubmissions: 1},
			submitterFunc(func(ctx context.Context, _ LogGroup) (*SignedCertificateTimestamp, error) {
				if calls.Add(1) == 1 {
					return &want, nil
				}
				cancel()
				<-ctx.Done()
				return nil, ctx.Err()
			}))

		submission, err := policy.Submit(ctx, []byte("precert"), nil, expiry)
		require.NoError(t, err)
		assert.Equal(t, []SignedCertificateTimestamp{want}, submission.SCTs)
		assert.Len(t, submission.Failures, 3)
		for _, failure := range submission.Failures {
			assert.ErrorIs(t, failure, context.Canceled)
		}
	})

	t.Run("with a chain over every log's limit", func(t *testing.T) {
		logs := createTestLogGroups(t)
		for i := range logs {
			logs[i].MaxChainLength = 1
		}
		submitter := NewMockLogSubmitter()
		policy, err := NewCTPolicy(PolicyConfig{MinSCTs: 1, MinOperators: 1, LogGroups: logs}, submitter)
		require.NoError(t, err)
		ctx, cancel := context.WithCancel(context.Background())
		cancel()

		submission, err := policy.Submit(ctx, []byte("precert"), [][]byte{[]byte("issuer")}, expiry)
		assert.ErrorIs(t, err, context.Canceled)
		require.NotNil(t, submission)
		assert.Len(t, submission.Failures, 4)
		for _, failure := range submission.Failures {
			assert.ErrorIs(t, failure, context.Canceled)
		}
		assert.Empty(t, submitter.GetSubmissions())
	})
}

// TestSubmit_TooFewOperators covers a policy the eligible logs cannot meet:
// no log is sent the precertificate and each eligible one is a failure.
func TestSubmit_TooFewOperators(t *testing.T) {
	logs := createTestLogGroups(t)
	logs[1].Operator = logs[0].Operator
	// Not eligible, so neither their operators nor a failure count.
	logs[2].Enabled = false
	logs[3].EndTime = time.Now()
	submitter := NewMockLogSubmitter()
	policy, err := NewCTPolicy(PolicyConfig{MinSCTs: 1, MinOperators: 2, LogGroups: logs}, submitter)
	require.NoError(t, err)

	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	expired, cancelExpired := context.WithDeadline(context.Background(), time.Unix(0, 0))
	defer cancelExpired()

	for _, tt := range []struct {
		name string
		ctx  context.Context
		want error
	}{
		{"context open", context.Background(), nil},
		{"context cancelled", cancelled, context.Canceled},
		{"context expired", expired, context.DeadlineExceeded},
	} {
		t.Run(tt.name, func(t *testing.T) {
			submission, err := policy.Submit(tt.ctx, []byte("precert"), nil, time.Now().AddDate(0, 3, 0))
			require.NotNil(t, submission)
			assert.Empty(t, submission.SCTs)
			require.Len(t, submission.Failures, 2)
			assert.Equal(t, logs[0].URL, submission.Failures[0].LogURL)
			assert.Equal(t, logs[1].URL, submission.Failures[1].LogURL)

			var failure *CTSubmissionError
			require.ErrorAs(t, err, &failure)
			failures := logFailures(t, err)
			assert.Len(t, failures, 2)
			assert.Contains(t, failures, logs[0].URL)
			assert.Contains(t, failures, logs[1].URL)
			assert.ErrorContains(t, err, logs[0].Name)
			assert.ErrorContains(t, err, logs[1].Name)

			for _, got := range []error{err, submission.Failures[0], submission.Failures[1]} {
				var violation *PolicyViolationError
				require.ErrorAs(t, got, &violation)
				assert.Equal(t, NewPolicyViolationError("available operators", 1, 2), violation)
				if tt.want != nil {
					assert.ErrorIs(t, got, tt.want)
				}
			}
			assert.Empty(t, submitter.GetSubmissions())
		})
	}
}

func TestSubmit_Limits(t *testing.T) {
	expiry := time.Now().AddDate(0, 3, 0)

	t.Run("parallel submissions", func(t *testing.T) {
		var running, peak atomic.Int32
		policy, err := NewCTPolicy(PolicyConfig{
			MinSCTs:                4,
			MinOperators:           4,
			MaxParallelSubmissions: 2,
			LogGroups:              createTestLogGroups(t),
		}, submitterFunc(func(context.Context, LogGroup) (*SignedCertificateTimestamp, error) {
			now := running.Add(1)
			defer running.Add(-1)
			for seen := peak.Load(); now > seen && !peak.CompareAndSwap(seen, now); seen = peak.Load() {
			}
			time.Sleep(10 * time.Millisecond)
			sct := createTestSCT(1)
			return &sct, nil
		}))
		require.NoError(t, err)

		_, err = policy.Submit(context.Background(), []byte("precert"), nil, expiry)
		require.NoError(t, err)
		assert.LessOrEqual(t, peak.Load(), int32(2))
	})

	t.Run("submission timeout", func(t *testing.T) {
		logs := createTestLogGroups(t)
		policy, err := NewCTPolicy(PolicyConfig{
			MinSCTs:           3,
			MinOperators:      3,
			SubmissionTimeout: 50 * time.Millisecond,
			LogGroups:         logs,
		}, submitterFunc(func(ctx context.Context, log LogGroup) (*SignedCertificateTimestamp, error) {
			if log.URL == logs[0].URL {
				<-ctx.Done()
				return nil, ctx.Err()
			}
			sct := createTestSCT(1)
			return &sct, nil
		}))
		require.NoError(t, err)

		submission, err := policy.Submit(context.Background(), []byte("precert"), nil, expiry)
		require.NoError(t, err)
		assert.Len(t, submission.SCTs, 3)
		require.Len(t, submission.Failures, 1)
		assert.Equal(t, logs[0].URL, submission.Failures[0].LogURL)
		assert.ErrorIs(t, submission.Failures[0], ErrCTSubmissionTimeout)
		assert.ErrorIs(t, submission.Failures[0], context.DeadlineExceeded)
	})

	t.Run("SCT returned after the submission timeout", func(t *testing.T) {
		logs := createTestLogGroups(t)
		policy, err := NewCTPolicy(PolicyConfig{
			MinSCTs:           4,
			MinOperators:      4,
			SubmissionTimeout: 50 * time.Millisecond,
			LogGroups:         logs,
		}, submitterFunc(func(ctx context.Context, log LogGroup) (*SignedCertificateTimestamp, error) {
			if log.URL == logs[0].URL {
				<-ctx.Done()
			}
			sct := createTestSCT(1)
			return &sct, nil
		}))
		require.NoError(t, err)

		submission, err := policy.Submit(context.Background(), []byte("precert"), nil, expiry)
		var violation *PolicyViolationError
		require.ErrorAs(t, err, &violation)
		assert.Equal(t, NewPolicyViolationError("SCTs", 3, 4), violation)
		require.NotNil(t, submission)
		assert.Len(t, submission.SCTs, 3)
		require.Len(t, submission.Failures, 1)
		assert.Equal(t, logs[0].URL, submission.Failures[0].LogURL)
		assert.ErrorIs(t, submission.Failures[0], ErrCTSubmissionTimeout)
		assert.ErrorIs(t, submission.Failures[0], context.DeadlineExceeded)
	})

	t.Run("chain length", func(t *testing.T) {
		logs := createTestLogGroups(t)
		logs[0].MaxChainLength = 2
		logs[1].MaxChainLength = 3
		submitter := NewMockLogSubmitter()
		policy, err := NewCTPolicy(PolicyConfig{MinSCTs: 3, MinOperators: 3, LogGroups: logs}, submitter)
		require.NoError(t, err)

		// The precertificate and two issuers are a chain of three.
		chain := [][]byte{[]byte("intermediate"), []byte("root")}
		submission, err := policy.Submit(context.Background(), []byte("precert"), chain, expiry)
		require.NoError(t, err)
		assert.Len(t, submission.SCTs, 3)
		require.Len(t, submission.Failures, 1)
		assert.Equal(t, logs[0].URL, submission.Failures[0].LogURL)
		assert.ErrorIs(t, submission.Failures[0], ErrCTSubmissionFailed)
		assert.ErrorContains(t, submission.Failures[0], "MaxChainLength of 2")
		for _, sent := range submitter.GetSubmissions() {
			assert.NotEqual(t, logs[0].URL, sent.Log.URL)
		}
	})
}

// lateTimerContext is a context whose deadline has no timer: it reports no
// error, also after its deadline.
type lateTimerContext struct {
	context.Context
	deadline time.Time
}

func (c lateTimerContext) Deadline() (time.Time, bool) { return c.deadline, true }

// TestSubmissionResult_LateTimer covers an SCT returned around a deadline
// while the context does not report that deadline yet: from the deadline on
// the SCT is refused, and the log timed out only when the deadline was its own.
func TestSubmissionResult_LateTimer(t *testing.T) {
	deadline := time.Unix(1_700_000_000, 0)
	late := lateTimerContext{context.Background(), deadline}
	open := lateTimerContext{context.Background(), deadline.Add(time.Hour)}

	for _, tt := range []struct {
		name           string
		ctx, submitCtx context.Context
		returned       time.Time
		refused        bool
		timedOut       bool
	}{
		{"before the submission deadline", open, late, deadline.Add(-1), false, false},
		{"at the submission deadline", open, late, deadline, true, true},
		{"before the caller's deadline", late, late, deadline.Add(-1), false, false},
		{"at the caller's deadline", late, late, deadline, true, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			require.NoError(t, tt.ctx.Err())
			require.NoError(t, tt.submitCtx.Err())
			returned := createTestSCT(1)

			sct, err := submissionResult(tt.ctx, tt.submitCtx, tt.returned, &returned, nil)
			if !tt.refused {
				require.NoError(t, err)
				assert.Same(t, &returned, sct)
				return
			}
			assert.Nil(t, sct)
			require.ErrorIs(t, err, context.DeadlineExceeded)
			assert.Equal(t, tt.timedOut, errors.Is(err, ErrCTSubmissionTimeout), err)
		})
	}
}

// TestSubmit_CallerDeadlineBeforeItsTimer covers a caller whose deadline has
// passed but whose context does not report it yet: Submit refuses every SCT
// and blames no log.
func TestSubmit_CallerDeadlineBeforeItsTimer(t *testing.T) {
	logs := createTestLogGroups(t)
	policy, err := NewCTPolicy(PolicyConfig{MinSCTs: 1, MinOperators: 1, LogGroups: logs}, NewMockLogSubmitter())
	require.NoError(t, err)
	ctx := lateTimerContext{context.Background(), time.Now().Add(-time.Hour)}
	require.NoError(t, ctx.Err())

	submission, err := policy.Submit(ctx, []byte("precert"), nil, time.Now().AddDate(0, 3, 0))
	require.Error(t, err)
	require.NotNil(t, submission)
	assert.Empty(t, submission.SCTs)
	require.Len(t, submission.Failures, len(logs))
	for _, failure := range submission.Failures {
		assert.ErrorIs(t, failure, context.DeadlineExceeded)
		assert.NotErrorIs(t, failure, ErrCTSubmissionTimeout)
	}
}

// TestSubmit_HTTPDeadline covers an HTTP submission that is in flight when a
// deadline ends it: the log timed out only when the deadline was its own.
func TestSubmit_HTTPDeadline(t *testing.T) {
	const deadline = 200 * time.Millisecond
	for _, tt := range []struct {
		name              string
		callerTimeout     time.Duration
		submissionTimeout time.Duration
		timedOut          bool
	}{
		{"caller's deadline", deadline, time.Hour, false},
		{"submission deadline", time.Hour, deadline, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var requests atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
				// The server sees the client leave only once the body is read.
				_, err := io.Copy(io.Discard, r.Body)
				assert.NoError(t, err)
				requests.Add(1)
				<-r.Context().Done()
			}))
			t.Cleanup(server.Close)
			policy, err := NewCTPolicy(PolicyConfig{
				MinSCTs:           1,
				MinOperators:      1,
				SubmissionTimeout: tt.submissionTimeout,
				LogGroups:         enableLogs(t, []LogGroup{{Name: "Log", Operator: "Operator", URL: server.URL}}),
			}, NewHTTPLogSubmitter(nil))
			require.NoError(t, err)
			ctx, cancel := context.WithTimeout(context.Background(), tt.callerTimeout)
			defer cancel()

			submission, err := policy.Submit(ctx, []byte("precert"), nil, time.Now().AddDate(0, 3, 0))
			require.NotNil(t, submission)
			require.Len(t, submission.Failures, 1)
			for _, got := range []error{err, submission.Failures[0]} {
				assert.ErrorIs(t, got, context.DeadlineExceeded)
				assert.Equal(t, tt.timedOut, errors.Is(got, ErrCTSubmissionTimeout), got)
				assert.ErrorContains(t, got, "sending request", "the cause stays readable")
			}
			assert.Equal(t, int32(1), requests.Load(), "the submission was in flight")
		})
	}
}

// TestContextErrAt covers a context's state at a recorded time, which can
// differ from what the context reports when it is asked.
func TestContextErrAt(t *testing.T) {
	later := time.Now().Add(time.Hour)
	past := time.Unix(1_700_000_000, 0)

	open, cancelOpen := context.WithDeadline(context.Background(), later)
	defer cancelOpen()
	expired, cancelExpired := context.WithDeadline(context.Background(), past)
	defer cancelExpired()
	cancelled, cancel := context.WithDeadline(context.Background(), later)
	cancel()
	cancelledNoDeadline, cancel := context.WithCancel(context.Background())
	cancel()
	require.NoError(t, open.Err())
	require.ErrorIs(t, expired.Err(), context.DeadlineExceeded)

	for _, tt := range []struct {
		name string
		ctx  context.Context
		at   time.Time
		want error
	}{
		{"no deadline", context.Background(), later, nil},
		{"open, before its deadline", open, later.Add(-1), nil},
		{"open, at its deadline", open, later, context.DeadlineExceeded},
		{"open, after its deadline", open, later.Add(1), context.DeadlineExceeded},
		{"expired, before its deadline", expired, past.Add(-1), nil},
		{"expired, at its deadline", expired, past, context.DeadlineExceeded},
		{"cancelled, before its deadline", cancelled, later.Add(-1), context.Canceled},
		{"cancelled, after its deadline", cancelled, later.Add(1), context.Canceled},
		{"cancelled, no deadline", cancelledNoDeadline, later, context.Canceled},
	} {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, contextErrAt(tt.ctx, tt.at))
		})
	}
}

// createTestLogGroups returns four enabled logs from different operators.
func createTestLogGroups(t *testing.T) []LogGroup {
	t.Helper()
	now := time.Now()
	return enableLogs(t, []LogGroup{
		{
			Name:      "Google Argon 2025",
			Operator:  "Google",
			URL:       "https://ct.googleapis.com/logs/us1/argon2025",
			StartTime: now.AddDate(-1, 0, 0),
			IsTiled:   false,
		},
		{
			Name:      "Cloudflare Nimbus 2025",
			Operator:  "Cloudflare",
			URL:       "https://ct.cloudflare.com/logs/nimbus2025",
			StartTime: now.AddDate(-1, 0, 0),
			IsTiled:   false,
		},
		{
			Name:      "DigiCert Yeti 2025",
			Operator:  "DigiCert",
			URL:       "https://yeti2025.ct.digicert.com/log",
			StartTime: now.AddDate(-1, 0, 0),
			IsTiled:   false,
		},
		{
			Name:      "Let's Encrypt Oak 2025",
			Operator:  "Let's Encrypt",
			URL:       "https://oak.ct.letsencrypt.org/2025",
			StartTime: now.AddDate(-1, 0, 0),
			IsTiled:   false,
		},
	})
}

// enableLogs gives every log its own P-256 key and enables it, as a
// deployment's per-log configuration does.
func enableLogs(t *testing.T, logs []LogGroup) []LogGroup {
	t.Helper()
	for i := range logs {
		logs[i].PublicKey = newP256Key(t).Public()
		logs[i].Enabled = true
	}
	return logs
}
