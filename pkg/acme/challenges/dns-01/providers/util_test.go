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

package providers

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	caerrors "github.com/jeremyhahn/go-xkms/pkg/acme/errors"
)

func TestToFQDN(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		expected string
	}{
		{
			name:     "without dot",
			input:    "example.com",
			expected: "example.com.",
		},
		{
			name:     "with dot",
			input:    "example.com.",
			expected: "example.com.",
		},
		{
			name:     "empty string",
			input:    "",
			expected: "",
		},
		{
			name:     "subdomain without dot",
			input:    "sub.example.com",
			expected: "sub.example.com.",
		},
		{
			name:     "subdomain with dot",
			input:    "sub.example.com.",
			expected: "sub.example.com.",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := ToFQDN(tt.input)
			assert.Equal(t, tt.expected, result)
		})
	}
}

func TestUnFQDN(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		expected string
	}{
		{
			name:     "with dot",
			input:    "example.com.",
			expected: "example.com",
		},
		{
			name:     "without dot",
			input:    "example.com",
			expected: "example.com",
		},
		{
			name:     "empty string",
			input:    "",
			expected: "",
		},
		{
			name:     "only dot",
			input:    ".",
			expected: "",
		},
		{
			name:     "subdomain with dot",
			input:    "sub.example.com.",
			expected: "sub.example.com",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := UnFQDN(tt.input)
			assert.Equal(t, tt.expected, result)
		})
	}
}

func TestFindBestMatch(t *testing.T) {
	tests := []struct {
		name        string
		fqdn        string
		zones       []string
		expected    string
		expectError bool
	}{
		{
			name:     "exact match",
			fqdn:     "example.com.",
			zones:    []string{"example.com."},
			expected: "example.com.",
		},
		{
			name:     "subdomain match",
			fqdn:     "_acme-challenge.www.example.com.",
			zones:    []string{"example.com.", "other.com."},
			expected: "example.com.",
		},
		{
			name:     "longest match wins",
			fqdn:     "_acme-challenge.sub.example.com.",
			zones:    []string{"example.com.", "sub.example.com."},
			expected: "sub.example.com.",
		},
		{
			name:     "a name that only ends like a zone is not in it",
			fqdn:     "_acme-challenge.xb.example.com.",
			zones:    []string{"example.com.", "b.example.com."},
			expected: "example.com.",
		},
		{
			name:        "no zone but one the name only ends like",
			fqdn:        "_acme-challenge.notexample.com.",
			zones:       []string{"example.com."},
			expectError: true,
		},
		{
			name:     "names compare without case",
			fqdn:     "_acme-challenge.WWW.Example.com.",
			zones:    []string{"example.com."},
			expected: "example.com.",
		},
		{
			name:        "no match",
			fqdn:        "example.com.",
			zones:       []string{"other.com.", "different.org."},
			expectError: true,
		},
		{
			name:        "empty zones",
			fqdn:        "example.com.",
			zones:       []string{},
			expectError: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result, err := FindBestMatch(tt.fqdn, tt.zones...)
			if tt.expectError {
				require.Error(t, err)
			} else {
				require.NoError(t, err)
				assert.Equal(t, tt.expected, result)
			}
		})
	}
}

func TestWaitFor(t *testing.T) {
	t.Run("immediate success", func(t *testing.T) {
		callCount := 0
		err := WaitFor(time.Second, 10*time.Millisecond, func() (bool, error) {
			callCount++
			return true, nil
		})
		require.NoError(t, err)
		assert.Equal(t, 1, callCount)
	})

	t.Run("eventual success", func(t *testing.T) {
		callCount := 0
		err := WaitFor(time.Second, 10*time.Millisecond, func() (bool, error) {
			callCount++
			return callCount >= 3, nil
		})
		require.NoError(t, err)
		assert.GreaterOrEqual(t, callCount, 3)
	})

	t.Run("timeout", func(t *testing.T) {
		start := time.Now()
		err := WaitFor(100*time.Millisecond, 10*time.Millisecond, func() (bool, error) {
			return false, nil
		})
		elapsed := time.Since(start)
		require.Error(t, err)
		assert.ErrorIs(t, err, ErrPropagationTimeout)
		assert.GreaterOrEqual(t, elapsed, 100*time.Millisecond)
	})

	t.Run("timeout with error", func(t *testing.T) {
		testErr := errors.New("test error")
		err := WaitFor(100*time.Millisecond, 10*time.Millisecond, func() (bool, error) {
			return false, testErr
		})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "test error")
	})
}

func TestClearZoneCache(t *testing.T) {
	// Add something to cache
	zoneCacheMu.Lock()
	zoneCache["test.example.com."] = zoneCacheEntry{
		zone:       "example.com.",
		expiryTime: time.Now().Add(time.Hour),
	}
	zoneCacheMu.Unlock()

	// Verify it's in cache
	zoneCacheMu.RLock()
	_, exists := zoneCache["test.example.com."]
	zoneCacheMu.RUnlock()
	assert.True(t, exists)

	// Clear cache
	ClearZoneCache()

	// Verify it's gone
	zoneCacheMu.RLock()
	_, exists = zoneCache["test.example.com."]
	zoneCacheMu.RUnlock()
	assert.False(t, exists)
}

func TestDefaultNameservers(t *testing.T) {
	assert.NotEmpty(t, DefaultNameservers)
	for _, ns := range DefaultNameservers {
		assert.Contains(t, ns, ":")
	}
}

func TestGetNameserversFromConfig(t *testing.T) {
	t.Run("nonexistent file returns defaults", func(t *testing.T) {
		servers := GetNameserversFromConfig("/nonexistent/resolv.conf")
		assert.Equal(t, DefaultNameservers, servers)
	})

	t.Run("empty path returns defaults", func(t *testing.T) {
		// This will try to read /etc/resolv.conf which may or may not exist
		servers := GetNameserversFromConfig("")
		assert.NotEmpty(t, servers)
	})
}

func TestZoneCacheExpiry(t *testing.T) {
	// Clear cache first
	ClearZoneCache()

	// Add expired entry
	zoneCacheMu.Lock()
	zoneCache["expired.example.com."] = zoneCacheEntry{
		zone:       "example.com.",
		expiryTime: time.Now().Add(-time.Hour), // Expired
	}
	zoneCacheMu.Unlock()

	// Verify entry exists
	zoneCacheMu.RLock()
	entry, exists := zoneCache["expired.example.com."]
	zoneCacheMu.RUnlock()

	assert.True(t, exists)
	assert.True(t, time.Now().After(entry.expiryTime), "Entry should be expired")

	// Clean up
	ClearZoneCache()
}

// TestWaitForCtx_CancelAfterLookupError: a caller that cancels is told so, also
// when a check failed before; only the wait's own timeout is a timeout.
func TestWaitForCtx_CancelAfterLookupError(t *testing.T) {
	lookupErr := errors.New("lookup failed")

	t.Run("cancel", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		err := WaitForCtx(ctx, time.Minute, time.Minute, func() (bool, error) {
			cancel()
			return false, lookupErr
		})
		require.ErrorIs(t, err, context.Canceled)
		require.ErrorIs(t, err, lookupErr)
		assert.NotErrorIs(t, err, caerrors.ChallengeTimeout)
	})

	t.Run("timeout keeps the last lookup error", func(t *testing.T) {
		err := WaitForCtx(context.Background(), 10*time.Millisecond, time.Minute, func() (bool, error) {
			return false, lookupErr
		})
		require.ErrorIs(t, err, caerrors.ChallengeTimeout)
		require.ErrorIs(t, err, lookupErr)
		assert.NotErrorIs(t, err, context.Canceled)
	})
}

// TestFindZoneByFQDN_Climb: names without a SOA record, by NXDOMAIN or by an
// empty answer, are climbed over up to the zone apex, which is then cached.
func TestFindZoneByFQDN_Climb(t *testing.T) {
	ClearZoneCache()
	t.Cleanup(ClearZoneCache)

	server := newTestDNSServer(t)
	defer server.close()
	server.addEmptyAnswer("www.climb.test.", dns.TypeSOA)
	server.addSOARecord("climb.test.")

	const fqdn = "_acme-challenge.www.climb.test."
	zone, err := FindZoneByFQDN(context.Background(), fqdn, []string{server.addr})
	require.NoError(t, err)
	assert.Equal(t, "climb.test.", zone)

	server.setForceRcode(dns.RcodeServerFailure)
	zone, err = FindZoneByFQDN(context.Background(), fqdn, []string{server.addr})
	require.NoError(t, err, "the second lookup is answered by the cache")
	assert.Equal(t, "climb.test.", zone)
}

// TestFindZoneByFQDN_ServFail: a server failure ends the lookup. Climbing over
// it could take a parent for the zone.
func TestFindZoneByFQDN_ServFail(t *testing.T) {
	ClearZoneCache()
	t.Cleanup(ClearZoneCache)

	server := newTestDNSServer(t)
	defer server.close()
	server.setForceRcode(dns.RcodeServerFailure)

	_, err := FindZoneByFQDN(context.Background(), "_acme-challenge.servfail.test.", []string{server.addr})
	require.ErrorIs(t, err, caerrors.DNS)
	assert.Contains(t, err.Error(), "SERVFAIL")
	assert.Contains(t, err.Error(), "_acme-challenge.servfail.test.", "the first name asked ends the lookup")
}

// TestFindZoneByFQDN_ExpiredEntryRequeries: an expired entry is not an answer;
// the zone is looked up again and the entry replaced.
func TestFindZoneByFQDN_ExpiredEntryRequeries(t *testing.T) {
	ClearZoneCache()
	t.Cleanup(ClearZoneCache)

	const fqdn = "_acme-challenge.moved.test."
	zoneCacheMu.Lock()
	zoneCache[fqdn] = zoneCacheEntry{zone: "old.test.", expiryTime: time.Now().Add(-time.Second)}
	zoneCacheMu.Unlock()

	server := newTestDNSServer(t)
	defer server.close()
	server.addSOARecord("moved.test.")

	zone, err := FindZoneByFQDN(context.Background(), fqdn, []string{server.addr})
	require.NoError(t, err)
	assert.Equal(t, "moved.test.", zone)

	zoneCacheMu.RLock()
	entry := zoneCache[fqdn]
	zoneCacheMu.RUnlock()
	assert.Equal(t, "moved.test.", entry.zone)
	assert.True(t, time.Now().Before(entry.expiryTime))
}

// TestDNSQuery_CancelWhileWaiting: a cancel ends a query whose nameserver does
// not answer, at once and with the caller's own reason.
func TestDNSQuery_CancelWhileWaiting(t *testing.T) {
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	defer func() { require.NoError(t, conn.Close()) }()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		// Cancel once the query has arrived, so it is being waited for.
		if _, _, err := conn.ReadFrom(make([]byte, dns.MinMsgSize)); err == nil {
			cancel()
		}
	}()

	start := time.Now()
	_, err = DNSQuery(ctx, "silent.test.", dns.TypeSOA, []string{conn.LocalAddr().String()}, true)
	require.ErrorIs(t, err, context.Canceled)
	require.ErrorIs(t, err, caerrors.DNS)
	assert.Less(t, time.Since(start), DefaultDNSTimeout/2)
}

func TestFindZoneByFQDN_CacheHit(t *testing.T) {
	// Clear cache first
	ClearZoneCache()

	// Add valid cache entry
	zoneCacheMu.Lock()
	zoneCache["_acme-challenge.example.com."] = zoneCacheEntry{
		zone:       "example.com.",
		expiryTime: time.Now().Add(time.Hour),
	}
	zoneCacheMu.Unlock()

	ctx := context.Background()

	// This should hit the cache and return immediately
	zone, err := FindZoneByFQDN(ctx, "_acme-challenge.example.com.", nil)
	require.NoError(t, err)
	assert.Equal(t, "example.com.", zone)

	// Clean up
	ClearZoneCache()
}
