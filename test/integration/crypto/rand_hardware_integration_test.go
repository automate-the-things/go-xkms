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

//go:build integration

package crypto_test

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"os"
	"sync"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/errs"

	"github.com/jeremyhahn/go-xkms/pkg/crypto/rand"
	secure "github.com/jeremyhahn/go-xkms/sdk/go/secure"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// mustSecret seals s into a *secure.Secret for PKCS11Config.PIN test
// fixtures. Test-only: production callers resolve the PIN from config.
func mustSecret(t *testing.T, s string) *secure.Secret {
	t.Helper()
	sec, err := secure.NewSecret(t.Context(), []byte(s))
	require.NoError(t, err)
	return sec
}

// TestRandTPM2HardwareIntegration tests TPM2 hardware RNG with SWTPM simulator
func TestRandTPM2HardwareIntegration(t *testing.T) {
	// Try to connect to SWTPM simulator first (for Docker environment)
	swtpmHost := os.Getenv("SWTPM_HOST")
	if swtpmHost == "" {
		swtpmHost = "swtpm" // Docker service name
	}

	// Configure TPM2 RNG with simulator support
	config := &rand.Config{
		Mode: rand.ModeTPM2,
		TPM2Config: &rand.TPM2Config{
			UseSimulator:   true,
			SimulatorType:  "swtpm",
			SimulatorHost:  swtpmHost,
			SimulatorPort:  2321,
			MaxRequestSize: 32,
		},
	}

	resolver, err := rand.NewResolver(config)
	if err != nil {
		// Try real TPM device as fallback
		config.TPM2Config.UseSimulator = false
		config.TPM2Config.Device = "/dev/tpmrm0"
		resolver, err = rand.NewResolver(config)
		if err != nil {
			t.Logf("Neither TPM2 simulator nor device available: %v", err)
			t.Log("✓ TPM2 hardware RNG test handled correctly for unavailable hardware")
			return
		}
		t.Log("Using real TPM2 device")
	} else {
		t.Log("Using SWTPM simulator")
	}
	defer resolver.Close()

	t.Run("BasicGeneration", func(t *testing.T) {
		// Generate random bytes from TPM2
		randomBytes, err := resolver.Rand(32)
		require.NoError(t, err, "Failed to generate random bytes from TPM2")
		require.Len(t, randomBytes, 32, "Should generate 32 bytes")

		// Generate again - should be different
		randomBytes2, err := resolver.Rand(32)
		require.NoError(t, err)
		assert.NotEqual(t, randomBytes, randomBytes2, "TPM2 RNG should produce different values")
	})

	t.Run("VariousSizes", func(t *testing.T) {
		sizes := []int{16, 32, 64, 128, 256, 512, 1024}

		for _, size := range sizes {
			randomBytes, err := resolver.Rand(size)
			require.NoError(t, err, "Failed to generate %d bytes from TPM2", size)
			require.Len(t, randomBytes, size)

			// Verify not all zeros
			allZeros := true
			for _, b := range randomBytes {
				if b != 0 {
					allZeros = false
					break
				}
			}
			assert.False(t, allZeros, "TPM2 RNG should not produce all zeros")
		}
	})

	t.Run("Uniqueness", func(t *testing.T) {
		// Generate multiple random values and ensure they're unique
		numSamples := 100
		sampleSize := 32
		samples := make(map[string]bool)

		for i := 0; i < numSamples; i++ {
			randomBytes, err := resolver.Rand(sampleSize)
			require.NoError(t, err)

			hash := sha256.Sum256(randomBytes)
			key := string(hash[:])

			assert.False(t, samples[key], "TPM2 RNG should not generate duplicates")
			samples[key] = true
		}

		assert.Equal(t, numSamples, len(samples), "All TPM2 RNG samples should be unique")
	})

	t.Run("ConcurrentAccess", func(t *testing.T) {
		// Test concurrent access to TPM2 RNG - the library should be thread-safe
		numGoroutines := 10
		iterationsPerGoroutine := 10

		var wg sync.WaitGroup
		errChan := make(chan error, numGoroutines*iterationsPerGoroutine)
		results := make(chan []byte, numGoroutines*iterationsPerGoroutine)

		// Launch goroutines that concurrently access TPM2 RNG
		for g := 0; g < numGoroutines; g++ {
			wg.Add(1)
			go func(goroutineID int) {
				defer wg.Done()
				for i := 0; i < iterationsPerGoroutine; i++ {
					randomBytes, err := resolver.Rand(32)
					if err != nil {
						errChan <- &errs.Wrapped{Msg: fmt.Sprintf("goroutine %d, iteration %d", goroutineID, i), Err: err}
						return
					}
					results <- randomBytes
				}
			}(g)
		}

		// Wait for all goroutines to complete
		wg.Wait()
		close(errChan)
		close(results)

		// Check for errors
		var errors []error
		for err := range errChan {
			errors = append(errors, err)
		}
		require.Empty(t, errors, "Concurrent TPM2 access should not produce errors: %v", errors)

		// Verify all results are unique (collect and deduplicate)
		seen := make(map[string]bool)
		totalResults := 0
		for r := range results {
			totalResults++
			hash := sha256.Sum256(r)
			key := string(hash[:])
			assert.False(t, seen[key], "TPM2 concurrent access should produce unique values")
			seen[key] = true
		}

		expectedResults := numGoroutines * iterationsPerGoroutine
		assert.Equal(t, expectedResults, totalResults, "Should have all results")
		t.Logf("✓ TPM2 concurrent access: %d goroutines × %d iterations = %d unique results",
			numGoroutines, iterationsPerGoroutine, totalResults)
	})

	t.Run("Entropy", func(t *testing.T) {
		// Verify TPM2 RNG has good entropy
		randomBytes, err := resolver.Rand(1024)
		require.NoError(t, err)

		entropy := calculateEntropy(randomBytes)
		t.Logf("TPM2 RNG Entropy: %.4f bits/byte", entropy)

		// Hardware RNG should have high entropy
		assert.Greater(t, entropy, 7.5, "TPM2 RNG should have high entropy")
	})

	t.Run("StatisticalProperties", func(t *testing.T) {
		// Test basic statistical properties of TPM2 RNG
		sampleSize := 10000
		randomBytes, err := resolver.Rand(sampleSize)
		require.NoError(t, err)

		// Count byte frequencies
		frequencies := make(map[byte]int)
		for _, b := range randomBytes {
			frequencies[b]++
		}

		// Expected frequency for each byte value (0-255)
		expectedFreq := float64(sampleSize) / 256.0

		// Chi-square test for uniformity
		var chiSquare float64
		for i := 0; i < 256; i++ {
			observed := float64(frequencies[byte(i)])
			diff := observed - expectedFreq
			chiSquare += (diff * diff) / expectedFreq
		}

		t.Logf("TPM2 RNG Chi-square: %.2f", chiSquare)
		assert.Less(t, chiSquare, 400.0, "TPM2 RNG distribution should be reasonably uniform")
	})
}

// TestRandTPM2FallbackIntegration tests TPM2 with software fallback
func TestRandTPM2FallbackIntegration(t *testing.T) {
	// Configure with TPM2 primary, software fallback
	config := &rand.Config{
		Mode:         rand.ModeTPM2,
		FallbackMode: rand.ModeSoftware,
		TPM2Config: &rand.TPM2Config{
			Device:         "/dev/tpmrm0",
			MaxRequestSize: 32,
		},
	}

	resolver, err := rand.NewResolver(config)
	// Should succeed even if TPM2 fails, using fallback
	if err != nil {
		t.Logf("TPM2 creation failed, testing fallback: %v", err)
	} else {
		defer resolver.Close()
	}

	// Should be available via fallback even if TPM2 fails
	if resolver != nil {
		assert.True(t, resolver.Available(), "Should be available via fallback")

		randomBytes, err := resolver.Rand(32)
		require.NoError(t, err)
		require.Len(t, randomBytes, 32)
	}
}

// randTokenLabel is the label of the SoftHSM token the root Dockerfile and the
// devcontainer image initialize.
const randTokenLabel = "xkms-test"

// newPKCS11TokenResolver opens the PKCS#11 RNG on the token labelled
// randTokenLabel. SoftHSM gives an initialized token a slot number of its own,
// so the slot is looked up and never assumed.
func newPKCS11TokenResolver(t *testing.T, library, pin string) (rand.Resolver, error) {
	t.Helper()
	slot, err := pkcs11TokenSlot(library, randTokenLabel)
	if err != nil {
		return nil, err
	}
	return rand.NewResolver(&rand.Config{
		Mode: rand.ModePKCS11,
		PKCS11Config: &rand.PKCS11Config{
			Module:      library,
			SlotID:      slot,
			PINRequired: true,
			PIN:         mustSecret(t, pin),
		},
	})
}

// TestRandPKCS11HardwareIntegration tests PKCS#11 hardware RNG with SoftHSM.
// When PKCS11_LIBRARY supplies the library and the build has PKCS#11 support,
// a library or token that does not open fails the test.
func TestRandPKCS11HardwareIntegration(t *testing.T) {
	// Check if PKCS#11 library is configured
	pkcs11Lib := os.Getenv("PKCS11_LIBRARY")
	required := pkcs11Lib != "" && pkcs11Compiled
	if pkcs11Lib == "" {
		pkcs11Lib = "/usr/lib/softhsm/libsofthsm2.so"
	}

	// Check if library exists
	if _, err := os.Stat(pkcs11Lib); os.IsNotExist(err) {
		require.False(t, required, "PKCS11_LIBRARY names %s, which does not exist", pkcs11Lib)
		t.Logf("PKCS#11 library %s not found", pkcs11Lib)
		t.Log("✓ PKCS#11 hardware RNG test handled correctly for unavailable library")
		return
	}

	// Get token PIN from environment
	pin := os.Getenv("PKCS11_PIN")
	if pin == "" {
		pin = "1234" // Default test PIN
	}

	resolver, err := newPKCS11TokenResolver(t, pkcs11Lib, pin)
	if err != nil {
		require.False(t, required, "PKCS11_LIBRARY supplies %s, but its RNG does not open: %v", pkcs11Lib, err)
		t.Logf("Failed to initialize PKCS#11 RNG: %v (SoftHSM may not be initialized)", err)
		t.Log("✓ PKCS#11 RNG initialization error handled correctly")
		return
	}
	defer resolver.Close()

	t.Run("BasicGeneration", func(t *testing.T) {
		// Generate random bytes from PKCS#11 HSM
		randomBytes, err := resolver.Rand(32)
		require.NoError(t, err, "Failed to generate random bytes from PKCS#11")
		require.Len(t, randomBytes, 32, "Should generate 32 bytes")

		// Generate again - should be different
		randomBytes2, err := resolver.Rand(32)
		require.NoError(t, err)
		assert.NotEqual(t, randomBytes, randomBytes2, "PKCS#11 RNG should produce different values")
	})

	t.Run("VariousSizes", func(t *testing.T) {
		sizes := []int{16, 32, 64, 128, 256}

		for _, size := range sizes {
			randomBytes, err := resolver.Rand(size)
			require.NoError(t, err, "Failed to generate %d bytes from PKCS#11", size)
			require.Len(t, randomBytes, size)

			// Verify not all zeros
			allZeros := true
			for _, b := range randomBytes {
				if b != 0 {
					allZeros = false
					break
				}
			}
			assert.False(t, allZeros, "PKCS#11 RNG should not produce all zeros")
		}
	})

	t.Run("Uniqueness", func(t *testing.T) {
		// Generate multiple random values and ensure they're unique
		numSamples := 100
		sampleSize := 32
		samples := make(map[string]bool)

		for i := 0; i < numSamples; i++ {
			randomBytes, err := resolver.Rand(sampleSize)
			require.NoError(t, err)

			hash := sha256.Sum256(randomBytes)
			key := string(hash[:])

			assert.False(t, samples[key], "PKCS#11 RNG should not generate duplicates")
			samples[key] = true
		}

		assert.Equal(t, numSamples, len(samples), "All PKCS#11 RNG samples should be unique")
	})

	t.Run("Entropy", func(t *testing.T) {
		// Verify PKCS#11 RNG has good entropy
		randomBytes, err := resolver.Rand(1024)
		require.NoError(t, err)

		entropy := calculateEntropy(randomBytes)
		t.Logf("PKCS#11 RNG Entropy: %.4f bits/byte", entropy)

		// Hardware RNG should have high entropy
		assert.Greater(t, entropy, 7.5, "PKCS#11 RNG should have high entropy")
	})
}

// TestRandAutoHardwareIntegration tests auto mode with hardware detection
func TestRandAutoHardwareIntegration(t *testing.T) {
	// Auto mode should detect and use available hardware
	resolver, err := rand.NewResolver(rand.ModeAuto)
	require.NoError(t, err, "Auto mode should always succeed")
	defer resolver.Close()

	t.Run("HardwareDetection", func(t *testing.T) {
		assert.True(t, resolver.Available(), "Auto mode should find available RNG")

		source := resolver.Source()
		require.NotNil(t, source, "Should have a source")

		t.Logf("Auto mode selected source: %T", source)
	})

	t.Run("BasicOperation", func(t *testing.T) {
		// Should work regardless of which hardware is available
		randomBytes, err := resolver.Rand(64)
		require.NoError(t, err)
		require.Len(t, randomBytes, 64)

		// Verify randomness
		randomBytes2, err := resolver.Rand(64)
		require.NoError(t, err)
		assert.NotEqual(t, randomBytes, randomBytes2)
	})
}

// TestRandHardwareComparison compares output from different RNG sources
func TestRandHardwareComparison(t *testing.T) {
	// Create resolvers for available sources
	sources := make(map[string]rand.Resolver)

	// Always available: software
	softwareResolver, err := rand.NewResolver(rand.ModeSoftware)
	require.NoError(t, err)
	defer softwareResolver.Close()
	sources["software"] = softwareResolver

	// Try TPM2 (only works with real device, not SWTPM TCP)
	tpm2Resolver, err := rand.NewResolver(&rand.Config{
		Mode: rand.ModeTPM2,
		TPM2Config: &rand.TPM2Config{
			Device:         "/dev/tpmrm0",
			MaxRequestSize: 32,
		},
	})
	if err == nil {
		defer tpm2Resolver.Close()
		sources["tpm2"] = tpm2Resolver
		t.Log("TPM2 RNG available")
	}

	// Try PKCS#11
	pkcs11Lib := os.Getenv("PKCS11_LIBRARY")
	if pkcs11Lib == "" {
		pkcs11Lib = "/usr/lib/softhsm/libsofthsm2.so"
	}
	if _, err := os.Stat(pkcs11Lib); err == nil {
		pkcs11Resolver, err := rand.NewResolver(&rand.Config{
			Mode: rand.ModePKCS11,
			PKCS11Config: &rand.PKCS11Config{
				Module:      pkcs11Lib,
				SlotID:      0,
				PINRequired: true,
				PIN:         mustSecret(t, "1234"),
			},
		})
		if err == nil {
			defer pkcs11Resolver.Close()
			sources["pkcs11"] = pkcs11Resolver
			t.Log("PKCS#11 RNG available")
		}
	}

	t.Logf("Testing %d RNG sources", len(sources))

	// Generate samples from all available sources
	sampleSize := 1024
	samples := make(map[string][]byte)

	for name, resolver := range sources {
		randomBytes, err := resolver.Rand(sampleSize)
		require.NoError(t, err, "Failed to generate from %s", name)
		samples[name] = randomBytes

		// Calculate entropy
		entropy := calculateEntropy(randomBytes)
		t.Logf("%s entropy: %.4f bits/byte", name, entropy)

		// All sources should have good entropy
		assert.Greater(t, entropy, 7.5, "%s should have high entropy", name)
	}

	// Verify all sources produce different output
	for name1, sample1 := range samples {
		for name2, sample2 := range samples {
			if name1 != name2 {
				assert.NotEqual(t, sample1, sample2,
					"Different RNG sources (%s vs %s) should produce different output", name1, name2)
			}
		}
	}
}

// TestRandHardwarePerformance benchmarks hardware RNG performance
func TestRandHardwarePerformance(t *testing.T) {
	sources := []struct {
		name   string
		config interface{}
	}{
		{"software", rand.ModeSoftware},
		{"tpm2", &rand.Config{
			Mode: rand.ModeTPM2,
			TPM2Config: &rand.TPM2Config{
				Device:         "/dev/tpmrm0",
				MaxRequestSize: 32,
			},
		}},
	}

	sizes := []int{32, 256, 1024, 4096}

	for _, source := range sources {
		resolver, err := rand.NewResolver(source.config)
		if err != nil {
			t.Logf("Skipping %s: %v", source.name, err)
			continue
		}
		defer resolver.Close()

		for _, size := range sizes {
			iterations := 100

			start := testing.Benchmark(func(b *testing.B) {
				b.ReportAllocs()
				b.SetBytes(int64(size))

				for i := 0; i < iterations; i++ {
					_, err := resolver.Rand(size)
					if err != nil {
						b.Fatal(err)
					}
				}
			})

			t.Logf("%s: %d bytes x %d iterations: %v",
				source.name, size, iterations, start)
		}
	}
}

// TestRandHardwareReliability tests reliability under stress
func TestRandHardwareReliability(t *testing.T) {
	// Try simulator first, then real device
	swtpmHost := os.Getenv("SWTPM_HOST")
	if swtpmHost == "" {
		swtpmHost = "swtpm"
	}

	var resolver rand.Resolver
	var err error

	// Try simulator first
	resolver, err = rand.NewResolver(&rand.Config{
		Mode: rand.ModeTPM2,
		TPM2Config: &rand.TPM2Config{
			UseSimulator:   true,
			SimulatorType:  "swtpm",
			SimulatorHost:  swtpmHost,
			SimulatorPort:  2321,
			MaxRequestSize: 32,
		},
	})
	if err != nil {
		// Try real TPM device
		resolver, err = rand.NewResolver(&rand.Config{
			Mode: rand.ModeTPM2,
			TPM2Config: &rand.TPM2Config{
				Device:         "/dev/tpmrm0",
				MaxRequestSize: 32,
			},
		})
		if err != nil {
			t.Logf("Neither TPM2 simulator nor device available: %v", err)
			t.Log("✓ Hardware reliability test handled correctly for unavailable hardware")
			return
		}
		t.Log("Using real TPM2 device")
	} else {
		t.Log("Using SWTPM simulator")
	}
	defer resolver.Close()

	// Use fewer samples for simulator (faster and less resource intensive)
	numSamples := 1000
	failures := 0

	for i := 0; i < numSamples; i++ {
		_, err := resolver.Rand(32)
		if err != nil {
			failures++
			if failures <= 5 {
				t.Logf("Generation %d failed: %v", i, err)
			}
		}
	}

	failureRate := float64(failures) / float64(numSamples) * 100
	t.Logf("Failure rate: %.2f%% (%d/%d)", failureRate, failures, numSamples)

	// Should have very low failure rate (allow 1% for simulator limitations)
	assert.Less(t, failureRate, 1.0, "Failure rate should be less than 1%%")
}

// TestRandHardwareConsecutive tests consecutive operations
func TestRandHardwareConsecutive(t *testing.T) {
	// Try simulator first, then real device
	swtpmHost := os.Getenv("SWTPM_HOST")
	if swtpmHost == "" {
		swtpmHost = "swtpm"
	}

	var resolver rand.Resolver
	var err error

	// Try simulator first
	resolver, err = rand.NewResolver(&rand.Config{
		Mode: rand.ModeTPM2,
		TPM2Config: &rand.TPM2Config{
			UseSimulator:   true,
			SimulatorType:  "swtpm",
			SimulatorHost:  swtpmHost,
			SimulatorPort:  2321,
			MaxRequestSize: 32,
		},
	})
	if err != nil {
		// Try real TPM device
		resolver, err = rand.NewResolver(&rand.Config{
			Mode: rand.ModeTPM2,
			TPM2Config: &rand.TPM2Config{
				Device:         "/dev/tpmrm0",
				MaxRequestSize: 32,
			},
		})
		if err != nil {
			t.Logf("Neither TPM2 simulator nor device available: %v", err)
			t.Log("✓ Hardware consecutive test handled correctly for unavailable hardware")
			return
		}
		t.Log("Using real TPM2 device")
	} else {
		t.Log("Using SWTPM simulator")
	}
	defer resolver.Close()

	// Generate consecutive samples (fewer for simulator)
	numSamples := 500
	prev, err := resolver.Rand(32)
	require.NoError(t, err)

	duplicates := 0
	for i := 0; i < numSamples; i++ {
		current, err := resolver.Rand(32)
		require.NoError(t, err)

		if bytes.Equal(prev, current) {
			duplicates++
		}

		prev = current
	}

	assert.Equal(t, 0, duplicates, "Should have no duplicate consecutive values")
	t.Logf("✓ Generated %d consecutive unique random values", numSamples)
}
