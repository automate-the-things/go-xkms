// Copyright (c) 2026 Jeremy Hahn
// Copyright (c) 2026 Automate The Things, LLC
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

package image

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/signing/dsse"
)

// TestSignImage_ArtifactManifest proves a package, an OCI artifact manifest,
// is signed and verified by the calls an image is, whether the registry
// serves the referrers API or only cosign's ".att" tag, and that its
// attestation is refused for any other manifest.
func TestSignImage_ArtifactManifest(t *testing.T) {
	const repository = "plugins/demo"
	for name, config := range map[string]registryConfig{
		"referrers":       {referrers: true},
		"attestation tag": {},
	} {
		t.Run(name, func(t *testing.T) {
			f := newSignerFixture(t, config)
			ref, digest := f.registry.seedArtifact(t, repository, "v1")
			stored, ok := f.registry.manifest(repository, digest)
			require.True(t, ok)
			var manifest Manifest
			require.NoError(t, json.Unmarshal(stored.body, &manifest))
			require.Equal(t, testArtifactType, manifest.ArtifactType)
			f.registry.pullBlob(t, repository, manifest.Config)
			require.Len(t, manifest.Layers, 1)
			requireTarGzip(t, f.registry.pullBlob(t, repository, manifest.Layers[0]),
				testArtifactFile, artifactContent(repository, "v1"))

			verifier := f.verifier(t, VerifierConfig[purpose]{})
			_, err := verifier.VerifyImage(t.Context(), ref)
			require.ErrorIs(t, err, ErrNoAttestation, "an unsigned package is refused")

			key := newECDSAKey(t)
			result, err := f.signer(t, key, nil).SignImage(t.Context(), ref, nil)
			require.NoError(t, err)
			assert.Equal(t, digest, result.Digest)
			assert.Equal(t, config.referrers, result.Push.ReferrerIndexed)
			if config.referrers {
				require.True(t, f.registry.removeManifest(repository, result.Push.AttestationTag),
					"the signer publishes the attestation tag beside the referrer")
			}

			verified, err := verifier.VerifyImage(t.Context(), ref)
			require.NoError(t, err)
			assert.Equal(t, digest, verified.Digest)
			assert.True(t, key.PublicKey.Equal(verified.Certificate.PublicKey))
			assert.Equal(t, []dsse.Subject{{
				Name:   f.registry.host() + "/" + repository,
				Digest: map[string]string{"sha256": strings.TrimPrefix(digest, "sha256:")},
			}}, verified.Statement.Subject, "the subject is the artifact's manifest")

			_, err = verifier.VerifyImage(t.Context(), f.ref)
			assert.ErrorIs(t, err, ErrNoAttestation, "the package's signature does not cover the image beside it")

			otherRef, other := f.registry.seedArtifact(t, repository, "v2")
			require.NotEqual(t, digest, other)
			f.registry.serveAttestationsFor(t, repository, digest, other)
			_, err = verifier.VerifyImage(t.Context(), otherRef)
			assert.ErrorIs(t, err, ErrSubjectMismatch, "the package's attestation does not cover another manifest")
		})
	}
}
