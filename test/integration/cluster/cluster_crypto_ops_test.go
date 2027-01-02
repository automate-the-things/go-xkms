// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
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

//go:build integration

package cluster

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/api/transport/rest"
)

// TestCluster_AsymEncryptDecrypt_AcrossNodes proves asymmetric encryption round
// trips across the cluster: an RSA key is generated on the leader and
// replicated; plaintext is encrypted to its PUBLIC key on a FOLLOWER and
// decrypted with its PRIVATE key on the LEADER (and vice-versa) — confirming
// both halves of the key are consistent cluster-wide.
func TestCluster_AsymEncryptDecrypt_AcrossNodes(t *testing.T) {
	nodes := nodeURLs(t)
	ctx := context.Background()
	waitAllReady(t, ctx, nodes)
	leader := waitLeader(t, ctx, nodes)
	follower := followerURL(t, ctx, nodes, leader)

	keyID := fmt.Sprintf("cluster-asym-%d", time.Now().UnixNano())
	code, body, err := genKey(ctx, leader, rsaEncryptionSpec, keyID)
	if err != nil || (code != http.StatusOK && code != http.StatusCreated) {
		t.Fatalf("gen rsa key on leader: status=%d err=%v body=%s", code, err, body)
	}
	waitKeyReplicated(t, ctx, nodes, keyID)

	plaintext := []byte("cluster asymmetric secret")

	// Encrypt on the follower (public key), decrypt on the leader (private key).
	ct, code, err := encryptAsym(ctx, follower, keyID, plaintext)
	if err != nil || code != http.StatusOK || len(ct) == 0 {
		t.Fatalf("encrypt-asym on follower %s: status=%d err=%v", follower, code, err)
	}
	pt, code, err := decryptData(ctx, leader, keyID, ct)
	if err != nil || code != http.StatusOK {
		t.Fatalf("decrypt on leader %s: status=%d err=%v", leader, code, err)
	}
	if !bytes.Equal(pt, plaintext) {
		t.Fatalf("decrypt on leader returned %q, want %q", pt, plaintext)
	}

	// Symmetric direction: encrypt on the leader, decrypt on the follower.
	ct2, code, err := encryptAsym(ctx, leader, keyID, plaintext)
	if err != nil || code != http.StatusOK || len(ct2) == 0 {
		t.Fatalf("encrypt-asym on leader: status=%d err=%v", code, err)
	}
	pt2, code, err := decryptData(ctx, follower, keyID, ct2)
	if err != nil || code != http.StatusOK {
		t.Fatalf("decrypt on follower %s: status=%d err=%v", follower, code, err)
	}
	if !bytes.Equal(pt2, plaintext) {
		t.Fatalf("decrypt on follower returned %q, want %q", pt2, plaintext)
	}
	t.Logf("asymmetric encrypt/decrypt round-trips both directions across the cluster")
}

// TestCluster_FollowerWriteReachesTheLeader proves a write sent to a follower
// over REST is done on the leader or refused with the leader's API address (the
// follower's store passes an ordinary write on, so either may happen), and that
// the Go client, pointed at the follower, completes the write: the key exists
// on every node.
func TestCluster_FollowerWriteReachesTheLeader(t *testing.T) {
	nodes := nodeURLs(t)
	ctx := context.Background()
	waitAllReady(t, ctx, nodes)
	leader := waitLeader(t, ctx, nodes)
	follower := followerURL(t, ctx, nodes, leader)

	rawID := fmt.Sprintf("cluster-redirect-raw-%d", time.Now().UnixNano())
	code, body, err := genKey(ctx, follower, cryptoKeySpecs[0], rawID)
	if err != nil {
		t.Fatalf("gen key on follower %s: %v", follower, err)
	}
	switch code {
	case http.StatusOK, http.StatusCreated:
		// The follower's store passed the write on: the leader holds the key.
		poll(t, 20*time.Second, 400*time.Millisecond, func() (bool, string) {
			return keyExists(ctx, leader, rawID),
				fmt.Sprintf("key %q written on follower %s is not on leader %s", rawID, follower, leader)
		})
	case http.StatusMisdirectedRequest:
		var refusal struct {
			LeaderAPIAddress string `json:"leader_api_address"`
		}
		if err := json.Unmarshal(body, &refusal); err != nil {
			t.Fatalf("decode the follower's refusal: %v body=%s", err, body)
		}
		if want := strings.TrimPrefix(leader, "https://"); refusal.LeaderAPIAddress != want {
			t.Fatalf("follower named leader API address %q, want %q", refusal.LeaderAPIAddress, want)
		}
	default:
		t.Fatalf("gen key on follower %s: status=%d body=%s", follower, code, body)
	}

	httpTransport, ok := clientFor(follower).Transport.(*http.Transport)
	if !ok {
		t.Fatalf("client for %s has no TLS transport", follower)
	}
	cfg := transport.DefaultConfig()
	cfg.Address = follower
	cfg.TLSEnabled = true
	cfg.TLSConfig = httpTransport.TLSClientConfig.Clone()
	client, err := rest.NewWithConfig(cfg)
	if err != nil {
		t.Fatalf("new REST client: %v", err)
	}
	defer func() { _ = client.Close() }()
	connectCtx, cancelConnect := context.WithTimeout(ctx, requestTimeout)
	defer cancelConnect()
	if err := client.Connect(connectCtx); err != nil {
		t.Fatalf("connect to follower %s: %v", follower, err)
	}

	keyID := fmt.Sprintf("cluster-redirect-%d", time.Now().UnixNano())
	spec := cryptoKeySpecs[0]
	generateCtx, cancelGenerate := context.WithTimeout(ctx, requestTimeout)
	defer cancelGenerate()
	if _, err := client.GenerateKey(generateCtx, &transport.GenerateKeyRequest{
		KeyID: keyID, Backend: backendName, KeyType: spec.purpose, Algorithm: spec.algorithm, Curve: spec.curve,
	}); err != nil {
		t.Fatalf("generate key through follower %s: %v", follower, err)
	}
	waitKeyReplicated(t, ctx, nodes, keyID)
}

// TestCluster_RotateReplication proves a key MUTATION (rotation) replicates: the
// key is rotated on the leader, the NEW public key differs from the original and
// converges on every node, and the rotated key is usable cluster-wide.
func TestCluster_RotateReplication(t *testing.T) {
	nodes := nodeURLs(t)
	ctx := context.Background()
	waitAllReady(t, ctx, nodes)
	leader := waitLeader(t, ctx, nodes)

	keyID := fmt.Sprintf("cluster-rotate-%d", time.Now().UnixNano())
	code, body, err := genKey(ctx, leader, cryptoKeySpecs[0], keyID)
	if err != nil || (code != http.StatusOK && code != http.StatusCreated) {
		t.Fatalf("gen key on leader: status=%d err=%v body=%s", code, err, body)
	}
	waitKeyReplicated(t, ctx, nodes, keyID)

	original, code, err := publicKeyPEM(ctx, leader, keyID)
	if err != nil || code != http.StatusOK || original == "" {
		t.Fatalf("read original public key: status=%d err=%v", code, err)
	}

	// Rotate on the current leader.
	leader = waitLeader(t, ctx, nodes)
	rotated, code, err := rotateKey(ctx, leader, keyID)
	if err != nil || code != http.StatusOK {
		t.Fatalf("rotate on leader %s: status=%d err=%v", leader, code, err)
	}
	if rotated == original {
		t.Fatalf("rotation did not change the public key")
	}

	// The rotated public key must converge on every node.
	for i, u := range nodes {
		nodeIdx := i + 1
		poll(t, 20*time.Second, 400*time.Millisecond, func() (bool, string) {
			p, code, perr := publicKeyPEM(ctx, u, keyID)
			if perr != nil || code != http.StatusOK {
				return false, fmt.Sprintf("node%d public key unavailable", nodeIdx)
			}
			if p == original {
				return false, fmt.Sprintf("node%d still has the pre-rotation key", nodeIdx)
			}
			return p == rotated, fmt.Sprintf("node%d has not converged on the rotated key", nodeIdx)
		})
	}

	// The rotated key still signs+verifies cluster-wide.
	follower := followerURL(t, ctx, nodes, leader)
	signAndVerifyRoundTrip(t, ctx, follower, leader, keyID)
	t.Logf("rotation of %q replicated the new key to all nodes and it remains usable", keyID)
}
