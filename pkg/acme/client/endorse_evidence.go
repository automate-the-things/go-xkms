// Copyright (c) 2025 Jeremy Hahn
// SPDX-License-Identifier: Apache-2.0

package client

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"

	endorse01 "github.com/jeremyhahn/go-xkms/pkg/acme/challenges/endorse-01"
)

// EvidenceFunc produces endorse-01 hardware evidence over nonce, the raw
// bytes of the challenge's one-time nonce. It returns the name of the
// evidence format, as the server's registry knows it, and the evidence.
type EvidenceFunc func(ctx context.Context, nonce []byte) (format string, evidence []byte, err error)

// ErrNoEndorseNonce reports an endorse-01 challenge that carries no nonce,
// so no hardware evidence can be bound to it.
var ErrNoEndorseNonce = errors.New("endorse-01 challenge carries no nonce")

// endorseEvidence builds the evidence part of the endorse-01 answer: it reads
// the challenge's nonce from the authorization (golang.org/x/crypto/acme drops
// fields it does not know), asks source for evidence over it, and addresses
// it to key, the EK identifier the order names.
func (c *Client) endorseEvidence(ctx context.Context, authzURL, challengeURL, key string, source EvidenceFunc) (*endorse01.Evidence, error) {
	nonce, err := c.endorseChallengeNonce(ctx, authzURL, challengeURL)
	if err != nil {
		return nil, err
	}
	raw, err := base64.RawURLEncoding.DecodeString(nonce)
	if err != nil {
		return nil, fmt.Errorf("endorse-01 nonce is not base64url: %w", err)
	}
	name, evidence, err := source(ctx, raw)
	if err != nil {
		return nil, fmt.Errorf("endorse-01 evidence: %w", err)
	}
	return &endorse01.Evidence{
		Format:   name,
		Evidence: base64.RawURLEncoding.EncodeToString(evidence),
		Key:      key,
	}, nil
}

// endorseChallengeNonce fetches the authorization at authzURL with a
// POST-as-GET and returns the nonce of the challenge at challengeURL. The
// challenge object the challenge URL answers with does not carry the nonce.
func (c *Client) endorseChallengeNonce(ctx context.Context, authzURL, challengeURL string) (string, error) {
	resp, err := c.postJWS(ctx, authzURL, nil)
	if err != nil {
		return "", fmt.Errorf("endorse-01 authorization: %w", err)
	}
	if resp.status != http.StatusOK {
		problem, _ := ParseACMEErrorFromBytes(resp.body, resp.status)
		return "", fmt.Errorf("endorse-01 authorization: %w", problem)
	}
	body := resp.body
	var authz struct {
		Challenges []struct {
			URL   string `json:"url"`
			Nonce string `json:"nonce"`
		} `json:"challenges"`
	}
	if err := json.Unmarshal(body, &authz); err != nil {
		return "", fmt.Errorf("endorse-01 authorization: %w", err)
	}
	for _, ch := range authz.Challenges {
		if ch.URL == challengeURL {
			if ch.Nonce == "" {
				return "", ErrNoEndorseNonce
			}
			return ch.Nonce, nil
		}
	}
	return "", fmt.Errorf("endorse-01 authorization: challenge %s not listed", challengeURL)
}
