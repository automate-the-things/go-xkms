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

package client

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"

	"golang.org/x/crypto/acme"

	endorse01 "github.com/jeremyhahn/go-xkms/pkg/acme/challenges/endorse-01"
	"github.com/jeremyhahn/go-xkms/pkg/tpm2"
)

// ErrEKActivationUnsupported is returned by RequestEndorsementKeyCertificate
// when the TPM module cannot answer an EK credential challenge: the CA issues
// no EK certificate without one (#2875).
var ErrEKActivationUnsupported = errors.New("acme-client: the TPM module cannot answer an EK credential challenge")

// EKActivator is the TPM capability endorse-01 needs: proving possession of
// the EK by EK credential activation (#2875). AnswerEKActivation creates a
// transient activation key, calls begin with its marshalled TPMT_PUBLIC,
// answers the TPM2_MakeCredential challenge begin returns with
// TPM2_ActivateCredential under the EK, and returns the recovered secret. The
// activation key is flushed before it returns.
type EKActivator interface {
	AnswerEKActivation(begin func(activationKeyPublic []byte) (*tpm2.CredentialChallenge, error)) ([]byte, error)
}

// AnswerEKActivation implements EKActivator over the go-xkms TPM.
func (a *XKMSTPMAdapter) AnswerEKActivation(begin func(activationKeyPublic []byte) (*tpm2.CredentialChallenge, error)) ([]byte, error) {
	key, err := a.tpm.CreateActivationKey()
	if err != nil {
		return nil, err
	}
	challenge, err := begin(key.PublicBytes())
	if err != nil {
		// The challenge never arrived: release the activation key's
		// handle and run no other TPM command.
		a.tpm.Flush(key.Handle)
		return nil, err
	}
	return a.tpm.AnswerCredentialChallenge(key, challenge)
}

// endorseActivationBegin is the begin step's payload.
type endorseActivationBegin struct {
	ActivationKey string `json:"activationKey"`
}

// endorseActivationComplete is the complete step's payload. The hardware
// evidence, when the device has any, travels in the same object, so evidence
// and key arrive in one request.
type endorseActivationComplete struct {
	ChallengeID string `json:"challengeId"`
	Secret      string `json:"secret"`
	*endorse01.Evidence
}

// endorseActivationAnswer is the begin step's answer: the challenge object
// with the TPM2_MakeCredential challenge.
type endorseActivationAnswer struct {
	Status       string `json:"status"`
	EKActivation struct {
		ChallengeID     string `json:"challengeId"`
		CredentialBlob  string `json:"credentialBlob"`
		EncryptedSecret string `json:"encryptedSecret"`
	} `json:"ekActivation"`
}

// activateEndorsement runs EK credential activation on the endorse-01
// challenge chal: the begin POST carries the activation key, the TPM answers
// the challenge the server returns, and the complete POST (the challenge's
// acceptance) carries the secret. The server validates the challenge only
// when the secret matches. evidence, when not nil, is sent with the secret.
func (c *Client) activateEndorsement(ctx context.Context, activator EKActivator, chal *acme.Challenge, evidence *endorse01.Evidence) error {
	var challengeID string
	secret, err := activator.AnswerEKActivation(func(activationKeyPublic []byte) (*tpm2.CredentialChallenge, error) {
		payload, err := json.Marshal(endorseActivationBegin{
			ActivationKey: base64.RawURLEncoding.EncodeToString(activationKeyPublic),
		})
		if err != nil {
			return nil, err
		}
		resp, err := c.postJWS(ctx, chal.URI, payload)
		if err != nil {
			return nil, fmt.Errorf("begin EK activation: %w", err)
		}
		if resp.status != http.StatusOK {
			problem, _ := ParseACMEErrorFromBytes(resp.body, resp.status)
			return nil, fmt.Errorf("begin EK activation: %w", problem)
		}
		var answer endorseActivationAnswer
		if err := json.Unmarshal(resp.body, &answer); err != nil {
			return nil, fmt.Errorf("begin EK activation: %w", err)
		}
		blob, err := base64.RawURLEncoding.DecodeString(answer.EKActivation.CredentialBlob)
		if err != nil {
			return nil, fmt.Errorf("begin EK activation: credential blob: %w", err)
		}
		encSecret, err := base64.RawURLEncoding.DecodeString(answer.EKActivation.EncryptedSecret)
		if err != nil {
			return nil, fmt.Errorf("begin EK activation: encrypted secret: %w", err)
		}
		if answer.EKActivation.ChallengeID == "" || len(blob) == 0 || len(encSecret) == 0 {
			return nil, errors.New("begin EK activation: the server sent no credential challenge")
		}
		challengeID = answer.EKActivation.ChallengeID
		return &tpm2.CredentialChallenge{CredentialBlob: blob, EncryptedSecret: encSecret}, nil
	})
	if err != nil {
		return err
	}
	payload, err := json.Marshal(endorseActivationComplete{
		ChallengeID: challengeID,
		Secret:      base64.RawURLEncoding.EncodeToString(secret),
		Evidence:    evidence,
	})
	clear(secret)
	if err != nil {
		return err
	}
	answer := *chal
	answer.Payload = payload
	if _, err := c.client.Accept(ctx, &answer); err != nil {
		return fmt.Errorf("complete EK activation: %w", err)
	}
	return nil
}
