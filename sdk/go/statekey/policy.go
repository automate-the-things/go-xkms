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

package statekey

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/jeremyhahn/go-xkms/sdk/go/cryptoagility"
	"github.com/jeremyhahn/go-xkms/sdk/go/transport"
)

// ErrPolicyUnreadable reports that go-xkms did not say which data key
// algorithms the operator and the caller's tenant allow. Run then gives no
// keys: it never takes a missing policy for one without limits.
var ErrPolicyUnreadable = errors.New("statekey: the algorithm policy for state data keys could not be read")

// The scopes of the two policies that judge a stored name.
const (
	operatorScope = "operator"
	tenantScope   = "tenant"
)

// choose picks the algorithm of the next data key and judges the one stored
// names, when there is one, by the operator's and the caller's tenant's policy
// for the use state-data-key (docs/crypto-agility/engineering.md section 5).
func choose(ctx context.Context, svc KeyService, cfg Config, stored *Metadata) (string, error) {
	allowed, err := allowedDataKeys(ctx, svc)
	if err != nil {
		return "", err
	}
	name, err := cfg.newDataKey(allowed)
	if err != nil {
		return "", err
	}
	if stored != nil && !slices.Contains(allowed, stored.DataKey) {
		if err := permitStored(ctx, svc, stored.DataKey); err != nil {
			return "", err
		}
	}
	return name, nil
}

// allowedDataKeys returns the names go-xkms allows this caller for a new state
// data key. go-xkms has applied both policies to them.
func allowedDataKeys(ctx context.Context, svc KeyService) ([]string, error) {
	resp, err := svc.Algorithms(ctx)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrPolicyUnreadable, err)
	}
	if resp == nil || resp.Allowed == nil {
		return nil, fmt.Errorf("%w: go-xkms names no allowed algorithms for this caller", ErrPolicyUnreadable)
	}
	for _, use := range resp.Allowed.Uses {
		if use.Use == string(cryptoagility.UseStateDataKey) {
			return use.Allowed, nil
		}
	}
	return nil, fmt.Errorf("%w: go-xkms does not know the use %s", ErrPolicyUnreadable, cryptoagility.UseStateDataKey)
}

// newDataKey returns the configured algorithm when allowed has it. With none
// configured it returns the strongest one allowed, which is DefaultDataKey
// unless a policy excludes it.
func (cfg Config) newDataKey(allowed []string) (string, error) {
	if cfg.DataKey != "" {
		if !slices.Contains(allowed, cfg.DataKey) {
			return "", fmt.Errorf("%w: %s %q is outside the policy", cryptoagility.ErrNoAllowedAlgorithm,
				cryptoagility.UseStateDataKey, cfg.DataKey)
		}
		return cfg.DataKey, nil
	}
	for _, name := range dataKeysByStrength {
		if slices.Contains(allowed, name) {
			return name, nil
		}
	}
	return "", fmt.Errorf("%w: %s: the policy allows none of %q", cryptoagility.ErrNoAllowedAlgorithm,
		cryptoagility.UseStateDataKey, dataKeysByStrength)
}

// permitStored judges the name of a stored data key that is not allowed for a
// new one: a name a policy retired still decrypts until its verify-until date.
// Only the policies themselves say so, and reading them takes the permission
// crypto_policy:get.
func permitStored(ctx context.Context, svc KeyService, name string) error {
	operator, err := readPolicy(ctx, svc, operatorScope)
	if err != nil {
		return err
	}
	tenant, err := readPolicy(ctx, svc, tenantScope)
	if err != nil {
		return err
	}
	if err := cryptoagility.PermitVerify(cryptoagility.UseStateDataKey, cryptoagility.Name(name), operator, tenant, time.Now()); err != nil {
		return fmt.Errorf("statekey: the stored data key: %w", err)
	}
	return nil
}

// readPolicy reads what the policy of scope says of state data keys.
func readPolicy(ctx context.Context, svc KeyService, scope string) (*cryptoagility.Policy, error) {
	resp, err := svc.CryptoPolicyGet(ctx, &transport.CryptoPolicyRequest{Scope: scope})
	if err != nil {
		return nil, fmt.Errorf("%w: %s policy: %w", ErrPolicyUnreadable, scope, err)
	}
	if resp == nil || (resp.Policy == nil && resp.Revision != 0) {
		return nil, fmt.Errorf("%w: %s policy: empty response", ErrPolicyUnreadable, scope)
	}
	policy := &cryptoagility.Policy{}
	if resp.Policy == nil {
		return policy, nil
	}
	for _, u := range resp.Policy.Uses {
		if u.Use != string(cryptoagility.UseStateDataKey) {
			continue
		}
		class, err := cryptoagility.ParseClass(u.RequiredClass)
		if err != nil {
			return nil, fmt.Errorf("%w: %s policy: %w", ErrPolicyUnreadable, scope, err)
		}
		up := cryptoagility.UsePolicy{
			Use:           cryptoagility.UseStateDataKey,
			MinStrength:   u.MinStrength,
			MinRSAModulus: u.MinRSAModulus,
			MinHashOutput: u.MinHashOutput,
			RequiredClass: class,
		}
		for _, n := range u.Allowed {
			up.Allowed = append(up.Allowed, cryptoagility.Name(n))
		}
		for _, r := range u.Retired {
			up.Retired = append(up.Retired, cryptoagility.Retirement{Name: cryptoagility.Name(r.Name), VerifyUntil: r.VerifyUntil})
		}
		policy.Uses = append(policy.Uses, up)
	}
	return policy, nil
}
