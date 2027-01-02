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
	"slices"
	"strings"
	"time"
)

const (
	recordTypeTXT = "TXT"

	// txtAttempts bounds how often a change starts over because another writer
	// created or deleted the record set between the listing and the write.
	txtAttempts = 3
)

// TXTConfig configures NewTXTProvider.
type TXTConfig struct {
	// Name names the DNS service in errors. Empty selects "dns01".
	Name string

	// ZoneFinder finds the zone that holds a record. Nil selects
	// FindZoneByFQDN.
	ZoneFinder ZoneFinder

	// Nameservers are passed to ZoneFinder.
	Nameservers []string

	// TTL is the TTL in seconds of a record set Present creates. Zero or less
	// selects DefaultTTL. A set that exists keeps its own.
	TTL int
}

// txtProvider presents DNS-01 challenge values through a RecordSetProvider.
type txtProvider struct {
	records RecordSetProvider
	config  TXTConfig

	// turn holds one token while a change lists and writes a record set, so
	// that two values at one name do not overwrite each other.
	turn chan struct{}
}

// NewTXTProvider returns the DNS-01 use of a RecordSetProvider.
//
// Present adds its value to the TXT record set at the name and keeps the
// values already there, so a name and its wildcard are validated side by side.
// CleanUp removes that value alone, and the set with its last value.
//
// The changes of one returned Provider run one at a time. The contract has no
// conditional write, so two providers, or two processes, that change the same
// name at the same moment can still lose a value.
//
// The returned Provider implements ProviderTimeout. It answers with the
// Timeout of records when records has that method, and with PropagationTimeout
// and PropagationPoll otherwise.
func NewTXTProvider(records RecordSetProvider, config TXTConfig) Provider {
	if config.Name == "" {
		config.Name = "dns01"
	}
	if config.ZoneFinder == nil {
		config.ZoneFinder = FindZoneByFQDN
	}
	if config.TTL <= 0 {
		config.TTL = DefaultTTL
	}
	return &txtProvider{records: records, config: config, turn: make(chan struct{}, 1)}
}

// Present adds value to the TXT record set at fqdn.
func (p *txtProvider) Present(ctx context.Context, _, fqdn, value string) error {
	return p.change(ctx, fqdn, func(values []string) []string {
		if slices.Contains(values, value) {
			return values
		}
		return append(values, value)
	})
}

// CleanUp removes value from the TXT record set at fqdn.
func (p *txtProvider) CleanUp(ctx context.Context, _, fqdn, value string) error {
	return p.change(ctx, fqdn, func(values []string) []string {
		return slices.DeleteFunc(values, func(v string) bool { return v == value })
	})
}

// Timeout returns the propagation timeout and polling interval.
func (p *txtProvider) Timeout() (timeout, interval time.Duration) {
	if t, ok := p.records.(interface {
		Timeout() (timeout, interval time.Duration)
	}); ok {
		return t.Timeout()
	}
	return PropagationTimeout, PropagationPoll
}

// change applies edit to the values of the TXT record set at fqdn. edit owns
// the slice it is given.
func (p *txtProvider) change(ctx context.Context, fqdn string, edit func([]string) []string) error {
	name := strings.ToLower(ToFQDN(fqdn))
	zone, err := p.config.ZoneFinder(ctx, name, p.config.Nameservers)
	if err == nil && zone == "" {
		err = ErrZoneNotFound
	}
	if err != nil {
		return p.failed("find zone", name, err)
	}
	zone = strings.ToLower(ToFQDN(zone))

	select {
	case p.turn <- struct{}{}:
		defer func() { <-p.turn }()
	case <-ctx.Done():
		return p.failed("wait for another change", name, ctx.Err())
	}

	for range txtAttempts {
		err = p.changeOnce(ctx, zone, name, edit)
		if !errors.Is(err, ErrRecordSetExists) && !errors.Is(err, ErrRecordNotFound) {
			return err
		}
	}
	return err
}

// changeOnce lists the zone and makes the one write edit asks for, if any.
func (p *txtProvider) changeOnce(ctx context.Context, zone, name string, edit func([]string) []string) error {
	sets, err := p.records.ListRecordSets(ctx, zone)
	if err != nil {
		return p.failed("list record sets", name, err)
	}
	set := RecordSet{Name: name, Type: recordTypeTXT, TTL: p.config.TTL}
	at := slices.IndexFunc(sets, func(s RecordSet) bool {
		return s.Type == recordTypeTXT && strings.EqualFold(ToFQDN(s.Name), name)
	})
	if at >= 0 {
		set = sets[at]
	}

	before := len(set.Values)
	set.Values = edit(slices.Clone(set.Values))
	switch {
	case len(set.Values) == before:
		return nil
	case at < 0:
		if err := p.records.CreateRecordSet(ctx, zone, set); err != nil {
			return p.failed("create record set", name, err)
		}
	case len(set.Values) == 0:
		if err := p.records.DeleteRecordSet(ctx, zone, set.Name, set.Type); err != nil {
			return p.failed("delete record set", name, err)
		}
	default:
		if err := p.records.ReplaceRecordSet(ctx, zone, set); err != nil {
			return p.failed("replace record set", name, err)
		}
	}
	return nil
}

// failed wraps err with the service, the operation and the record's name.
func (p *txtProvider) failed(operation, name string, err error) error {
	return NewProviderError(p.config.Name, operation, name, err)
}
