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

package xkms

import "github.com/jeremyhahn/go-xkms/pkg/acme/challenges/dns-01/providers"

// DNS record sets. A DNS provider lists, creates, replaces and deletes the
// record sets of a zone through this contract, whatever their type; the ACME
// DNS-01 record is one use of it.

// DNSRecordSet is every record of one type at one name of a zone.
type DNSRecordSet = providers.RecordSet

// DNSRecordSetProvider lists and changes the record sets of a DNS service's
// zones.
type DNSRecordSetProvider = providers.RecordSetProvider

// ErrDNSRecordSetExists is returned when a record set to create is already in
// the zone.
var ErrDNSRecordSetExists = providers.ErrRecordSetExists
