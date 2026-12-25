// Copyright (c) 2025-2026 Jeremy Hahn
// Copyright (c) 2025-2026 Automate The Things, LLC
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

package dnssec

import "time"

// The hard limits of one lookup (docs/plans/3595.md, "Limits"). Each is a
// compiled-in constant: no setting raises one. A lookup that reaches one
// stops and is indeterminate, with the limit named.
const (
	// maxLookupTime bounds the wall-clock time of one lookup.
	maxLookupTime = 10 * time.Second
	// queryTimeout bounds one query to one server address.
	queryTimeout = 2 * time.Second
	// maxQueries bounds the queries one lookup sends, in all, the queries
	// that resolve a server's own name included.
	maxQueries = 64
	// maxDelegations bounds the zone cuts one walk follows below its
	// starting servers, the cuts found inside one server's answers
	// included.
	maxDelegations = 16
	// maxRedirections bounds the CNAME records one lookup follows, in all,
	// those followed to resolve a server's own name included.
	maxRedirections = 8
	// maxServersPerZone bounds the name servers tried for one zone.
	maxServersPerZone = 6
	// maxAddrsPerServer bounds the addresses tried for one name server.
	maxAddrsPerServer = 4
	// maxServerDepth bounds the nesting of resolving a server's own name
	// when a referral carries no address for it.
	maxServerDepth = 2
	// udpSize is the EDNS0 UDP payload size the resolver offers.
	udpSize = 1232
)

// The limit names a limitError carries.
const (
	limitTime         = "time"
	limitQueries      = "queries"
	limitDelegations  = "delegations"
	limitRedirections = "redirections"
	limitServerDepth  = "server name depth"
)
