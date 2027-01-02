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

/*
Package metrics records what go-xkms does as Prometheus metrics.

# Overview

The metrics are package variables, such as OperationsTotal and
HTTPRequestsTotal. They are registered with the default Prometheus registry
when the package is loaded, under the namespace "xkms", so the handler of
promhttp serves them without further setup. Code records through the
functions of this package rather than through the variables: the functions
do nothing while the collection is off.

# Operations

RecordOperation counts a finished operation and observes its duration.
RecordError counts a failure by its kind. The operation names are the Op
constants, the results StatusSuccess and StatusError:

	start := time.Now()
	err := sign()
	duration := time.Since(start).Seconds()
	if err != nil {
		metrics.RecordOperation(metrics.OpSign, "software", metrics.StatusError, duration)
		metrics.RecordError(metrics.OpSign, "software", fmt.Sprintf("%T", err))
		return
	}
	metrics.RecordOperation(metrics.OpSign, "software", metrics.StatusSuccess, duration)

The servicer methods of pkg/xkms record this way themselves, so an operation
counts once whichever transport carried it. A caller of those methods records
nothing of its own.

# Requests and connections

HTTPMiddleware, GRPCUnaryServerInterceptor and GRPCStreamServerInterceptor
record the requests of a server they are attached to: the count, the duration
and, while a request runs, the active connections of its protocol. They
record nothing until a server attaches them:

	handler := metrics.HTTPMiddleware(http.NewServeMux())
	server := grpc.NewServer(
		grpc.UnaryInterceptor(metrics.GRPCUnaryServerInterceptor()),
		grpc.StreamInterceptor(metrics.GRPCStreamServerInterceptor()),
	)

A listener that has neither counts its connections with a ConnectionTracker:

	tracker := metrics.NewConnectionTracker(metrics.ProtocolUnix)
	defer tracker.Close()

A tracker takes back only what it added, so the active connections stay right
when the collection is switched while a connection is open.

# Backends and resources

SetBackendHealth, SetKeysTotal and SetCertsTotal publish the state of a
backend. IncrementKeysTotal, DecrementKeysTotal, IncrementCertsTotal and
DecrementCertsTotal move a count between two such reports.
StartResourceCollector publishes the goroutines and the memory of the process
at an interval, until Stop is called or its context ends:

	metrics.SetBackendHealth("software", true)
	metrics.SetKeysTotal("software", 42)

	collector := metrics.StartResourceCollector(context.Background(), 15*time.Second)
	defer collector.Stop()

# Switching the collection

The collection is on when the package is loaded. Disable switches it off for
the whole process, Enable switches it on again and IsEnabled reports which.
Values recorded before Disable stay in the registry.

# Labels

Every distinct label value is a time series of its own. A label therefore
carries a value from a small fixed set: an operation, a backend, a result, the
type name of an error. A key ID, a common name, a tenant or the text of an
error never goes into a label.
*/
package metrics
