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

package tpm2

import (
	"encoding/binary"
	"sync"
	"time"

	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
)

const (
	// tpmResponseHeaderSize is the size of a TPM 2.0 response header: tag
	// (2), size (4) and response code (4) (TCG TPM 2.0 Part 1, section 18).
	tpmResponseHeaderSize = 10

	// maxCommandResends bounds how often Send resends one command the TPM
	// declined with a retry warning.
	maxCommandResends = 8

	// firstResendDelay is the wait before the first resend; it doubles after
	// each one, so a command waits about a quarter of a second at most.
	firstResendDelay = time.Millisecond
)

// isRetryWarning reports whether rsp carries one of the warnings with which a
// TPM declines to start a command and asks the caller to send it again (TCG
// TPM 2.0 Part 2, section 6.6.3).
func isRetryWarning(rsp []byte) bool {
	if len(rsp) < tpmResponseHeaderSize {
		return false
	}
	switch tpm2.TPMRC(binary.BigEndian.Uint32(rsp[6:tpmResponseHeaderSize])) {
	case tpm2.TPMRCRetry, tpm2.TPMRCYielded, tpm2.TPMRCTesting:
		return true
	default:
		return false
	}
}

// serialTransport sends one TPM command at a time. A TPM transport is a
// command write followed by a response read on one stream (simulator,
// character device, socket); two goroutines sending at once interleave
// those bytes and each reads the other's response.
type serialTransport struct {
	mu   sync.Mutex
	next transport.TPM
}

// serialise wraps t so its commands never overlap. A nil or already
// serialised transport is returned as is.
func serialise(t transport.TPM) transport.TPM {
	if t == nil {
		return nil
	}
	if _, ok := t.(*serialTransport); ok {
		return t
	}
	return &serialTransport{next: t}
}

// Send implements transport.TPM. It resends a command the TPM declined with a
// retry warning: the command was not executed, so sending the same bytes again
// is safe. swtpm answers the first use of an algorithm this way while it
// self-tests it. The Linux driver resends for a TPM device, but a TPM reached
// over a socket has no such layer. A TPM that keeps declining gets its warning
// returned after maxCommandResends; any other response, and a transport error,
// is returned at once.
func (s *serialTransport) Send(input []byte) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	delay := firstResendDelay
	for resends := 0; ; resends++ {
		rsp, err := s.next.Send(input)
		if err != nil || resends == maxCommandResends || !isRetryWarning(rsp) {
			return rsp, err
		}
		time.Sleep(delay)
		delay *= 2
	}
}
