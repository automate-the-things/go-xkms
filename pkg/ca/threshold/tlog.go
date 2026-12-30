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

package threshold

import (
	"context"
	"encoding/hex"
	"fmt"
	"math/big"

	"github.com/jeremyhahn/go-xkms/pkg/ca/tlog"
)

// transparencyLog writes ceremony records to a transparency log.
type transparencyLog struct {
	appender tlog.Appender
}

// NewTransparencyLog returns the CeremonyLog that appends each record as a
// tlog.Ceremony entry through a, and after an issuance ceremony's entry the
// certificate's tlog.CertIssued entry. It refuses a nil appender, and an appender
// whose CA key cannot sign the log's heads fails the append instead of
// skipping it (tlog.Required), so no ceremony completes unlogged.
//
// Log entries are permanent: they count the share holders and do not carry
// the holder names a Record has.
func NewTransparencyLog(a tlog.Appender) (CeremonyLog, error) {
	if a == nil {
		return nil, fmt.Errorf("%w: no transparency log", ErrCeremonyLog)
	}
	return &transparencyLog{appender: tlog.Required(a)}, nil
}

// Append writes rec's ceremony entry and, for an issuance, the certificate's
// cert-issued entry. It fails when either is not written, so a certificate a
// quorum issued is never handed out with one of them missing.
func (l *transparencyLog) Append(ctx context.Context, rec Record) error {
	serial := ""
	if rec.Serial != "" {
		n, ok := new(big.Int).SetString(rec.Serial, 10)
		if !ok {
			return fmt.Errorf("threshold: record of %s: serial %q is not a decimal number", rec.Kind, rec.Serial)
		}
		serial = n.Text(16)
	}
	digest := hex.EncodeToString(rec.Digest)
	if err := tlog.AppendEntry(ctx, l.appender, tlog.Ceremony{
		Ceremony:     string(rec.Kind),
		KeyID:        rec.KeyID,
		Suite:        string(rec.Suite),
		Algorithm:    rec.Algorithm,
		Epoch:        rec.Epoch,
		Threshold:    rec.Threshold,
		Holders:      len(rec.Holders),
		Participants: len(rec.Participants),
		Removed:      len(rec.Removed),
		SHA256:       digest,
		Serial:       serial,
		Time:         rec.Time,
	}); err != nil {
		return err
	}
	if rec.Kind != CeremonyIssue {
		return nil
	}
	return tlog.AppendEntry(ctx, l.appender, tlog.CertIssued{
		SHA256:  digest,
		Serial:  serial,
		Profile: rec.Profile,
		Tenant:  rec.Tenant,
	})
}
