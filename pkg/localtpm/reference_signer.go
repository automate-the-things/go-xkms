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

package localtpm

import (
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path/filepath"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/refvalue"
)

// ReferenceSignerFile is the file in a local data directory that names the
// trusted reference-value signer: PEM "PUBLIC KEY" blocks pin the signer,
// PEM "CERTIFICATE" blocks are the roots a signer's x5chain must reach.
const ReferenceSignerFile = "tpm-reference-signer.pem"

// ErrReferenceSignerInvalid is returned when the reference signer file
// holds no usable public key or certificate.
var ErrReferenceSignerInvalid = errors.New("localtpm: invalid reference signer file")

// ErrReferenceSignerUnsafe is returned when the reference signer file is not
// a regular file, or, on Unix, is writable by its group or others or owned
// by a user other than the one reading it: whoever can write it can install
// a signer whose CoRIMs approve PCR values.
var ErrReferenceSignerUnsafe = errors.New("localtpm: reference signer file is not owned by this user or is writable by others")

// LoadReferenceSigner reads ReferenceSignerFile from dataDir. A missing file
// configures no signer (nil, nil): signed branch updates stay refused with
// tpmpolicy.ErrNoReferenceSigner. A file that another user owns or may
// write is refused with ErrReferenceSignerUnsafe before it is parsed, and a
// file that names no usable key or certificate with ErrReferenceSignerInvalid.
//
// The file is opened without blocking (see openSignerFile), so a FIFO in its
// place is refused as not a regular file instead of hanging the caller.
func LoadReferenceSigner(dataDir string) (*refvalue.VerifyOptions, error) {
	f, err := openSignerFile(filepath.Join(dataDir, ReferenceSignerFile))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("localtpm: read reference signer: %w", err)
	}
	defer func() { _ = f.Close() }() // read-only: a close error changes nothing
	info, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("localtpm: read reference signer: %w", err)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: not a regular file", ErrReferenceSignerUnsafe)
	}
	if err := checkSignerFileOwner(info); err != nil {
		return nil, err
	}
	data, err := io.ReadAll(f)
	if err != nil {
		return nil, fmt.Errorf("localtpm: read reference signer: %w", err)
	}
	opts := &refvalue.VerifyOptions{}
	found := false
	for rest := data; ; {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		switch block.Type {
		case "PUBLIC KEY":
			if opts.PublicKey != nil {
				return nil, fmt.Errorf("%w: more than one PUBLIC KEY block", ErrReferenceSignerInvalid)
			}
			pub, perr := x509.ParsePKIXPublicKey(block.Bytes)
			if perr != nil {
				return nil, fmt.Errorf("%w: %v", ErrReferenceSignerInvalid, perr)
			}
			opts.PublicKey = pub
		case "CERTIFICATE":
			cert, perr := x509.ParseCertificate(block.Bytes)
			if perr != nil {
				return nil, fmt.Errorf("%w: %v", ErrReferenceSignerInvalid, perr)
			}
			if opts.Roots == nil {
				opts.Roots = x509.NewCertPool()
			}
			opts.Roots.AddCert(cert)
		default:
			return nil, fmt.Errorf("%w: unexpected PEM block %q", ErrReferenceSignerInvalid, block.Type)
		}
		found = true
	}
	if !found {
		return nil, fmt.Errorf("%w: no PUBLIC KEY or CERTIFICATE block", ErrReferenceSignerInvalid)
	}
	if opts.PublicKey != nil && opts.Roots != nil {
		// refvalue.VerifySigned takes exactly one trust source, so a mixed
		// bundle would load and then refuse every CoRIM.
		return nil, fmt.Errorf("%w: both a PUBLIC KEY and CERTIFICATE blocks; name one trust source", ErrReferenceSignerInvalid)
	}
	return opts, nil
}
