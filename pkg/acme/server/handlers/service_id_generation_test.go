//go:build codec_json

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

package handlers

import (
	"errors"
	"testing"

	caerrors "github.com/jeremyhahn/go-xkms/pkg/acme/errors"
	"github.com/stretchr/testify/assert"
)

type errorReaderCov struct{}

func (e *errorReaderCov) Read(p []byte) (n int, err error) {
	return 0, caerrors.InternalServerError("mock read error")
}

// shortReader is a mock io.Reader that returns fewer bytes than requested
type shortReader struct{}

func (s *shortReader) Read(p []byte) (n int, err error) {
	// Return only 4 bytes when more are requested
	if len(p) > 4 {
		copy(p[:4], []byte{1, 2, 3, 4})
		return 4, nil
	}
	return len(p), nil
}

// TestGenerateIDWithReader_Error tests generateIDWithReader with a failing reader
func TestGenerateIDWithReader_Error(t *testing.T) {
	reader := &errorReaderCov{}
	id, err := generateIDWithReader(reader)

	assert.Error(t, err)
	assert.Equal(t, uint64(0), id)
	assert.Contains(t, err.Error(), "mock read error")
}

// TestGenerateIDWithReader_ShortRead tests generateIDWithReader with a reader that returns fewer bytes
func TestGenerateIDWithReader_ShortRead(t *testing.T) {
	reader := &shortReader{}
	id, err := generateIDWithReader(reader)

	assert.Error(t, err)
	assert.Equal(t, uint64(0), id)
	assert.ErrorIs(t, err, ErrFailedToGenerateID)
}

// TestGenerateTokenWithReader_Error tests generateTokenWithReader with a failing reader
func TestGenerateTokenWithReader_Error(t *testing.T) {
	reader := &errorReaderCov{}
	token, err := generateTokenWithReader(reader)

	assert.Error(t, err)
	assert.Empty(t, token)
	assert.Contains(t, err.Error(), "mock read error")
}

// TestGenerateTokenWithReader_ShortRead tests generateTokenWithReader with a reader that returns fewer bytes
func TestGenerateTokenWithReader_ShortRead(t *testing.T) {
	reader := &shortReader{}
	token, err := generateTokenWithReader(reader)

	assert.Error(t, err)
	assert.Empty(t, token)
	assert.ErrorIs(t, err, ErrFailedToGenerateToken)
}

// TestGenerateID_SuccessCov tests normal ID generation
func TestGenerateID_SuccessCov(t *testing.T) {
	id, err := GenerateID()

	assert.NoError(t, err)
	assert.NotEqual(t, uint64(0), id)
}

// TestGenerateToken_SuccessCov tests normal token generation
func TestGenerateToken_SuccessCov(t *testing.T) {
	token, err := GenerateToken()

	assert.NoError(t, err)
	assert.NotEmpty(t, token)
}

// failingReaderCovPush always returns an error
type failingReaderCovPush struct{}

func (f *failingReaderCovPush) Read(_ []byte) (int, error) {
	return 0, errors.New("read failed")
}

// shortReaderCovPush reads less than requested
type shortReaderCovPush struct{}

func (s *shortReaderCovPush) Read(p []byte) (int, error) {
	if len(p) > 5 {
		return 5, nil // Only read 5 bytes
	}
	return len(p), nil
}

func TestCoveragePush_GenerateIDWithReader_Error(t *testing.T) {
	id, err := generateIDWithReader(&failingReaderCovPush{})
	assert.Error(t, err)
	assert.Zero(t, id)
}

func TestCoveragePush_GenerateIDWithReader_ShortRead(t *testing.T) {
	id, err := generateIDWithReader(&shortReaderCovPush{})
	assert.Error(t, err)
	assert.ErrorIs(t, err, ErrFailedToGenerateID)
	assert.Zero(t, id)
}

func TestCoveragePush_GenerateTokenWithReader_Error(t *testing.T) {
	token, err := generateTokenWithReader(&failingReaderCovPush{})
	assert.Error(t, err)
	assert.Empty(t, token)
}

func TestCoveragePush_GenerateTokenWithReader_ShortRead(t *testing.T) {
	token, err := generateTokenWithReader(&shortReaderCovPush{})
	assert.Error(t, err)
	assert.ErrorIs(t, err, ErrFailedToGenerateToken)
	assert.Empty(t, token)
}
