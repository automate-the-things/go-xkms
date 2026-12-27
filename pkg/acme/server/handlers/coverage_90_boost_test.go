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
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestEventLogValidationHook_NonTCGEnrollmentSkips(t *testing.T) {
	policy := &EventLogPolicy{
		RequiredEvents: []string{"EV_SEPARATOR"},
	}

	hook := NewEventLogValidationHook(policy)

	// Test with non-TCG enrollment (should skip)
	ctx := &PreIssuanceHookContext{
		IsTCGCSR: false,
		TCGData:  nil,
	}

	err := hook(ctx)
	assert.NoError(t, err)
}

func TestEventLogValidationHook_EmptyEventLogNoRequirements(t *testing.T) {
	policy := &EventLogPolicy{
		RequiredEvents: []string{}, // No required events
	}

	hook := NewEventLogValidationHook(policy)

	ctx := &PreIssuanceHookContext{
		IsTCGCSR: true,
		TCGData: &TCGEnrollmentData{
			EventLog: nil, // Empty event log
		},
	}

	err := hook(ctx)
	assert.NoError(t, err)
}

func TestEventLogValidationHook_RequiredEventsWithEmptyLogError(t *testing.T) {
	policy := &EventLogPolicy{
		RequiredEvents: []string{"EV_SEPARATOR"},
	}

	hook := NewEventLogValidationHook(policy)

	ctx := &PreIssuanceHookContext{
		IsTCGCSR: true,
		TCGData: &TCGEnrollmentData{
			EventLog: nil, // Empty event log
		},
	}

	err := hook(ctx)
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "event log required but not provided")
}

func TestEventLogValidationHook_MaxEventCountZeroAllowsAny(t *testing.T) {
	policy := &EventLogPolicy{
		MaxEventCount: 2,
	}

	hook := NewEventLogValidationHook(policy)

	ctx := &PreIssuanceHookContext{
		IsTCGCSR: true,
		TCGData: &TCGEnrollmentData{
			EventLog: []byte{}, // Empty but valid
		},
	}

	err := hook(ctx)
	assert.NoError(t, err) // Empty log has 0 events, which is <= 2
}

func TestIntToStr_AllCases(t *testing.T) {
	tests := []struct {
		input int
		want  string
	}{
		{0, "0"},
		{1, "1"},
		{-1, "-1"},
		{123, "123"},
		{-456, "-456"},
	}

	for _, tt := range tests {
		t.Run(fmt.Sprintf("input_%d", tt.input), func(t *testing.T) {
			got := intToStr(tt.input)
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestUint32ToHex_AllCases(t *testing.T) {
	tests := []struct {
		input uint32
		want  string
	}{
		{0, "00000000"},
		{1, "00000001"},
		{255, "000000FF"},
		{0xDEADBEEF, "DEADBEEF"},
	}

	for _, tt := range tests {
		t.Run(fmt.Sprintf("input_%d", tt.input), func(t *testing.T) {
			got := uint32ToHex(tt.input)
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestBytesToHex_AllCases(t *testing.T) {
	tests := []struct {
		name  string
		input []byte
		want  string
	}{
		{"empty", []byte{}, ""},
		{"single byte", []byte{0xab}, "ab"},
		{"multiple bytes", []byte{0xde, 0xad, 0xbe, 0xef}, "deadbeef"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := bytesToHex(tt.input)
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestBytesToBigInt_AllCases(t *testing.T) {
	tests := []struct {
		name  string
		input []byte
		want  int64
	}{
		{"zero", []byte{0}, 0},
		{"one", []byte{1}, 1},
		{"256", []byte{1, 0}, 256},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := bytesToBigInt(tt.input)
			assert.Equal(t, tt.want, got.Int64())
		})
	}
}

func TestPCRMismatchError_ErrorWithCustomMessage(t *testing.T) {
	err := &PCRMismatchError{
		PCRIndex:      5,
		ExpectedValue: []byte{0x01},
		ActualValue:   []byte{0x02},
		Message:       "custom message",
	}

	assert.Equal(t, "custom message", err.Error())
}

func TestPCRMismatchError_ErrorWithDefaultMessage(t *testing.T) {
	err := &PCRMismatchError{
		PCRIndex:      5,
		ExpectedValue: []byte{0x01},
		ActualValue:   []byte{0x02},
	}

	errorMsg := err.Error()
	assert.Contains(t, errorMsg, "PCR[5]")
	assert.Contains(t, errorMsg, "mismatch")
}
