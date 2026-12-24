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

package appraisal

import (
	"errors"
	"testing"
)

// TestCheckIMALogAcknowledged_RequiresAJudgedOutcome checks that a client
// accepts a verdict on a supplied list only when the server judged the list,
// and a verified verdict only when that judgement is a pass (#3395).
func TestCheckIMALogAcknowledged_RequiresAJudgedOutcome(t *testing.T) {
	withList := &AppraiseQuoteRequest{IMALog: []byte{}}
	imaCheck := func(verified bool, outcome AppraisalOutcome) *AttestationResult {
		return &AttestationResult{Verified: verified, Checks: []AppraisalCheck{
			{Name: AppraisalCheckQuote, Outcome: AppraisalPass},
			{Name: AppraisalCheckIMALog, Outcome: outcome},
		}}
	}
	cases := []struct {
		name   string
		req    *AppraiseQuoteRequest
		result *AttestationResult
		want   error
	}{
		{"no list, nil result", &AppraiseQuoteRequest{}, nil, nil},
		{"no list, no check", &AppraiseQuoteRequest{}, &AttestationResult{Verified: true}, nil},
		{"list, nil result", withList, nil, ErrIMALogIgnored},
		{"list, no check", withList, &AttestationResult{Verified: true}, ErrIMALogIgnored},
		{"verified pass", withList, imaCheck(true, AppraisalPass), nil},
		{"verified absent", withList, imaCheck(true, AppraisalAbsent), ErrIMALogVerdictContradicted},
		{"verified forged", withList, imaCheck(true, AppraisalForged), ErrIMALogVerdictContradicted},
		{"unverified absent", withList, imaCheck(false, AppraisalAbsent), nil},
		{"unverified forged", withList, imaCheck(false, AppraisalForged), nil},
		{"skipped", withList, imaCheck(false, AppraisalSkipped), ErrIMALogIgnored},
		{"unknown outcome", withList, imaCheck(true, AppraisalOutcome("later")), ErrIMALogIgnored},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := CheckIMALogAcknowledged(tc.req, tc.result); !errors.Is(err, tc.want) || (tc.want == nil && err != nil) {
				t.Fatalf("CheckIMALogAcknowledged = %v, want %v", err, tc.want)
			}
		})
	}
}
