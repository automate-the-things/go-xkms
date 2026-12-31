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

package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"testing"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	client "github.com/jeremyhahn/go-xkms/sdk/go"
)

const (
	tlogTestDigest     = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
	tlogTestCheckpoint = "go-xkms/external/acme\n7\nAAAA\n\n\u2014 go-xkms/external/acme c2ln\n"
)

var (
	errTransparencyLogStore = errors.New("transparency log unavailable")
	tlogTestHash            = bytes.Repeat([]byte{0xab}, 32)
	tlogTestHashText        = base64.StdEncoding.EncodeToString(tlogTestHash)
)

// mockTransparencyLogClient records the last transparency log request.
type mockTransparencyLogClient struct {
	mockBackendsClient

	fail bool
	log  string
	req  any
}

// answer records req and returns the name of the log to answer with.
func (m *mockTransparencyLogClient) answer(req any, log string) (string, error) {
	m.req = req
	if m.fail {
		return "", errTransparencyLogStore
	}
	if m.log != "" {
		return m.log, nil
	}
	return log, nil
}

func (m *mockTransparencyLogClient) TransparencyLogAppend(_ context.Context, req *client.TransparencyLogAppendRequest) (*client.TransparencyLogAppendResponse, error) {
	log, err := m.answer(req, "manifest")
	if err != nil {
		return nil, err
	}
	return &client.TransparencyLogAppendResponse{Log: log, Index: 6}, nil
}

func (m *mockTransparencyLogClient) TransparencyLogHead(_ context.Context, req *client.TransparencyLogHeadRequest) (*client.TransparencyLogHeadResponse, error) {
	log, err := m.answer(req, req.Log)
	if err != nil {
		return nil, err
	}
	return &client.TransparencyLogHeadResponse{Log: log, Size: 7, Root: tlogTestHash, Checkpoint: []byte(tlogTestCheckpoint)}, nil
}

func (m *mockTransparencyLogClient) TransparencyLogInclusionProof(_ context.Context, req *client.TransparencyLogInclusionProofRequest) (*client.TransparencyLogInclusionProofResponse, error) {
	log, err := m.answer(req, req.Log)
	if err != nil {
		return nil, err
	}
	return &client.TransparencyLogInclusionProofResponse{Log: log, Index: req.Index, Size: req.Size, Hashes: [][]byte{tlogTestHash}}, nil
}

func (m *mockTransparencyLogClient) TransparencyLogConsistencyProof(_ context.Context, req *client.TransparencyLogConsistencyProofRequest) (*client.TransparencyLogConsistencyProofResponse, error) {
	log, err := m.answer(req, req.Log)
	if err != nil {
		return nil, err
	}
	resp := &client.TransparencyLogConsistencyProofResponse{Log: log, Size1: req.Size1, Size2: req.Size2}
	if req.Size1 != req.Size2 {
		resp.Hashes = [][]byte{tlogTestHash}
	}
	return resp, nil
}

// transparencyLogVerb is one verb with a complete set of flags, the request
// they make, the text it prints and the error that wraps its failure.
type transparencyLogVerb struct {
	cmd      *cobra.Command
	flags    map[string]string
	required []string
	want     any
	text     []string
	failure  error
}

func transparencyLogVerbs() map[string]transparencyLogVerb {
	return map[string]transparencyLogVerb{
		"append": {
			cmd: transparencyLogAppendCmd,
			flags: map[string]string{
				"kind": "manifest-head-revoked", "sha256": tlogTestDigest, "reason": "superseded",
				"log": "manifest", "tenant": "acme",
			},
			required: []string{"kind", "sha256"},
			want: &client.TransparencyLogAppendRequest{
				TenantID: "acme", Log: "manifest", Kind: "manifest-head-revoked", SHA256: tlogTestDigest, Reason: "superseded",
			},
			text:    []string{"log manifest", "index 6"},
			failure: ErrTransparencyLogAppendFailed,
		},
		"head": {
			cmd:      transparencyLogHeadCmd,
			flags:    map[string]string{"log": "external", "tenant": "acme"},
			required: []string{"log"},
			want:     &client.TransparencyLogHeadRequest{TenantID: "acme", Log: "external"},
			text:     []string{"Size: 7", tlogTestHashText, tlogTestCheckpoint},
			failure:  ErrTransparencyLogHeadFailed,
		},
		"inclusion-proof": {
			cmd:      transparencyLogInclusionProofCmd,
			flags:    map[string]string{"log": "external", "index": "0", "size": "7", "tenant": "acme"},
			required: []string{"log", "index", "size"},
			want:     &client.TransparencyLogInclusionProofRequest{TenantID: "acme", Log: "external", Index: 0, Size: 7},
			text:     []string{"entry 0 in the tree of size 7", tlogTestHashText},
			failure:  ErrTransparencyLogInclusionProofFailed,
		},
		"consistency-proof": {
			cmd:      transparencyLogConsistencyProofCmd,
			flags:    map[string]string{"log": "external", "size1": "4", "size2": "7", "tenant": "acme"},
			required: []string{"log", "size1", "size2"},
			want:     &client.TransparencyLogConsistencyProofRequest{TenantID: "acme", Log: "external", Size1: 4, Size2: 7},
			text:     []string{"sizes 4 and 7", tlogTestHashText},
			failure:  ErrTransparencyLogConsistencyProofFailed,
		},
	}
}

// TestTransparencyLogCmd_EveryVerb runs each verb: the request carries every
// flag, the text and the JSON output carry the answer, a missing required
// flag is refused before any call, and a service error is reported.
func TestTransparencyLogCmd_EveryVerb(t *testing.T) {
	require.True(t, hasSubcommand(rootCmd, transparencyLogCmd), "transparency-log is on the root command")
	verbs := transparencyLogVerbs()
	require.Len(t, transparencyLogCmd.Commands(), len(verbs))
	for name, verb := range verbs {
		t.Run(name, func(t *testing.T) {
			require.True(t, hasSubcommand(transparencyLogCmd, verb.cmd))
			assert.Equal(t, name, verb.cmd.Name())

			mock := &mockTransparencyLogClient{}
			out, stderr, code := runEndorsementCmd(t, mock, verb.cmd, "text", nil, verb.flags)
			require.Equal(t, -1, code, stderr)
			assert.Equal(t, verb.want, mock.req)
			for _, want := range verb.text {
				assert.Contains(t, out, want)
			}

			mock = &mockTransparencyLogClient{}
			out, stderr, code = runEndorsementCmd(t, mock, verb.cmd, "json", nil, verb.flags)
			require.Equal(t, -1, code, stderr)
			var got struct {
				Log string `json:"log"`
			}
			require.NoError(t, json.Unmarshal([]byte(out), &got))
			assert.Equal(t, verb.flags["log"], got.Log)

			for _, missing := range verb.required {
				mock = &mockTransparencyLogClient{}
				flags := map[string]string{}
				for k, v := range verb.flags {
					if k != missing {
						flags[k] = v
					}
				}
				_, stderr, code = runEndorsementCmd(t, mock, verb.cmd, "text", nil, flags)
				assert.NotEqual(t, -1, code, missing)
				assert.Contains(t, stderr, ErrTransparencyLogFlagRequired.Error()+": --"+missing)
				assert.Nil(t, mock.req, "no call without --%s", missing)
			}

			mock = &mockTransparencyLogClient{fail: true}
			_, stderr, code = runEndorsementCmd(t, mock, verb.cmd, "text", nil, verb.flags)
			assert.NotEqual(t, -1, code)
			assert.Contains(t, stderr, verb.failure.Error())
			assert.Contains(t, stderr, errTransparencyLogStore.Error())

			mock = &mockTransparencyLogClient{log: "x\x1b[2J\a"}
			out, _, code = runEndorsementCmd(t, mock, verb.cmd, "text", nil, verb.flags)
			assert.Equal(t, -1, code)
			assert.NotContains(t, out, "\x1b", "no raw escape byte reaches the terminal")
			assert.NotContains(t, out, "\a", "no raw bell byte reaches the terminal")
		})
	}
}

// TestTransparencyLogCmd_ExternalEntry sends the event and names no log: the
// server selects it by the kind.
func TestTransparencyLogCmd_ExternalEntry(t *testing.T) {
	mock := &mockTransparencyLogClient{log: "external"}
	out, stderr, code := runEndorsementCmd(t, mock, transparencyLogAppendCmd, "text", nil,
		map[string]string{"kind": "external", "event": "deployment", "sha256": tlogTestDigest})
	require.Equal(t, -1, code, stderr)
	assert.Equal(t, &client.TransparencyLogAppendRequest{Kind: "external", Event: "deployment", SHA256: tlogTestDigest}, mock.req)
	assert.Contains(t, out, "log external at index 6")
}

// TestTransparencyLogCmd_EmptyProof names an empty proof as such.
func TestTransparencyLogCmd_EmptyProof(t *testing.T) {
	out, stderr, code := runEndorsementCmd(t, &mockTransparencyLogClient{}, transparencyLogConsistencyProofCmd, "text", nil,
		map[string]string{"log": "external", "size1": "7", "size2": "7"})
	require.Equal(t, -1, code, stderr)
	assert.Contains(t, out, "(empty)")
}
