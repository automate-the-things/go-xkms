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

package mcptool

import (
	"context"
	"net/http"
	"testing"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestCall_ResultTypeDecidesWhetherTheCallFinished drives Call over HTTP
// against a server that answers tools/call with each result type. Only a
// finished call is a success: a result that asks for more input, and one of a
// type this client does not know, are errors and leave the caller's result
// untouched. A result without a type is a finished call, as servers of
// earlier protocol versions send it.
func TestCall_ResultTypeDecidesWhetherTheCallFinished(t *testing.T) {
	withType := func(resultType string) map[string]any {
		result := toolTextResult(`{"ok":true}`)
		result["resultType"] = resultType
		return result
	}
	for _, tc := range []struct {
		name    string
		result  map[string]any
		refused string
	}{
		{
			name: "input_required without content is refused",
			result: map[string]any{
				"resultType":   string(mcp.ResultTypeInputRequired),
				"requestState": "opaque",
			},
			refused: string(mcp.ResultTypeInputRequired),
		},
		{
			name:    "input_required with content is refused",
			result:  withType(string(mcp.ResultTypeInputRequired)),
			refused: string(mcp.ResultTypeInputRequired),
		},
		{
			name:    "an unknown type is refused",
			result:  withType("deferred"),
			refused: "deferred",
		},
		{
			name:   "a complete result succeeds",
			result: withType(string(mcp.ResultTypeComplete)),
		},
		{
			name:   "a result without a type succeeds",
			result: toolTextResult(`{"ok":true}`),
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server, records := negotiationServer(t, func(rec negotiationRecord, w http.ResponseWriter) {
				switch rec.method {
				case string(mcp.MethodServerDiscover):
					writeRPCResult(t, w, rec.id, map[string]any{
						"supportedVersions": []string{mcp.LATEST_PROTOCOL_VERSION},
						"capabilities":      map[string]any{},
					})
				case string(mcp.MethodToolsCall):
					writeRPCResult(t, w, rec.id, tc.result)
				default:
					writeRPCError(t, w, http.StatusOK, rec.id, map[string]any{"code": mcp.METHOD_NOT_FOUND, "message": "method not found"})
				}
			})
			c := connectTo(t, server)
			defer func() { require.NoError(t, c.Close()) }()

			var out struct {
				OK bool `json:"ok"`
			}
			err := c.Call(context.Background(), "keys.delete", nil, &out)
			if tc.refused == "" {
				require.NoError(t, err)
				assert.True(t, out.OK, "the tool's result is decoded")
			} else {
				require.Error(t, err, "a call that did not finish is not a success")
				var recvErr *ReceiveError
				require.ErrorAs(t, err, &recvErr)
				assert.ErrorContains(t, err, tc.refused)
				assert.ErrorContains(t, err, ToolName("keys.delete"))
				assert.False(t, out.OK, "no result is decoded from an unfinished call")
			}

			posts := postRecords(records())
			require.Len(t, posts, 2, "discover, one tools/call: an unfinished call is not repeated")
			assert.Equal(t, string(mcp.MethodToolsCall), posts[1].method)
		})
	}
}
