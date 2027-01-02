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

package commands

// CategoryTransparencyLog is the "xkmsctl transparency-log" family: append,
// signed head and the two proofs (cmd/xkmsctl/transparency_log.go).
const CategoryTransparencyLog CommandCategory = "transparency-log"

// ReasonEmbeddedNoTransparencyLog: sdk/go/embedded.go opens no transparency
// log, so every transparency-log verb returns ErrNotConfigured there.
const ReasonEmbeddedNoTransparencyLog = "embedded service opens no transparency log (sdk/go/embedded.go)"

// EmbeddedNoTransparencyLogError is the refusal every embedded
// transparency-log verb prints (pkg/xkms.ErrNotConfigured).
const EmbeddedNoTransparencyLogError = "keystore: subsystem not configured"

// The digests of the two entries the family appends (SHA-256 of "a" and "b").
const (
	tlogDigestA = "ca978112ca1bbdcafac231b39a23dc4da786eff8147c4e72b9807785afee48bb"
	tlogDigestB = "3e23e8160039594a33894f6564e1b1348bbd7a0088d42c4acb73eeaed59c009d"
)

// TransparencyLogCommands drive "xkmsctl transparency-log" through the SDK on
// the server transports. Two entries are appended first, so the log holds a
// tree of two whatever ran before, and the proofs name that tree.
// TestCLITransparencyLog_IssueAndProve reads the sizes from the head instead.
func TransparencyLogCommands() []CommandDefinition {
	def := func(name, verb, desc string, output []string, args ...ArgDefinition) CommandDefinition {
		return limitToServer(CommandDefinition{
			Name: name, Category: CategoryTransparencyLog, Command: []string{"transparency-log", verb},
			Description: desc, RequiresServer: true, RequiredArgs: args, ExpectedOutputContains: output,
		}, ReasonEmbeddedNoTransparencyLog)
	}
	log := flagArg("log", "external", "Log name")
	kind := flagArg("kind", "external", "Entry kind")
	event := flagArg("event", "integration-matrix", "Event name")
	return []CommandDefinition{
		def("transparency-log-append", "append", "Append an external entry", []string{"external"},
			kind, event, flagArg("sha256", tlogDigestA, "Document digest")),
		def("transparency-log-append-second", "append", "Append a second external entry", []string{"external"},
			kind, event, flagArg("sha256", tlogDigestB, "Document digest")),
		def("transparency-log-head", "head", "Show the log's signed head", []string{"Checkpoint:", "/external"}, log),
		def("transparency-log-inclusion-proof", "inclusion-proof", "Prove that the first entry is in the log", nil,
			log, flagArg("index", "0", "Entry index"), flagArg("size", "2", "Tree size")),
		def("transparency-log-consistency-proof", "consistency-proof", "Prove that the tree of two extends the tree of one", nil,
			log, flagArg("size1", "1", "Earlier tree size"), flagArg("size2", "2", "Later tree size")),
	}
}
