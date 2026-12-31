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

package appraisaltest

import (
	"crypto"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
)

// TCG PC Client event types and the Spec ID header a crypto-agile log
// starts with (TCG PC Client Platform Firmware Profile, section 10).
const (
	evNoAction   uint32 = 0x00000003
	evPostCode   uint32 = 0x00000001
	algSHA256    uint16 = 0x000B
	algSHA384    uint16 = 0x000C
	specIDHeader        = "Spec ID Event03\x00"
)

// LogEvent is one measurement a boot event log records: Digest is the
// SHA-256 digest the firmware extended into PCR. Data is the text the event
// carries, "boot component" when empty; the replay does not prove it.
type LogEvent struct {
	PCR    uint32
	Digest []byte
	Data   []byte
	// Type is the TCG event type the record carries, EV_POST_CODE when zero.
	// The replay does not prove it either.
	Type uint32
	// StartupLocality, when set, makes the event a StartupLocality
	// EV_NO_ACTION on PCR 0 recording this locality; PCR and Digest are
	// ignored. The PCR values returned treat it as setting PCR 0's value,
	// wherever it stands in the log, as a forger's quote would.
	StartupLocality *uint8
}

// BootEventLog builds a TCG PC Client crypto-agile event log with a SHA-256
// bank, recording events in order, as firmware does. It returns the log and
// the SHA-256 PCR values replaying it produces, for the registers it touches.
func BootEventLog(events []LogEvent) ([]byte, map[uint32][]byte) {
	return BootEventLogBank(crypto.SHA256, events)
}

// BootEventLogBank is BootEventLog with one bank of hash, SHA-256 or
// SHA-384: each event's Digest is that bank's digest, and the returned
// values are that bank's registers.
func BootEventLogBank(hash crypto.Hash, events []LogEvent) ([]byte, map[uint32][]byte) {
	alg, size := algSHA256, uint16(sha256.Size)
	if hash == crypto.SHA384 {
		alg, size = algSHA384, uint16(sha512.Size384)
	}
	var log []byte

	// The Spec ID header is a SHA-1 format TCG_PCClientPCREvent.
	spec := []byte(specIDHeader)
	spec = binary.LittleEndian.AppendUint32(spec, 0) // platform class
	spec = append(spec, 0, 2, 0, 2)                  // spec 2.0 errata 0, UINTN size 2
	spec = binary.LittleEndian.AppendUint32(spec, 1) // one algorithm
	spec = binary.LittleEndian.AppendUint16(spec, alg)
	spec = binary.LittleEndian.AppendUint16(spec, size)
	spec = append(spec, 0) // no vendor info
	log = binary.LittleEndian.AppendUint32(log, 0)
	log = binary.LittleEndian.AppendUint32(log, evNoAction)
	log = append(log, make([]byte, 20)...)
	log = binary.LittleEndian.AppendUint32(log, uint32(len(spec))) // #nosec G115 -- a fixed-size header
	log = append(log, spec...)

	pcrs := make(map[uint32][]byte)
	for _, ev := range events {
		if ev.StartupLocality != nil {
			data := append([]byte("StartupLocality\x00"), *ev.StartupLocality)
			log = binary.LittleEndian.AppendUint32(log, 0)
			log = binary.LittleEndian.AppendUint32(log, evNoAction)
			log = binary.LittleEndian.AppendUint32(log, 1) // one digest, all zero
			log = binary.LittleEndian.AppendUint16(log, alg)
			log = append(log, make([]byte, size)...)
			log = binary.LittleEndian.AppendUint32(log, uint32(len(data))) // #nosec G115 -- a fixed-size event
			log = append(log, data...)
			initial := make([]byte, hash.Size())
			initial[len(initial)-1] = *ev.StartupLocality
			pcrs[0] = initial
			continue
		}
		data := []byte("boot component")
		if len(ev.Data) > 0 {
			data = ev.Data
		}
		eventType := evPostCode
		if ev.Type != 0 {
			eventType = ev.Type
		}
		log = binary.LittleEndian.AppendUint32(log, ev.PCR)
		log = binary.LittleEndian.AppendUint32(log, eventType)
		log = binary.LittleEndian.AppendUint32(log, 1) // one digest
		log = binary.LittleEndian.AppendUint16(log, alg)
		log = append(log, ev.Digest...)
		log = binary.LittleEndian.AppendUint32(log, uint32(len(data))) // #nosec G115 -- a fixed-size event
		log = append(log, data...)

		current, ok := pcrs[ev.PCR]
		if !ok {
			current = make([]byte, hash.Size())
		}
		pcrs[ev.PCR] = extend(hash, current, ev.Digest)
	}
	return log, pcrs
}

// ExtendSHA256 returns the SHA-256 PCR value after extending digest into
// current, as TPM2_PCR_Extend computes it.
func ExtendSHA256(current, digest []byte) []byte {
	return extend(crypto.SHA256, current, digest)
}

// extend returns the PCR value of a hash bank after extending digest into
// current, as TPM2_PCR_Extend computes it.
func extend(hash crypto.Hash, current, digest []byte) []byte {
	h := hash.New()
	h.Write(current)
	h.Write(digest)
	return h.Sum(nil)
}
