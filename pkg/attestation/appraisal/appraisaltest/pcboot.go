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
	"encoding/binary"
	"unicode/utf16"
)

// The TCG event types a PC boot log records.
const (
	EventSeparator             uint32 = 0x00000004
	EventSCRTMVersion          uint32 = 0x00000008
	EventIPL                   uint32 = 0x0000000D
	EventTag                   uint32 = 0x00000006
	EventEFIVariableConfig     uint32 = 0x80000001
	EventEFIBootApplication    uint32 = 0x80000003
	EventEFIBootServicesDriver uint32 = 0x80000004
	EventEFIAction             uint32 = 0x80000007
	EventEFIFirmwareBlob       uint32 = 0x8000000A
	EventEFIVariableAuthority  uint32 = 0x800000E0
)

// The vendor GUIDs of the Secure Boot variables, as a UEFI_VARIABLE_DATA
// encodes them.
var (
	EFIGlobalVariable        = [16]byte{0x61, 0xDF, 0xE4, 0x8B, 0xCA, 0x93, 0xD2, 0x11, 0xAA, 0x0D, 0x00, 0xE0, 0x98, 0x03, 0x2B, 0x8C}
	EFIImageSecurityDatabase = [16]byte{0xCB, 0xB2, 0x19, 0xD7, 0x3A, 0x3D, 0x96, 0x45, 0xA3, 0xBC, 0xDA, 0xD0, 0x0E, 0x67, 0x65, 0x6F}
)

// UEFIVariable encodes a UEFI_VARIABLE_DATA.
func UEFIVariable(vendor [16]byte, name string, value []byte) []byte {
	units := utf16.Encode([]rune(name))
	out := append([]byte(nil), vendor[:]...)
	out = binary.LittleEndian.AppendUint64(out, uint64(len(units)))
	out = binary.LittleEndian.AppendUint64(out, uint64(len(value)))
	for _, unit := range units {
		out = binary.LittleEndian.AppendUint16(out, unit)
	}
	return append(out, value...)
}

// UTF16Text encodes text as UTF-16 with its terminating zero.
func UTF16Text(text string) []byte {
	var out []byte
	for _, unit := range append(utf16.Encode([]rune(text)), 0) {
		out = binary.LittleEndian.AppendUint16(out, unit)
	}
	return out
}

// DataEvent is an event whose digest covers its data.
func DataEvent(hash crypto.Hash, pcr, eventType uint32, data []byte) LogEvent {
	return DescribedEvent(hash, pcr, eventType, data, data)
}

// DescribedEvent is an event whose digest covers measured, and whose data
// only describes it.
func DescribedEvent(hash crypto.Hash, pcr, eventType uint32, measured, data []byte) LogEvent {
	h := hash.New()
	h.Write(measured)
	return LogEvent{PCR: pcr, Digest: h.Sum(nil), Data: data, Type: eventType}
}

// SectionEvents are the two events a unified kernel image's stub measures
// for one of its sections: the name, then the contents, each beside the name
// as text.
func SectionEvents(hash crypto.Hash, section string, contents []byte) []LogEvent {
	return []LogEvent{
		DescribedEvent(hash, 11, EventIPL, append([]byte(section), 0), UTF16Text(section)),
		DescribedEvent(hash, 11, EventIPL, contents, UTF16Text(section)),
	}
}

// PCCommandLine is the command line PCBoot measures.
const PCCommandLine = "root=/dev/vda2 ro quiet"

// PCBoot is the log of a PC that boots one unified kernel image with Secure
// Boot on, in the bank of hash.
func PCBoot(hash crypto.Hash) []LogEvent {
	separator := func(pcr uint32) LogEvent { return DataEvent(hash, pcr, EventSeparator, make([]byte, 4)) }
	variable := func(vendor [16]byte, name string, value []byte) LogEvent {
		return DataEvent(hash, 7, EventEFIVariableConfig, UEFIVariable(vendor, name, value))
	}
	kernel, initrd := []byte("the kernel"), []byte("the initrd")
	events := []LogEvent{
		DataEvent(hash, 0, EventSCRTMVersion, UTF16Text("CRTM 1.2")),
		DescribedEvent(hash, 0, EventEFIFirmwareBlob, []byte("firmware volume"), []byte("blob at 0xFF000000")),
		variable(EFIGlobalVariable, "SecureBoot", []byte{1}),
		variable(EFIGlobalVariable, "PK", []byte("platform key")),
		variable(EFIGlobalVariable, "KEK", []byte("key exchange key")),
		variable(EFIImageSecurityDatabase, "db", []byte("allowed signers")),
		variable(EFIImageSecurityDatabase, "dbx", []byte("forbidden hashes")),
		DescribedEvent(hash, 2, EventEFIBootServicesDriver, []byte("network card ROM"), []byte("PciRoot(0x0)/Pci(0x3,0x0)")),
		DataEvent(hash, 4, EventEFIAction, []byte("Calling EFI Application from Boot Option")),
		separator(0), separator(2), separator(4), separator(7),
		DataEvent(hash, 7, EventEFIVariableAuthority, UEFIVariable(EFIImageSecurityDatabase, "db", []byte("the signer used"))),
		DescribedEvent(hash, 4, EventEFIBootApplication, []byte("the unified kernel image"), []byte(`\EFI\Linux\linux.efi`)),
	}
	events = append(events, SectionEvents(hash, ".linux", kernel)...)
	events = append(events, SectionEvents(hash, ".osrel", []byte("ID=test"))...)
	events = append(events, SectionEvents(hash, ".initrd", initrd)...)
	events = append(events, SectionEvents(hash, ".pcrpkey", []byte("policy public key"))...)
	return append(events,
		DataEvent(hash, 12, EventIPL, UTF16Text(PCCommandLine)),
		DescribedEvent(hash, 9, EventTag, kernel, []byte("kernel file")),
		DescribedEvent(hash, 9, EventTag, initrd, []byte("Linux initrd")),
		DescribedEvent(hash, 9, EventTag, UTF16Text(PCCommandLine), []byte("LOADED_IMAGE::LoadOptions")),
	)
}
