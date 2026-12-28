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

package publicsurface

import (
	"fmt"
	"strings"

	"google.golang.org/protobuf/reflect/protoreflect"
)

// ProtoSurface renders the wire and JSON surface of a protobuf file as
// sorted golden lines: the protobuf breaking-change check of docs/SPEC.md
// row public-surface-stability. Each service method (with its request and
// response types and streaming), each message field (number, name, JSON
// name, cardinality, type and oneof) and each enum value (name and number)
// is one line, so a removed or renumbered field, a retyped field, a renamed
// method or a removed enum value removes a golden line: an incompatible
// change. A nil descriptor renders no lines.
func ProtoSurface(fd protoreflect.FileDescriptor) []string {
	if fd == nil {
		return nil
	}
	var lines []string
	lines = append(lines, fmt.Sprintf("file %s package %s syntax %s", fd.Path(), fd.Package(), fd.Syntax()))
	svcs := fd.Services()
	for i := 0; i < svcs.Len(); i++ {
		svc := svcs.Get(i)
		lines = append(lines, fmt.Sprintf("service %s", svc.FullName()))
		methods := svc.Methods()
		for j := 0; j < methods.Len(); j++ {
			m := methods.Get(j)
			lines = append(lines, fmt.Sprintf("rpc %s.%s(%s%s) returns (%s%s)",
				svc.FullName(), m.Name(),
				streamPrefix(m.IsStreamingClient()), m.Input().FullName(),
				streamPrefix(m.IsStreamingServer()), m.Output().FullName()))
		}
	}
	lines = appendMessages(lines, fd.Messages())
	lines = appendEnums(lines, fd.Enums())
	return sortedUnique(lines)
}

func streamPrefix(streaming bool) string {
	if streaming {
		return "stream "
	}
	return ""
}

func appendMessages(lines []string, msgs protoreflect.MessageDescriptors) []string {
	for i := 0; i < msgs.Len(); i++ {
		md := msgs.Get(i)
		if md.IsMapEntry() {
			// A map entry is rendered as its field's map<K,V> type.
			continue
		}
		lines = append(lines, fmt.Sprintf("message %s", md.FullName()))
		fields := md.Fields()
		for j := 0; j < fields.Len(); j++ {
			lines = append(lines, protoFieldLine(md, fields.Get(j)))
		}
		reserved := md.ReservedNames()
		for j := 0; j < reserved.Len(); j++ {
			lines = append(lines, fmt.Sprintf("reserved %s name %s", md.FullName(), reserved.Get(j)))
		}
		ranges := md.ReservedRanges()
		for j := 0; j < ranges.Len(); j++ {
			r := ranges.Get(j)
			lines = append(lines, fmt.Sprintf("reserved %s numbers %d-%d", md.FullName(), r[0], r[1]-1))
		}
		lines = appendMessages(lines, md.Messages())
		lines = appendEnums(lines, md.Enums())
	}
	return lines
}

func appendEnums(lines []string, enums protoreflect.EnumDescriptors) []string {
	for i := 0; i < enums.Len(); i++ {
		ed := enums.Get(i)
		lines = append(lines, fmt.Sprintf("enum %s", ed.FullName()))
		values := ed.Values()
		for j := 0; j < values.Len(); j++ {
			v := values.Get(j)
			lines = append(lines, fmt.Sprintf("value %s %s = %d", ed.FullName(), v.Name(), v.Number()))
		}
	}
	return lines
}

func protoFieldLine(md protoreflect.MessageDescriptor, f protoreflect.FieldDescriptor) string {
	var b strings.Builder
	fmt.Fprintf(&b, "field %s %d %s json=%s %s %s",
		md.FullName(), f.Number(), f.Name(), f.JSONName(), protoCardinality(f), protoFieldType(f))
	if oo := f.ContainingOneof(); oo != nil && !oo.IsSynthetic() {
		fmt.Fprintf(&b, " oneof=%s", oo.Name())
	}
	return b.String()
}

func protoCardinality(f protoreflect.FieldDescriptor) string {
	switch {
	case f.IsMap():
		return "map"
	case f.IsList():
		return "repeated"
	case f.HasOptionalKeyword():
		// Explicit presence: generated code and JSON differ from a plain
		// singular field.
		return "optional"
	case f.Cardinality() == protoreflect.Required:
		return "required"
	}
	return "singular"
}

func protoFieldType(f protoreflect.FieldDescriptor) string {
	if f.IsMap() {
		return fmt.Sprintf("map<%s,%s>", protoFieldType(f.MapKey()), protoFieldType(f.MapValue()))
	}
	switch f.Kind() {
	case protoreflect.MessageKind, protoreflect.GroupKind:
		return string(f.Message().FullName())
	case protoreflect.EnumKind:
		return string(f.Enum().FullName())
	}
	return f.Kind().String()
}
