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

// Package statekey forwards to sdk/go/statekey, where OpenTofu's external
// key-provider protocol lives so xkmsctl depends only on sdk/go.
package statekey

import sdkstatekey "github.com/jeremyhahn/go-xkms/sdk/go/statekey"

// Protocol constants.
const (
	Magic           = sdkstatekey.Magic
	ProtocolVersion = sdkstatekey.ProtocolVersion
	MetadataVersion = sdkstatekey.MetadataVersion
	DefaultDataKey  = sdkstatekey.DefaultDataKey
	MaxInput        = sdkstatekey.MaxInput
)

// Protocol types.
type (
	KeyService = sdkstatekey.KeyService
	Config     = sdkstatekey.Config
	Metadata   = sdkstatekey.Metadata
	Header     = sdkstatekey.Header
	Keys       = sdkstatekey.Keys
	Meta       = sdkstatekey.Meta
	Output     = sdkstatekey.Output
)

// Errors.
var (
	ErrKeyIDRequired          = sdkstatekey.ErrKeyIDRequired
	ErrUnknownDataKey         = sdkstatekey.ErrUnknownDataKey
	ErrInputTooLarge          = sdkstatekey.ErrInputTooLarge
	ErrMalformedInput         = sdkstatekey.ErrMalformedInput
	ErrUnknownMetadataVersion = sdkstatekey.ErrUnknownMetadataVersion
	ErrKeyMismatch            = sdkstatekey.ErrKeyMismatch
	ErrWrapFailed             = sdkstatekey.ErrWrapFailed
	ErrUnwrapFailed           = sdkstatekey.ErrUnwrapFailed
	ErrDataKeySize            = sdkstatekey.ErrDataKeySize
	ErrPolicyUnreadable       = sdkstatekey.ErrPolicyUnreadable
)

// Run is sdk/go/statekey.Run.
var Run = sdkstatekey.Run
