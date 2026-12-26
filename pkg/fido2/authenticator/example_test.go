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

package authenticator_test

import (
	"crypto/sha256"
	"fmt"
	"log"

	"github.com/jeremyhahn/go-xkms/pkg/fido2/authenticator"
)

// Example creates a discoverable credential and signs in with it. The
// auto-grant handler answers every user presence request; a device asks a
// person instead.
func Example() {
	config := authenticator.DefaultConfig()
	config.Storage = authenticator.NewMemoryStorage()
	config.UserPresenceHandler = authenticator.NewAutoGrantHandler()

	auth, err := authenticator.NewAuthenticator(config)
	if err != nil {
		log.Fatal(err)
	}
	defer auth.Close()

	// Create a credential
	clientDataHash := sha256.Sum256([]byte("registration client data"))
	_, err = auth.MakeCredential(clientDataHash[:],
		authenticator.RelyingParty{ID: "example.com", Name: "Example"},
		authenticator.User{ID: []byte("user-1"), Name: "alice"},
		[]authenticator.PublicKeyCredentialParam{{Type: "public-key", Alg: authenticator.COSEAlgES256}},
		&authenticator.MakeCredentialOptions{Options: map[string]bool{"rk": true}})
	if err != nil {
		log.Fatal(err)
	}

	// Get an assertion from the discoverable credential
	clientDataHash = sha256.Sum256([]byte("login client data"))
	assertion, err := auth.GetAssertion(clientDataHash[:], "example.com", nil, nil)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println("signed:", len(assertion.Signature) > 0)

	// Output:
	// signed: true
}
