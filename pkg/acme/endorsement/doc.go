// Package endorsement holds the device-endorsement request a device shows
// as a QR code and the record of the administrator's approval of it.
//
// A device whose TPM has no manufacturer EK certificate shows a Request
// (its EK public key, its MAC address and a fresh nonce) encoded by
// Request.Encode into a payload small enough for one QR code. An
// administrator scans it, ParseRequest decodes it, and Approve turns it
// into an Approval: the admin's endorsement of that device, naming the
// admin's principal and tenant. Approval.Matches later checks that an
// endorse-01 order is for exactly the approved EK, MAC and nonce.
//
// The package is pure types and codec: it performs no authorization
// check, storage or transport. Callers check the admin's endorse
// permission before calling Approve.
package endorsement
