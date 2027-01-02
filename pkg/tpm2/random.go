package tpm2

import (
	"fmt"
	"io"
	"log/slog"
	"math"

	"github.com/jeremyhahn/go-xkms/pkg/errs"

	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
	"github.com/jeremyhahn/go-enclave"
)

// Maximum bytes that can be requested from TPM2_GetRandom in a single call.
// Most TPM implementations return between 48-64 bytes per call.
// Using 48 as a conservative value to ensure compatibility.
const maxRandomBytesPerRequest = 48

// Returns the TPM Random Number Generator source. If "entropy" is
// enabled in the platform configuration file, the TPM will be used
// as the source of entropy. If "entropy" is disabled, the system
// random number generator will be used as the source of entropy.
func (tpm *TPM2) RandomSource() io.Reader {
	return tpm.random
}

// Reads random bytes from the TPM into the data buffer. Optionally
// uses the EK to encrypt the session between the CPU <-> TPM if
// session encryption is enabled in the platform configuration file.
// If the TPM Endorsement Hierarchy authorization has an authorization
// password set, and the EK has not been made persistent, the
// tpm.hierarchyAuth property must be set before reading so a transient
// EK can be created (under the Endorsement Hierarchy) to encrypt the
// session. The hierarchy auth is automatically set during provisioning
// - ie, when Provision() is called. After provisioning is complete,
// subsequent platform startups will have to explicitly provide the hierarchy
// password, since it's never saved, loaded, or cached during normal operation.
// The hierarchy password is only cached in memory during provisioning and
// wiped from memory when the program exits.
//
// This function handles the TPM2_GetRandom limitation where the TPM may
// return fewer bytes than requested (typically 48-64 bytes max per call).
// It loops to collect random bytes in chunks until the requested size is fulfilled.
func (tpm *TPM2) Read(data []byte) (n int, err error) {
	defer tpm.lockSessions()()
	return tpm.readLocked(data)
}

// readLocked is Read for a caller that holds the operation lock.
func (tpm *TPM2) readLocked(data []byte) (int, error) {

	totalRequested := len(data)
	totalRead := 0

	for totalRead < totalRequested {
		remaining := totalRequested - totalRead
		chunkSize := remaining
		if chunkSize > maxRandomBytesPerRequest {
			chunkSize = maxRandomBytesPerRequest
		}

		bytesRead, err := tpm.readChunk(data[totalRead:totalRead+chunkSize], chunkSize)
		if err != nil {
			return totalRead, err
		}

		if bytesRead == 0 {
			return totalRead, ErrUnexpectedRandomBytes
		}

		totalRead += bytesRead
	}

	return totalRead, nil
}

// readRandomLocked fills data from the configured random source (see
// RandomSource) for a caller that holds the operation lock: with "entropy"
// enabled the source is this TPM, whose Read takes that lock.
func (tpm *TPM2) readRandomLocked(data []byte) (int, error) {
	if source, ok := tpm.random.(*TPM2); ok && source == tpm {
		return tpm.readLocked(data)
	}
	return tpm.random.Read(data)
}

// readChunk reads a single chunk of random bytes from the TPM.
// This is an internal helper function that handles the actual TPM call.
func (tpm *TPM2) readChunk(data []byte, requestSize int) (int, error) {
	return tpm.readChunkWith(tpm2.GetRandom.Execute, data, requestSize)
}

// getRandomFunc sends a TPM2_GetRandom, as tpm2.GetRandom.Execute does.
type getRandomFunc func(tpm2.GetRandom, transport.TPM, ...tpm2.Session) (*tpm2.GetRandomResponse, error)

// readChunkWith is readChunk with getRandom sending the command.
func (tpm *TPM2) readChunkWith(getRandom getRandomFunc, data []byte, requestSize int) (int, error) {

	if requestSize > math.MaxUint16 {
		return 0, &errs.Message{Msg: fmt.Sprintf("request size too large: %d", requestSize)}
	}

	// The random bytes are key material, so they leave the TPM encrypted
	// under a salted session.
	sess, closer, err := tpm.encryptionSession(encryptOut)
	if err != nil {
		return 0, err
	}
	defer tpm.closeSession(closer, "GetRandom encryption")

	// Get the random bytes
	resp, err := getRandom(tpm2.GetRandom{
		BytesRequested: uint16(requestSize), // #nosec G115 -- Bounds checked above
	}, tpm.Transport(), sess)
	if err != nil {
		tpm.logger.Error("failed to get random bytes from TPM", slog.String("error", err.Error()))
		return 0, err
	}
	// Deferred after the close of the session, so it runs before it: a panic
	// in the close finds the response already wiped.
	defer enclave.Wipe(resp.RandomBytes.Buffer)

	bytesReceived := len(resp.RandomBytes.Buffer)
	if bytesReceived > len(data) {
		bytesReceived = len(data)
	}
	copy(data, resp.RandomBytes.Buffer[:bytesReceived])

	return bytesReceived, nil
}

// Reads a random 32 byte fixed length slice from RNG
func (tpm *TPM2) Random() ([]byte, error) {

	var err error
	var n int
	fixedLength := 32
	bytes := make([]byte, fixedLength)

	// Read fixed length bytes
	n, err = tpm.Read(bytes)
	if err != nil {
		tpm.logger.Error("failed to read random bytes", slog.String("error", err.Error()))
		return nil, err
	}
	if n != fixedLength {
		return nil, ErrUnexpectedRandomBytes
	}

	tpm.logger.Debug("read random bytes from TPM", slog.Int("bytes", n))

	return bytes, nil
}

// Reads a random fixed length byte slice from RNG
func (tpm *TPM2) RandomBytes(fixedLength int) ([]byte, error) {

	if fixedLength <= 0 {
		return nil, ErrInvalidRandomBytesLength
	}

	var err error
	var n int
	bytes := make([]byte, fixedLength)

	// Read fixed length bytes
	n, err = tpm.Read(bytes)
	if err != nil {
		tpm.logger.Error("failed to read random bytes", slog.String("error", err.Error()))
		return nil, err
	}
	if n != fixedLength {
		return nil, ErrUnexpectedRandomBytes
	}

	tpm.logger.Debug("read random bytes from TPM", slog.Int("bytes", n))

	return bytes, nil
}

// RandomHex reads a random fixed length byte slice from the RNG and returns
// the resulting bytes encoded in hexadecimal format.
func (tpm *TPM2) RandomHex(fixedLength int) ([]byte, error) {

	if fixedLength <= 0 || fixedLength%2 != 0 {
		return nil, ErrInvalidRandomBytesLength
	}

	var err error
	var n int
	len := fixedLength / 2
	bytes := make([]byte, len)

	// Read fixed length bytes
	n, err = tpm.Read(bytes)
	if err != nil {
		return nil, err
	}
	if n != len {
		return nil, ErrUnexpectedRandomBytes
	}

	tpm.logger.Debug("read random hex bytes from TPM", slog.Int("bytes", n))

	return []byte(Encode(bytes)), nil
}
