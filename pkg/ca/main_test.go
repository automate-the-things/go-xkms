package ca

import (
	"os"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/encoding"
	"github.com/youmark/pkcs8"
)

// testPKCS8Iterations is the PBKDF2 iteration count password-protected CA
// keys are encrypted with in this package's tests.
//
// Production encrypts with 600,000 iterations (pkg/encoding), and every
// signer lookup of a password-protected key decrypts it again. The tests
// that prove key passwords are released loop over whole CA loads, resumes
// and imports to catch locked-memory growth; at the production count those
// loops spent all their time in PBKDF2 and, under -race, pushed the package
// past the 20-minute unit-test timeout. Decoding reads the count from the
// key, so lowering it for encryption makes both sides cheap while every
// test and loop count stays as written. The production count itself is
// pinned by pkg/encoding's tests.
const testPKCS8Iterations = 1000

func TestMain(m *testing.M) {
	kdf, ok := encoding.PKCS8EncryptOpts.KDFOpts.(pkcs8.PBKDF2Opts)
	if !ok {
		panic("pkg/encoding no longer encrypts PKCS#8 keys with PBKDF2")
	}
	kdf.IterationCount = testPKCS8Iterations
	encoding.PKCS8EncryptOpts.KDFOpts = kdf
	os.Exit(m.Run())
}
