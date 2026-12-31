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

// Command attestedenrol enrols one TPM 2.0 through the ACME client library:
// endorse-01 for the certificate of its endorsement key, then enroll-01 for
// its IAK and IDevID certificates. It is a test program of
// test/e2e/enrolment-imx95.sh and is not shipped.
//
//	attestedenrol -tpm <socket or host:port> -work <dir> [flags] [step ...]
//
// The steps run in the order given, by default endorse and then enroll:
//
//	request  write the endorsement request an administrator approves
//	endorse  endorse-01: the certificate of the endorsement key
//	enroll   enroll-01: the IAK and IDevID certificates
//
// The TPM has no default, and the in-memory simulator is refused: the
// certificates are about a TPM that is still there after the program ends.
// The program creates those of the TPM's EK, SRK and IAK that are absent. It
// never clears the TPM, and it evicts no key of others: a persistent handle it
// needs that holds another key stops it with an error naming the handle. All it
// writes goes to the work directory, where a later run with the same TPM finds
// the account key and the EK certificate.
package main

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/jeremyhahn/go-xkms/pkg/acme/client"
	"github.com/jeremyhahn/go-xkms/pkg/acme/endorsement"
	acmeobjstore "github.com/jeremyhahn/go-xkms/pkg/acme/storage/objstore"
	xkmsstorage "github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/storage/kvadapter"
	"github.com/jeremyhahn/go-xkms/pkg/tpm2/store"
	xkmssdk "github.com/jeremyhahn/go-xkms/sdk/go"
)

// The files of the work directory.
const (
	fileAccountKey  = "account.key"
	fileRequest     = "endorsement-request.txt"
	fileEKPublic    = "ek.pub"
	fileEKCert      = "ek.crt"
	fileEKChain     = "ek-chain.pem"
	fileIAKPublic   = "iak.pub"
	fileIAKCert     = "iak.crt"
	fileIDevIDPub   = "idevid.pub"
	fileIDevIDCert  = "idevid.crt"
	fileEnrollChain = "enroll-chain.pem"
	dirKeys         = "tpm-keys"
)

const (
	stepRequest = "request"
	stepEndorse = "endorse"
	stepEnroll  = "enroll"

	idevidHandle = 0x81010003
	socketSuffix = ".sock"
	pemCert      = "CERTIFICATE"
	pemPublic    = "PUBLIC KEY"
	pemECPrivate = "EC PRIVATE KEY"
)

var (
	errNoTPM        = errors.New("no TPM named: -tpm takes the TPM's unix socket or its TCP address host:port, there is no default")
	errSimulator    = errors.New("the in-memory simulator is not accepted: name a TPM by its unix socket or its TCP address")
	errTPMName      = errors.New("-tpm is neither a unix socket whose name ends in .sock nor a TCP address host:port")
	errMissingFlag  = errors.New("a required flag is not set")
	errUnknownStep  = errors.New("unknown step: want request, endorse or enroll")
	errNoCA         = errors.New("the -ca file holds no certificate")
	errEAB          = errors.New("-eab-kid and -eab-key-file go together")
	errNoMAC        = errors.New("no network interface with a hardware address: name one with -mac")
	errNotEndorsed  = errors.New("the TPM has no endorsement key certificate: run the endorse step first")
	errNoAttestedID = errors.New("the enrolment made no IAK and IDevID key in this TPM")
	errAccountKey   = errors.New("the account key file holds no EC private key")
)

type options struct {
	tpm        string
	work       string
	directory  string
	caFile     string
	identifier string
	port       string
	listenHost string
	name       string
	serial     string
	mac        string
	eabKID     string
	eabKeyFile string
	timeout    time.Duration
	steps      []string
}

func main() {
	opts, err := parseOptions(os.Args[1:], os.Stderr)
	if errors.Is(err, flag.ErrHelp) {
		return
	}
	if err == nil {
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		err = run(ctx, opts, os.Stdout, os.Stderr)
		stop()
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "attestedenrol: %v\n", err)
		os.Exit(1)
	}
}

func parseOptions(args []string, stderr io.Writer) (*options, error) {
	o := &options{}
	fs := flag.NewFlagSet("attestedenrol", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.StringVar(&o.tpm, "tpm", "", "the TPM: the path of its unix socket (*.sock) or its TCP address host:port (required)")
	fs.StringVar(&o.work, "work", "", "private directory for the program's files (required)")
	fs.StringVar(&o.directory, "directory", "", "https URL of the ACME directory (endorse, enroll)")
	fs.StringVar(&o.caFile, "ca", "", "PEM file of the CA that authenticates the ACME server, the only one trusted (endorse, enroll)")
	fs.StringVar(&o.identifier, "identifier", "", "name or address at which the ACME server reaches this program for enroll-01 (endorse, enroll)")
	fs.StringVar(&o.port, "port", "8080", "TCP port of the enroll-01 listener")
	fs.StringVar(&o.listenHost, "listen", "", "address the enroll-01 listener binds (default: all)")
	fs.StringVar(&o.name, "name", "attested-e2e", "common name of the device")
	fs.StringVar(&o.serial, "serial", "", "serial number of the device in its IDevID certificate (default: the fingerprint of the TPM's endorsement key)")
	fs.StringVar(&o.mac, "mac", "", "hardware address in the endorsement request (default: the first interface that has one)")
	fs.StringVar(&o.eabKID, "eab-kid", "", "key ID of the endorse-01 external account binding")
	fs.StringVar(&o.eabKeyFile, "eab-key-file", "", "file of its base64url HMAC key")
	fs.DurationVar(&o.timeout, "timeout", 5*time.Minute, "time all the steps may take")
	if err := fs.Parse(args); err != nil {
		return nil, err
	}
	o.steps = fs.Args()
	if len(o.steps) == 0 {
		o.steps = []string{stepEndorse, stepEnroll}
	}
	if err := o.validate(); err != nil {
		return nil, err
	}
	return o, nil
}

func (o *options) validate() error {
	// The TPM first: without one nothing else about the run matters.
	if _, err := tpmConfig(o.tpm, o.name); err != nil {
		return err
	}
	if o.work == "" {
		return fmt.Errorf("%w: -work", errMissingFlag)
	}
	if (o.eabKID == "") != (o.eabKeyFile == "") {
		return errEAB
	}
	for _, step := range o.steps {
		switch step {
		case stepRequest:
		case stepEndorse, stepEnroll:
			for name, value := range map[string]string{"-directory": o.directory, "-ca": o.caFile, "-identifier": o.identifier} {
				if value == "" {
					return fmt.Errorf("%w: %s (step %s)", errMissingFlag, name, step)
				}
			}
		default:
			return fmt.Errorf("%w: %q", errUnknownStep, step)
		}
	}
	return nil
}

// tpmConfig is the configuration that opens the TPM named by name, and only
// that one: neither the simulator nor a default device is ever a fallback.
func tpmConfig(name, commonName string) (*xkmssdk.TPMConfig, error) {
	cfg := xkmssdk.DefaultTPMConfig
	cfg.UseSimulator = false
	cfg.Device = ""
	cfg.CommandAddress = ""

	host, port, splitErr := net.SplitHostPort(name)
	switch {
	case name == "":
		return nil, errNoTPM
	case strings.EqualFold(name, "simulator"):
		return nil, errSimulator
	case strings.HasSuffix(name, socketSuffix):
		cfg.Device = name
	case splitErr == nil && host != "" && !strings.Contains(host, "/"):
		if n, err := strconv.ParseUint(port, 10, 16); err != nil || n == 0 {
			return nil, fmt.Errorf("%w: %q", errTPMName, name)
		}
		cfg.CommandAddress = name
	default:
		return nil, fmt.Errorf("%w: %q", errTPMName, name)
	}

	// The certificates go to the work directory, not into the TPM's NV
	// memory. DefaultTPMConfig shares its nested structs, so they are copied.
	ek := *cfg.EK
	ek.CertHandle = 0
	cfg.EK = &ek
	// The serial here is part of the name the key store has for the EK
	// certificate. CreateIDevID puts the device's own in the TCG-CSR.
	cfg.IDevID = &xkmssdk.IDevIDConfig{
		CN:                 commonName + "-idevid",
		Handle:             idevidHandle,
		Hash:               crypto.SHA256.String(),
		KeyAlgorithm:       x509.RSA.String(),
		Model:              "attestedenrol",
		Serial:             commonName,
		SignatureAlgorithm: x509.SHA256WithRSAPSS.String(),
	}
	return &cfg, nil
}

// deviceSerial is the serial number of the device whose TPM has the
// endorsement key ek: the given one, else the first 128 bits of the SHA-256
// of the key's PKIX DER in hex. That is the same at each run and another for
// each TPM. The server puts it in a common name with the model, which has no
// room for the whole digest: X.520 ends a common name at 64 characters.
func deviceSerial(given string, ek crypto.PublicKey) (string, error) {
	if given != "" {
		return given, nil
	}
	der, err := x509.MarshalPKIXPublicKey(ek)
	if err != nil {
		return "", fmt.Errorf("endorsement key: %w", err)
	}
	digest := sha256.Sum256(der)
	return hex.EncodeToString(digest[:16]), nil
}

func run(ctx context.Context, o *options, stdout, stderr io.Writer) (err error) {
	ctx, cancel := context.WithTimeout(ctx, o.timeout)
	defer cancel()
	if err := os.MkdirAll(o.work, 0o700); err != nil {
		return fmt.Errorf("work directory: %w", err)
	}

	urls := &certURLHandler{Handler: slog.NewTextHandler(stderr, nil), url: new(string)}
	logger := slog.New(urls)
	device, err := openTPM(o, logger)
	if err != nil {
		return fmt.Errorf("TPM %s: %w", o.tpm, err)
	}
	defer func() { err = errors.Join(err, device.Close()) }()
	if err := device.describe(o, stdout); err != nil {
		return fmt.Errorf("TPM %s: %w", o.tpm, err)
	}

	p := &program{opts: o, device: device, logger: logger, certURL: urls.url, stdout: stdout}
	defer func() { err = errors.Join(err, p.close()) }()
	for _, step := range o.steps {
		var stepErr error
		switch step {
		case stepRequest:
			stepErr = p.request()
		case stepEndorse:
			stepErr = p.endorse(ctx)
		case stepEnroll:
			stepErr = p.enroll(ctx)
		}
		if stepErr != nil {
			return fmt.Errorf("%s: %w", step, stepErr)
		}
	}
	return nil
}

// attestedTPM is the TPM under enrolment. It keeps the public keys the TPM
// reported for its IAK and IDevID, so that a certificate can be compared with
// the TPM's keys rather than with what the server says they are.
type attestedTPM struct {
	*client.XKMSTPMAdapter
	factory   *xkmssdk.TPMStorageFactory
	module    xkmssdk.TrustedPlatformModule
	config    *xkmssdk.TPMConfig
	serial    string
	iakPublic []byte
	idevidPub []byte
	// ekIssuers is the PEM of the CA certificates between the EK certificate
	// and its root, which the server does not look up by itself.
	ekIssuers []byte
}

// CreateIDevID makes the TCG-CSR with the serial number of the device, and
// with the EK certificate and its issuers.
// The CSR carries the bytes of the certificate's Raw field, and the server
// reads there one DER certificate or a PEM bundle, leaf first. The bundle has
// to be in place before the TPM signs the CSR, so it stands in for Raw during
// the call.
func (d *attestedTPM) CreateIDevID(qualifyingData []byte) (*client.IDevIDCSR, error) {
	// The adapter keeps the certificate it finds here, under its own name.
	cert, err := d.EKCertificate()
	if err != nil {
		return nil, err
	}
	stored := d.config.IDevID.Serial
	d.config.IDevID.Serial = d.serial
	defer func() { d.config.IDevID.Serial = stored }()
	if len(d.ekIssuers) > 0 {
		leaf := cert.Raw
		cert.Raw = append(pem.EncodeToMemory(&pem.Block{Type: pemCert, Bytes: leaf}), d.ekIssuers...)
		defer func() { cert.Raw = leaf }()
	}
	csr, err := d.XKMSTPMAdapter.CreateIDevID(qualifyingData)
	if err == nil {
		d.iakPublic, d.idevidPub = csr.IAKPublic, csr.IDevIDPublic
	}
	return csr, err
}

func (d *attestedTPM) Close() error {
	return errors.Join(d.XKMSTPMAdapter.Close(), d.factory.Close())
}

func openTPM(o *options, logger *slog.Logger) (*attestedTPM, error) {
	cfg, err := tpmConfig(o.tpm, o.name)
	if err != nil {
		return nil, err
	}
	factory, err := xkmssdk.NewTPMStorageFactory(logger, filepath.Join(o.work, dirKeys))
	if err != nil {
		return nil, err
	}
	tpm, err := xkmssdk.NewTPM2(&xkmssdk.TPMParams{
		Config:    cfg,
		Backend:   factory.KeyBackend(),
		CertStore: store.NewBlobCertStore(logger, factory.KeyBackend()),
		Logger:    logger,
	})
	// A TPM without an EK is reported as not initialized. One with an EK may
	// still lack the other keys, so each is looked for on its own.
	if tpm != nil && (err == nil || errors.Is(err, xkmssdk.ErrTPMNotInitialized)) {
		err = ensureIdentityKeys(tpm, cfg)
	}
	var serial string
	if err == nil {
		var ek crypto.PublicKey
		if ek, err = tpm.EK(); err == nil {
			serial, err = deviceSerial(o.serial, ek)
		}
	}
	if err != nil {
		if tpm != nil {
			err = errors.Join(err, tpm.Close())
		}
		return nil, errors.Join(err, factory.Close())
	}
	return &attestedTPM{
		XKMSTPMAdapter: client.NewXKMSTPMAdapter(&keepingTPM{tpm}, factory.KeyBackend()),
		factory:        factory,
		module:         tpm,
		config:         cfg,
		serial:         serial,
	}, nil
}

// describe says which TPM the run is about and writes its EK public key.
func (d *attestedTPM) describe(o *options, stdout io.Writer) error {
	manufacturer, err := d.TPMManufacturer()
	if err != nil {
		return err
	}
	description, err := d.TPMDescription()
	if err != nil {
		return err
	}
	ek, err := x509.MarshalPKIXPublicKey(d.EK())
	if err != nil {
		return err
	}
	transport := "tcp"
	if strings.HasSuffix(o.tpm, socketSuffix) {
		transport = "unix socket"
	}
	if _, err := fmt.Fprintf(stdout, "TPM: %s %s, manufacturer %q, model %q, firmware %q, EK sha256 %x\n",
		transport, o.tpm, manufacturer, description.Model, description.FirmwareVersion, sha256.Sum256(ek)); err != nil {
		return err
	}
	return writePEM(o.path(fileEKPublic), pemPublic, ek)
}

func (o *options) path(name string) string { return filepath.Join(o.work, name) }

type program struct {
	opts    *options
	device  *attestedTPM
	logger  *slog.Logger
	certURL *string
	stdout  io.Writer
	acme    *client.Client
}

func (p *program) close() error {
	if p.acme == nil {
		return nil
	}
	return p.acme.Close()
}

// request writes the endorsement request an administrator approves before
// the endorse step.
func (p *program) request() error {
	mac, err := hardwareAddress(p.opts.mac)
	if err != nil {
		return err
	}
	req, err := endorsement.NewRequest(p.device.EK(), mac, rand.Reader)
	if err != nil {
		return err
	}
	encoded, err := req.Encode()
	if err != nil {
		return err
	}
	if err := os.WriteFile(p.opts.path(fileRequest), []byte(encoded+"\n"), 0o600); err != nil {
		return err
	}
	_, err = fmt.Fprintf(p.stdout, "endorsement request for hardware address %s written\n", mac)
	return err
}

func hardwareAddress(named string) (net.HardwareAddr, error) {
	if named != "" {
		return net.ParseMAC(named)
	}
	interfaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	for i := range interfaces {
		if len(interfaces[i].HardwareAddr) == 6 && interfaces[i].Flags&net.FlagLoopback == 0 {
			return interfaces[i].HardwareAddr, nil
		}
	}
	return nil, errNoMAC
}

// endorse runs endorse-01, with the endorsement request of the work directory
// when there is one, and installs the certificate for the enroll step.
func (p *program) endorse(ctx context.Context) error {
	request, err := os.ReadFile(p.opts.path(fileRequest))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	acmeClient, err := p.client()
	if err != nil {
		return err
	}
	cfg := p.enrollment(client.ChallengeTypeEndorse01)
	cfg.EndorsementRequest = strings.TrimSpace(string(request))
	*p.certURL = ""
	cert, err := acmeClient.RequestEndorsementKeyCertificate(ctx, cfg)
	if err != nil {
		return err
	}
	if err := writePEM(p.opts.path(fileEKCert), pemCert, cert.Raw); err != nil {
		return err
	}

	// The library returns the leaf alone. A CA may issue EK certificates
	// from an intermediate of their own, so its chain is fetched too.
	var issuers []*x509.Certificate
	if *p.certURL != "" {
		chain, err := acmeClient.FetchCertificateWithChain(ctx, *p.certURL, nil)
		if err != nil {
			return fmt.Errorf("chain of the endorsement key certificate: %w", err)
		}
		issuers = chain[min(1, len(chain)):]
	}
	if err := writeCertificates(p.opts.path(fileEKChain), issuers); err != nil {
		return err
	}
	if err := p.device.ProvisionEKCert(cert.Raw); err != nil {
		return err
	}
	_, err = fmt.Fprintf(p.stdout, "endorse-01 issued the endorsement key certificate %q, serial %x\n", cert.Subject, cert.SerialNumber)
	return err
}

// enroll runs enroll-01 with the EK certificate the endorse step installed.
func (p *program) enroll(ctx context.Context) error {
	// Before the order: a TPM that cannot take the IDevID needs none.
	if err := checkIDevIDSlot(p.device.module, p.device.config); err != nil {
		return err
	}
	if _, err := p.device.EKCertificate(); err != nil {
		return errors.Join(errNotEndorsed, err)
	}
	issuers, err := intermediates(p.opts.path(fileEKChain))
	if err != nil {
		return err
	}
	p.device.ekIssuers = issuers
	acmeClient, err := p.client()
	if err != nil {
		return err
	}
	result, err := acmeClient.EnrollDevice(ctx, p.enrollment(client.ChallengeTypeEnroll01))
	if err != nil {
		return err
	}
	if len(p.device.iakPublic) == 0 || len(p.device.idevidPub) == 0 {
		return errNoAttestedID
	}
	err = errors.Join(
		writePEM(p.opts.path(fileIAKPublic), pemPublic, p.device.iakPublic),
		writePEM(p.opts.path(fileIDevIDPub), pemPublic, p.device.idevidPub),
		writePEM(p.opts.path(fileIAKCert), pemCert, result.IAKCertificate.Raw),
		writePEM(p.opts.path(fileIDevIDCert), pemCert, result.IDevIDCertificate.Raw),
		writeCertificates(p.opts.path(fileEnrollChain), result.Chain),
	)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(p.stdout, "enroll-01 issued the IAK certificate %q and the IDevID certificate %q\n",
		result.IAKCertificate.Subject, result.IDevIDCertificate.Subject)
	return err
}

func (p *program) enrollment(challenge client.ChallengeType) *client.EnrollmentConfig {
	return &client.EnrollmentConfig{
		Challenge:  string(challenge),
		IPAddress:  p.opts.identifier,
		Port:       p.opts.port,
		ListenHost: p.opts.listenHost,
		CommonName: p.opts.name,
		TPMModule:  p.device,
	}
}

// client is the ACME client both steps share. Its account key stays in the
// work directory: a later run continues the account, which the external
// account binding was spent on.
func (p *program) client() (*client.Client, error) {
	if p.acme != nil {
		return p.acme, nil
	}
	roots, err := os.ReadFile(p.opts.caFile)
	if err != nil {
		return nil, err
	}
	if !x509.NewCertPool().AppendCertsFromPEM(roots) {
		return nil, fmt.Errorf("%w: %s", errNoCA, p.opts.caFile)
	}
	signer, err := accountKey(p.opts.path(fileAccountKey))
	if err != nil {
		return nil, err
	}
	hmacKey, err := p.opts.eabKey()
	if err != nil {
		return nil, err
	}
	defer clear(hmacKey)

	kv, err := kvadapter.New(xkmsstorage.NewMemory())
	if err != nil {
		return nil, err
	}
	factory, err := acmeobjstore.NewFactoryFromKVStore(kv)
	if err != nil {
		return nil, err
	}
	accounts, err := factory.AccountDAO()
	if err != nil {
		return nil, err
	}
	certificates, err := factory.CertificateDAO()
	if err != nil {
		return nil, err
	}

	cfg := client.DefaultConfig()
	cfg.DirectoryURL = p.opts.directory
	cfg.RequireHTTPS = true
	cfg.SystemCertPool = false
	cfg.RequestServerBundle = false
	cfg.TrustedRoots = []string{string(roots)}
	p.acme, err = client.NewClient(&client.Params{
		AccountSigner:      signer,
		Config:             cfg,
		Logger:             p.logger,
		Storage:            accounts,
		CertificateStorage: certificates,
		EABKeyID:           p.opts.eabKID,
		EABHMACKey:         hmacKey,
	})
	return p.acme, err
}

// eabKey reads the HMAC key of the external account binding. It comes from a
// file, as an argument would show it in the process list, and is never
// printed: a decoding error names the file alone.
func (o *options) eabKey() ([]byte, error) {
	if o.eabKeyFile == "" {
		return nil, nil
	}
	raw, err := os.ReadFile(o.eabKeyFile)
	if err != nil {
		return nil, err
	}
	defer clear(raw)
	text := strings.TrimRight(strings.TrimSpace(string(raw)), "=")
	key, err := base64.RawURLEncoding.DecodeString(text)
	if err != nil {
		return nil, fmt.Errorf("%s is not base64url: %w", o.eabKeyFile, err)
	}
	return key, nil
}

func accountKey(path string) (*ecdsa.PrivateKey, error) {
	raw, err := os.ReadFile(path)
	if err == nil {
		block, _ := pem.Decode(raw)
		if block == nil || block.Type != pemECPrivate {
			return nil, fmt.Errorf("%w: %s", errAccountKey, path)
		}
		return x509.ParseECPrivateKey(block.Bytes)
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, err
	}
	return key, writePEM(path, pemECPrivate, der)
}

func writePEM(path, blockType string, der []byte) error {
	return os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: blockType, Bytes: der}), 0o600)
}

// intermediates returns the PEM of the certificates in the file at path that
// are not self-signed: the server has its own copy of the root it trusts. A
// file that is absent holds none.
func intermediates(path string) ([]byte, error) {
	rest, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []byte
	for {
		var block *pem.Block
		if block, rest = pem.Decode(rest); block == nil {
			return out, nil
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		if !bytes.Equal(cert.RawIssuer, cert.RawSubject) {
			out = append(out, pem.EncodeToMemory(block)...)
		}
	}
}

func writeCertificates(path string, certs []*x509.Certificate) error {
	var out []byte
	for _, cert := range certs {
		out = append(out, pem.EncodeToMemory(&pem.Block{Type: pemCert, Bytes: cert.Raw})...)
	}
	return os.WriteFile(path, out, 0o600)
}

// certURLHandler keeps the certificate URL the client library logs when
// endorse-01 issued: the library returns the leaf without its chain, and that
// URL is where the chain is served. Without it the chain file stays empty,
// and a certificate below an intermediate then fails its check.
type certURLHandler struct {
	slog.Handler
	url *string
}

func (h *certURLHandler) Handle(ctx context.Context, record slog.Record) error {
	record.Attrs(func(attr slog.Attr) bool {
		if attr.Key == "cert_url" {
			*h.url = attr.Value.String()
		}
		return true
	})
	return h.Handler.Handle(ctx, record)
}

func (h *certURLHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	return &certURLHandler{Handler: h.Handler.WithAttrs(attrs), url: h.url}
}

func (h *certURLHandler) WithGroup(name string) slog.Handler {
	return &certURLHandler{Handler: h.Handler.WithGroup(name), url: h.url}
}
