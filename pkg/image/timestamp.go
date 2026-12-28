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

package image

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"math/big"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/jeremyhahn/go-xkms/internal/cms"
	"github.com/jeremyhahn/go-xkms/pkg/errs"
)

const (
	// DefaultTimestampTimeout bounds one TSA request.
	DefaultTimestampTimeout = 30 * time.Second

	// maxTimestampSize bounds a TimeStampResp read.
	maxTimestampSize = 1 << 20

	// nonceBits is the size of a timestamp request's random nonce.
	nonceBits = 64

	// pkiStatusGranted and pkiStatusGrantedWithMods are the RFC 3161
	// statuses that carry a token.
	pkiStatusGranted         = 0
	pkiStatusGrantedWithMods = 1
)

var (
	oidTSTInfo     = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 1, 4}
	oidExtKeyUsage = asn1.ObjectIdentifier{2, 5, 29, 37}
)

// Timestamper obtains an RFC 3161 timestamp over data and returns the DER
// TimeStampResp.
type Timestamper interface {
	Timestamp(ctx context.Context, data []byte) ([]byte, error)
}

// RFC3161Client is a Timestamper that asks an RFC 3161 timestamp
// authority over HTTP. The answer is signed, so plain http TSAs are fine.
type RFC3161Client struct {
	url  string
	http *http.Client
}

// TimestampInfo describes a verified RFC 3161 timestamp.
type TimestampInfo struct {
	// Time is the token's genTime.
	Time time.Time

	// SerialNumber is the token's serial number.
	SerialNumber *big.Int

	// Certificate is the TSA certificate that signed the token.
	Certificate *x509.Certificate
}

// timeStampReq is RFC 3161's TimeStampReq.
type timeStampReq struct {
	Version        int
	MessageImprint messageImprint
	ReqPolicy      asn1.ObjectIdentifier `asn1:"optional"`
	Nonce          *big.Int              `asn1:"optional"`
	CertReq        bool                  `asn1:"optional,default:false"`
	Extensions     []pkix.Extension      `asn1:"optional,tag:0"`
}

type messageImprint struct {
	HashAlgorithm pkix.AlgorithmIdentifier
	HashedMessage []byte
}

// timeStampResp is RFC 3161's TimeStampResp.
type timeStampResp struct {
	Status         pkiStatusInfo
	TimeStampToken asn1.RawValue `asn1:"optional"`
}

type pkiStatusInfo struct {
	Status       int
	StatusString []string       `asn1:"optional"`
	FailInfo     asn1.BitString `asn1:"optional"`
}

// tstInfo is RFC 3161's TSTInfo.
type tstInfo struct {
	Version        int
	Policy         asn1.ObjectIdentifier
	MessageImprint messageImprint
	SerialNumber   *big.Int
	GenTime        time.Time        `asn1:"generalized"`
	Accuracy       accuracy         `asn1:"optional"`
	Ordering       bool             `asn1:"optional,default:false"`
	Nonce          *big.Int         `asn1:"optional"`
	TSA            asn1.RawValue    `asn1:"optional,explicit,tag:0"`
	Extensions     []pkix.Extension `asn1:"optional,tag:1"`
}

type accuracy struct {
	Seconds int `asn1:"optional"`
	Millis  int `asn1:"optional,tag:0"`
	Micros  int `asn1:"optional,tag:1"`
}

// timestampToken is a decoded timestamp token.
type timestampToken struct {
	info       tstInfo
	signedData *cms.SignedData
}

// NewRFC3161Client returns a client of the TSA at tsaURL, an http or https
// URL. A nil httpClient uses one bounded by DefaultTimestampTimeout.
func NewRFC3161Client(tsaURL string, httpClient *http.Client) (*RFC3161Client, error) {
	parsed, err := url.Parse(tsaURL)
	if err != nil {
		return nil, &errs.Joined{Lead: ErrTimestampURLInvalid, Cause: err}
	}
	if (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
		return nil, &errs.Detail{Err: ErrTimestampURLInvalid, Detail: strconv.Quote(tsaURL)}
	}
	if httpClient == nil {
		httpClient = &http.Client{Timeout: DefaultTimestampTimeout}
	}
	return &RFC3161Client{url: parsed.String(), http: httpClient}, nil
}

// Timestamp asks the TSA for a timestamp over the SHA-256 digest of data,
// with a random nonce and the TSA certificate requested, checks the answer
// covers data and the nonce, and returns the DER TimeStampResp.
func (c *RFC3161Client) Timestamp(ctx context.Context, data []byte) ([]byte, error) {
	if len(data) == 0 {
		return nil, ErrTimestampDataRequired
	}
	nonce, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), nonceBits))
	if err != nil {
		return nil, &errs.Joined{Lead: ErrTimestampFailed, Detail: "nonce", Cause: err}
	}
	query, err := asn1.Marshal(timeStampReq{
		Version: 1,
		MessageImprint: messageImprint{
			HashAlgorithm: pkix.AlgorithmIdentifier{Algorithm: cms.OIDSHA256},
			HashedMessage: sha256Sum(data),
		},
		Nonce:   nonce,
		CertReq: true,
	})
	if err != nil {
		return nil, &errs.Joined{Lead: ErrEncodingFailed, Cause: err}
	}

	response, err := c.post(ctx, query)
	if err != nil {
		return nil, err
	}
	token, err := parseTimestampResponse(response)
	if err != nil {
		return nil, err
	}
	if err := token.covers(data); err != nil {
		return nil, err
	}
	if token.info.Nonce == nil || token.info.Nonce.Cmp(nonce) != 0 {
		return nil, &errs.Detail{Err: ErrTimestampMismatch, Detail: "nonce"}
	}
	return response, nil
}

// post sends a DER TimeStampReq and returns the answer body.
func (c *RFC3161Client) post(ctx context.Context, query []byte) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.url, bytes.NewReader(query))
	if err != nil {
		return nil, &errs.Joined{Lead: ErrTimestampFailed, Cause: err}
	}
	req.Header.Set("Content-Type", "application/timestamp-query")
	req.Header.Set("Accept", "application/timestamp-reply")
	req.Header.Set("User-Agent", DefaultUserAgent)

	resp, err := c.http.Do(req)
	if err != nil {
		return nil, &errs.Joined{Lead: ErrTimestampFailed, Cause: err}
	}
	body, err := readBody(resp, maxTimestampSize)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, &errs.Detail{Err: ErrTimestampFailed, Detail: resp.Status}
	}
	return body, nil
}

// VerifyTimestamp verifies that response, a DER TimeStampResp, is a
// granted timestamp over data whose token signature verifies and whose TSA
// certificate chains to roots for timestamping at the token's genTime.
func VerifyTimestamp(response, data []byte, roots *x509.CertPool) (*TimestampInfo, error) {
	if roots == nil {
		return nil, ErrTimestampRootsRequired
	}
	if len(data) == 0 {
		return nil, ErrTimestampDataRequired
	}
	token, err := parseTimestampResponse(response)
	if err != nil {
		return nil, err
	}
	if err := token.covers(data); err != nil {
		return nil, err
	}
	signer, certificates, err := token.signedData.Verify(cms.VerifyOptions{})
	if err != nil {
		return nil, timestampError(err)
	}
	if err := checkTimestampingUsage(signer); err != nil {
		return nil, err
	}

	intermediates := x509.NewCertPool()
	for _, certificate := range certificates {
		intermediates.AddCert(certificate)
	}
	if _, err := signer.Verify(x509.VerifyOptions{
		Roots:         roots,
		Intermediates: intermediates,
		CurrentTime:   token.info.GenTime,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageTimeStamping},
	}); err != nil {
		return nil, &errs.Joined{Lead: ErrTimestampUntrusted, Cause: err}
	}
	return &TimestampInfo{Time: token.info.GenTime, SerialNumber: token.info.SerialNumber, Certificate: signer}, nil
}

// checkTimestampingUsage enforces RFC 3161 section 2.3 on the TSA
// certificate: its extended key usage extension lists id-kp-timeStamping
// and nothing else, and is marked critical. x509.Verify alone accepts a
// certificate with no extended key usage at all.
func checkTimestampingUsage(certificate *x509.Certificate) error {
	if len(certificate.ExtKeyUsage) != 1 || certificate.ExtKeyUsage[0] != x509.ExtKeyUsageTimeStamping ||
		len(certificate.UnknownExtKeyUsage) != 0 {
		return ErrTimestampExtKeyUsage
	}
	for _, extension := range certificate.Extensions {
		if extension.Id.Equal(oidExtKeyUsage) && extension.Critical {
			return nil
		}
	}
	return ErrTimestampExtKeyUsage
}

// parseTimestampResponse decodes a granted TimeStampResp down to its
// TSTInfo.
func parseTimestampResponse(response []byte) (*timestampToken, error) {
	var resp timeStampResp
	if err := unmarshalDER(response, &resp, "TimeStampResp"); err != nil {
		return nil, err
	}
	if status := resp.Status.Status; status != pkiStatusGranted && status != pkiStatusGrantedWithMods {
		detail := "status " + strconv.Itoa(status)
		if len(resp.Status.StatusString) > 0 {
			detail += ": " + strings.Join(resp.Status.StatusString, "; ")
		}
		return nil, &errs.Detail{Err: ErrTimestampRejected, Detail: detail}
	}
	if len(resp.TimeStampToken.FullBytes) == 0 {
		return nil, &errs.Detail{Err: ErrInvalidTimestamp, Detail: "no timestamp token"}
	}

	signedData, err := cms.Parse(resp.TimeStampToken.FullBytes)
	if err != nil {
		return nil, timestampError(err)
	}
	encapsulated := signedData.EncapContentInfo
	if !encapsulated.EContentType.Equal(oidTSTInfo) {
		return nil, &errs.Detail{Err: ErrInvalidTimestamp, Detail: "encapsulated content type " + encapsulated.EContentType.String()}
	}
	token := &timestampToken{signedData: signedData}
	if err := unmarshalDER(encapsulated.EContent, &token.info, "TSTInfo"); err != nil {
		return nil, err
	}
	return token, nil
}

// covers returns nil when the token's message imprint is data's digest.
func (t *timestampToken) covers(data []byte) error {
	imprint := t.info.MessageImprint
	algorithm, ok := cms.DigestByOID(imprint.HashAlgorithm.Algorithm)
	if !ok {
		return &errs.Detail{Err: ErrUnsupportedAlgorithm, Detail: "imprint " + imprint.HashAlgorithm.Algorithm.String()}
	}
	if !bytes.Equal(algorithm.Sum(data), imprint.HashedMessage) {
		return &errs.Detail{Err: ErrTimestampMismatch, Detail: "message imprint"}
	}
	return nil
}

// unmarshalDER decodes data, named what in errors, into value and refuses
// trailing bytes.
func unmarshalDER(data []byte, value any, what string) error {
	if err := cms.Unmarshal(data, value, what); err != nil {
		return timestampError(err)
	}
	return nil
}

// timestampError returns err, which package cms returned, with this package's
// error for the reason in place of that package's.
func timestampError(err error) error {
	reason := ErrInvalidTimestamp
	switch {
	case errors.Is(err, cms.ErrUnsupportedAlgorithm):
		reason = ErrUnsupportedAlgorithm
	case errors.Is(err, cms.ErrSignatureInvalid):
		reason = ErrTimestampSignatureInvalid
	}
	var joined *errs.Joined
	if errors.As(err, &joined) {
		return &errs.Joined{Lead: reason, Detail: joined.Detail, Cause: joined.Cause}
	}
	var detail *errs.Detail
	if errors.As(err, &detail) {
		return &errs.Detail{Err: reason, Detail: detail.Detail}
	}
	return &errs.Joined{Lead: reason, Cause: err}
}
