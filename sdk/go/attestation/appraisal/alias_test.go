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

package appraisal

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"

	xkmsappraisal "github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal"
)

// typeOf returns the reflect.Type of T, interfaces included.
func typeOf[T any]() reflect.Type {
	return reflect.TypeOf((*T)(nil)).Elem()
}

// aliasTypes declares each exported appraisal type with its alias here.
var aliasTypes = []struct {
	source string
	alias  reflect.Type
	want   reflect.Type
}{
	{"AKIntermediateError", typeOf[AKIntermediateError](), typeOf[xkmsappraisal.AKIntermediateError]()},
	{"AppraisalCheck", typeOf[AppraisalCheck](), typeOf[xkmsappraisal.AppraisalCheck]()},
	{"AppraisalOutcome", typeOf[AppraisalOutcome](), typeOf[xkmsappraisal.AppraisalOutcome]()},
	{"AppraiseQuoteRequest", typeOf[AppraiseQuoteRequest](), typeOf[xkmsappraisal.AppraiseQuoteRequest]()},
	{"Appraiser", typeOf[Appraiser](), typeOf[xkmsappraisal.Appraiser]()},
	{"AtomicResultStore", typeOf[AtomicResultStore](), typeOf[xkmsappraisal.AtomicResultStore]()},
	{"AttestationResult", typeOf[AttestationResult](), typeOf[xkmsappraisal.AttestationResult]()},
	{"ConfigError", typeOf[ConfigError](), typeOf[xkmsappraisal.ConfigError]()},
	{"ContainerEvidence", typeOf[ContainerEvidence](), typeOf[xkmsappraisal.ContainerEvidence]()},
	{"DAOResultStore", typeOf[DAOResultStore](), typeOf[xkmsappraisal.DAOResultStore]()},
	{"DeleteEndorsementRequest", typeOf[DeleteEndorsementRequest](), typeOf[xkmsappraisal.DeleteEndorsementRequest]()},
	{"DeleteReferenceValuesRequest", typeOf[DeleteReferenceValuesRequest](), typeOf[xkmsappraisal.DeleteReferenceValuesRequest]()},
	{"DeleteSigningKeyBindingRequest", typeOf[DeleteSigningKeyBindingRequest](), typeOf[xkmsappraisal.DeleteSigningKeyBindingRequest]()},
	{"Endorsement", typeOf[Endorsement](), typeOf[xkmsappraisal.Endorsement]()},
	{"EndorsementInvalidError", typeOf[EndorsementInvalidError](), typeOf[xkmsappraisal.EndorsementInvalidError]()},
	{"EndorsementKind", typeOf[EndorsementKind](), typeOf[xkmsappraisal.EndorsementKind]()},
	{"EvidenceRefusedError", typeOf[EvidenceRefusedError](), typeOf[xkmsappraisal.EvidenceRefusedError]()},
	{"GetReferenceValuesRequest", typeOf[GetReferenceValuesRequest](), typeOf[xkmsappraisal.GetReferenceValuesRequest]()},
	{"GetSigningKeyBindingRequest", typeOf[GetSigningKeyBindingRequest](), typeOf[xkmsappraisal.GetSigningKeyBindingRequest]()},
	{"HostAppraisal", typeOf[HostAppraisal](), typeOf[xkmsappraisal.HostAppraisal]()},
	{"HostAppraisalError", typeOf[HostAppraisalError](), typeOf[xkmsappraisal.HostAppraisalError]()},
	{"HostAppraisalFailure", typeOf[HostAppraisalFailure](), typeOf[xkmsappraisal.HostAppraisalFailure]()},
	{"HostEvidence", typeOf[HostEvidence](), typeOf[xkmsappraisal.HostEvidence]()},
	{"LaunchEntry", typeOf[LaunchEntry](), typeOf[xkmsappraisal.LaunchEntry]()},
	{"LaunchNotApprovedError", typeOf[LaunchNotApprovedError](), typeOf[xkmsappraisal.LaunchNotApprovedError]()},
	{"LaunchPolicy", typeOf[LaunchPolicy](), typeOf[xkmsappraisal.LaunchPolicy]()},
	{"ListEndorsementsRequest", typeOf[ListEndorsementsRequest](), typeOf[xkmsappraisal.ListEndorsementsRequest]()},
	{"ListEndorsementsResponse", typeOf[ListEndorsementsResponse](), typeOf[xkmsappraisal.ListEndorsementsResponse]()},
	{"ListReferenceValuesResponse", typeOf[ListReferenceValuesResponse](), typeOf[xkmsappraisal.ListReferenceValuesResponse]()},
	{"ListSigningKeyBindingsResponse", typeOf[ListSigningKeyBindingsResponse](), typeOf[xkmsappraisal.ListSigningKeyBindingsResponse]()},
	{"MeasurementLog", typeOf[MeasurementLog](), typeOf[xkmsappraisal.MeasurementLog]()},
	{"MeasurementLogEntry", typeOf[MeasurementLogEntry](), typeOf[xkmsappraisal.MeasurementLogEntry]()},
	{"IMAMeasurements", typeOf[IMAMeasurements](), typeOf[xkmsappraisal.IMAMeasurements]()},
	{"MeasurementLogError", typeOf[MeasurementLogError](), typeOf[xkmsappraisal.MeasurementLogError]()},
	{"NameError", typeOf[NameError](), typeOf[xkmsappraisal.NameError]()},
	{"Option", typeOf[Option](), typeOf[xkmsappraisal.Option]()},
	{"PCRBankUnavailableError", typeOf[PCRBankUnavailableError](), typeOf[xkmsappraisal.PCRBankUnavailableError]()},
	{"PCRDivergence", typeOf[PCRDivergence](), typeOf[xkmsappraisal.PCRDivergence]()},
	{"Placement", typeOf[Placement](), typeOf[xkmsappraisal.Placement]()},
	{"PolicyException", typeOf[PolicyException](), typeOf[xkmsappraisal.PolicyException]()},
	{"PutEndorsementRequest", typeOf[PutEndorsementRequest](), typeOf[xkmsappraisal.PutEndorsementRequest]()},
	{"PutReferenceValuesRequest", typeOf[PutReferenceValuesRequest](), typeOf[xkmsappraisal.PutReferenceValuesRequest]()},
	{"QuoteBindingError", typeOf[QuoteBindingError](), typeOf[xkmsappraisal.QuoteBindingError]()},
	{"QuotedPCRDigestMismatchError", typeOf[QuotedPCRDigestMismatchError](), typeOf[xkmsappraisal.QuotedPCRDigestMismatchError]()},
	{"RecordNotFoundError", typeOf[RecordNotFoundError](), typeOf[xkmsappraisal.RecordNotFoundError]()},
	{"ReferenceBankUncoveredError", typeOf[ReferenceBankUncoveredError](), typeOf[xkmsappraisal.ReferenceBankUncoveredError]()},
	{"ReferenceValues", typeOf[ReferenceValues](), typeOf[xkmsappraisal.ReferenceValues]()},
	{"ReferenceValuesRejectedError", typeOf[ReferenceValuesRejectedError](), typeOf[xkmsappraisal.ReferenceValuesRejectedError]()},
	{"RemoteEvidenceRefusedError", typeOf[RemoteEvidenceRefusedError](), typeOf[xkmsappraisal.RemoteEvidenceRefusedError]()},
	{"RepositoryError", typeOf[RepositoryError](), typeOf[xkmsappraisal.RepositoryError]()},
	{"ResolveSigningKeyRequest", typeOf[ResolveSigningKeyRequest](), typeOf[xkmsappraisal.ResolveSigningKeyRequest]()},
	{"ResultIssuer", typeOf[ResultIssuer](), typeOf[xkmsappraisal.ResultIssuer]()},
	{"SignReleaseCoRIMRequest", typeOf[SignReleaseCoRIMRequest](), typeOf[xkmsappraisal.SignReleaseCoRIMRequest]()},
	{"SignReleaseCoRIMResponse", typeOf[SignReleaseCoRIMResponse](), typeOf[xkmsappraisal.SignReleaseCoRIMResponse]()},
	{"QuoteClock", typeOf[QuoteClock](), typeOf[xkmsappraisal.QuoteClock]()},
	{"ResultRecord", typeOf[ResultRecord](), typeOf[xkmsappraisal.ResultRecord]()},
	{"ResultStore", typeOf[ResultStore](), typeOf[xkmsappraisal.ResultStore]()},
	{"Results", typeOf[Results](), typeOf[xkmsappraisal.Results]()},
	{"SetSigningKeyBindingRequest", typeOf[SetSigningKeyBindingRequest](), typeOf[xkmsappraisal.SetSigningKeyBindingRequest]()},
	{"SignerRefusedError", typeOf[SignerRefusedError](), typeOf[xkmsappraisal.SignerRefusedError]()},
	{"SigningKeyBinding", typeOf[SigningKeyBinding](), typeOf[xkmsappraisal.SigningKeyBinding]()},
	{"SigningKeyError", typeOf[SigningKeyError](), typeOf[xkmsappraisal.SigningKeyError]()},
	{"SigningKeyResolution", typeOf[SigningKeyResolution](), typeOf[xkmsappraisal.SigningKeyResolution]()},
	{"SigningKeySource", typeOf[SigningKeySource](), typeOf[xkmsappraisal.SigningKeySource]()},
	{"StageClaim", typeOf[StageClaim](), typeOf[xkmsappraisal.StageClaim]()},
	{"StageList", typeOf[StageList](), typeOf[xkmsappraisal.StageList]()},
	{"Store", typeOf[Store](), typeOf[xkmsappraisal.Store]()},
	{"StoreConfig", typeOf[StoreConfig](), typeOf[xkmsappraisal.StoreConfig]()},
	{"StoreError", typeOf[StoreError](), typeOf[xkmsappraisal.StoreError]()},
	{"TenantEndorsementIntermediates", typeOf[TenantEndorsementIntermediates](), typeOf[xkmsappraisal.TenantEndorsementIntermediates]()},
	{"TenantError", typeOf[TenantError](), typeOf[xkmsappraisal.TenantError]()},
	{"TenantSigningKeys", typeOf[TenantSigningKeys](), typeOf[xkmsappraisal.TenantSigningKeys]()},
	{"TrustLevel", typeOf[TrustLevel](), typeOf[xkmsappraisal.TrustLevel]()},
}

// aliasFuncs declares each exported appraisal function with its re-export
// here.
var aliasFuncs = []struct {
	source string
	alias  any
	want   any
}{
	{"AttestationSubject", AttestationSubject, xkmsappraisal.AttestationSubject},
	{"CheckIMALogAcknowledged", CheckIMALogAcknowledged, xkmsappraisal.CheckIMALogAcknowledged},
	{"LaunchLogEntry", LaunchLogEntry, xkmsappraisal.LaunchLogEntry},
	{"LaunchMeasurementRecord", LaunchMeasurementRecord, xkmsappraisal.LaunchMeasurementRecord},
	{"LayerResultID", LayerResultID, xkmsappraisal.LayerResultID},
	{"NewAppraiser", NewAppraiser, xkmsappraisal.NewAppraiser},
	{"NewDAOResultStore", NewDAOResultStore, xkmsappraisal.NewDAOResultStore},
	{"NewMeasurementLog", NewMeasurementLog, xkmsappraisal.NewMeasurementLog},
	{"NewResults", NewResults, xkmsappraisal.NewResults},
	{"NewStore", NewStore, xkmsappraisal.NewStore},
	{"ReplayMeasurementLog", ReplayMeasurementLog, xkmsappraisal.ReplayMeasurementLog},
	{"ValidateName", ValidateName, xkmsappraisal.ValidateName},
	{"ValidateRepository", ValidateRepository, xkmsappraisal.ValidateRepository},
	{"VerifyMeasurementLog", VerifyMeasurementLog, xkmsappraisal.VerifyMeasurementLog},
	{"WithClock", WithClock, xkmsappraisal.WithClock},
	{"WithEndorsementIntermediate", WithEndorsementIntermediate, xkmsappraisal.WithEndorsementIntermediate},
	{"WithFormats", WithFormats, xkmsappraisal.WithFormats},
	{"WithLaunchRegisters", WithLaunchRegisters, xkmsappraisal.WithLaunchRegisters},
	{"WithPlacementKeys", WithPlacementKeys, xkmsappraisal.WithPlacementKeys},
	{"WithPlatformRoots", WithPlatformRoots, xkmsappraisal.WithPlatformRoots},
	{"WithResultIssuer", WithResultIssuer, xkmsappraisal.WithResultIssuer},
	{"WithResults", WithResults, xkmsappraisal.WithResults},
	{"WithSigningKeySource", WithSigningKeySource, xkmsappraisal.WithSigningKeySource},
	{"WithTenantEndorsementIntermediates", WithTenantEndorsementIntermediates, xkmsappraisal.WithTenantEndorsementIntermediates},
}

// aliasValues declares each exported appraisal constant and error variable
// with its re-export here.
var aliasValues = []struct {
	source string
	alias  any
	want   any
}{
	{"AppraisalAbsent", AppraisalAbsent, xkmsappraisal.AppraisalAbsent},
	{"AppraisalCheckAKCertificate", AppraisalCheckAKCertificate, xkmsappraisal.AppraisalCheckAKCertificate},
	{"AppraisalCheckAndroidKey", AppraisalCheckAndroidKey, xkmsappraisal.AppraisalCheckAndroidKey},
	{"AppraisalCheckBaseline", AppraisalCheckBaseline, xkmsappraisal.AppraisalCheckBaseline},
	{"AppraisalCheckEKCertificate", AppraisalCheckEKCertificate, xkmsappraisal.AppraisalCheckEKCertificate},
	{"AppraisalCheckEventLog", AppraisalCheckEventLog, xkmsappraisal.AppraisalCheckEventLog},
	{"AppraisalCheckLaunchLog", AppraisalCheckLaunchLog, xkmsappraisal.AppraisalCheckLaunchLog},
	{"AppraisalCheckIMALog", AppraisalCheckIMALog, xkmsappraisal.AppraisalCheckIMALog},
	{"AppraisalCheckQuote", AppraisalCheckQuote, xkmsappraisal.AppraisalCheckQuote},
	{"AppraisalForged", AppraisalForged, xkmsappraisal.AppraisalForged},
	{"AppraisalPass", AppraisalPass, xkmsappraisal.AppraisalPass},
	{"AppraisalSkipped", AppraisalSkipped, xkmsappraisal.AppraisalSkipped},
	{"BaselineSourceSigned", BaselineSourceSigned, xkmsappraisal.BaselineSourceSigned},
	{"DatabaseName", DatabaseName, xkmsappraisal.DatabaseName},
	{"EndorsementAKRoot", EndorsementAKRoot, xkmsappraisal.EndorsementAKRoot},
	{"EndorsementAndroidRoot", EndorsementAndroidRoot, xkmsappraisal.EndorsementAndroidRoot},
	{"EndorsementEKRoot", EndorsementEKRoot, xkmsappraisal.EndorsementEKRoot},
	{"EndorsementReferenceSigner", EndorsementReferenceSigner, xkmsappraisal.EndorsementReferenceSigner},
	{"ErrEndorsementInvalid", ErrEndorsementInvalid, xkmsappraisal.ErrEndorsementInvalid},
	{"ErrEvidenceRefused", ErrEvidenceRefused, xkmsappraisal.ErrEvidenceRefused},
	{"ErrHostNotVerified", ErrHostNotVerified, xkmsappraisal.ErrHostNotVerified},
	{"ErrInvalidAKIntermediate", ErrInvalidAKIntermediate, xkmsappraisal.ErrInvalidAKIntermediate},
	{"ErrInvalidConfig", ErrInvalidConfig, xkmsappraisal.ErrInvalidConfig},
	{"ErrInvalidName", ErrInvalidName, xkmsappraisal.ErrInvalidName},
	{"ErrInvalidRepository", ErrInvalidRepository, xkmsappraisal.ErrInvalidRepository},
	{"ErrInvalidSigningKey", ErrInvalidSigningKey, xkmsappraisal.ErrInvalidSigningKey},
	{"ErrInvalidTenant", ErrInvalidTenant, xkmsappraisal.ErrInvalidTenant},
	{"ErrMeasurementRegisterNotReset", ErrMeasurementRegisterNotReset, xkmsappraisal.ErrMeasurementRegisterNotReset},
	{"ErrIMALogIgnored", ErrIMALogIgnored, xkmsappraisal.ErrIMALogIgnored},
	{"ErrIMALogVerdictContradicted", ErrIMALogVerdictContradicted, xkmsappraisal.ErrIMALogVerdictContradicted},
	{"ErrNilRequest", ErrNilRequest, xkmsappraisal.ErrNilRequest},
	{"ErrPCRBankUnavailable", ErrPCRBankUnavailable, xkmsappraisal.ErrPCRBankUnavailable},
	{"ErrPCRMismatch", ErrPCRMismatch, xkmsappraisal.ErrPCRMismatch},
	{"ErrQuoteNotBound", ErrQuoteNotBound, xkmsappraisal.ErrQuoteNotBound},
	{"ErrQuotedPCRDigestMismatch", ErrQuotedPCRDigestMismatch, xkmsappraisal.ErrQuotedPCRDigestMismatch},
	{"ErrRecordNotFound", ErrRecordNotFound, xkmsappraisal.ErrRecordNotFound},
	{"ErrReferenceBankUncovered", ErrReferenceBankUncovered, xkmsappraisal.ErrReferenceBankUncovered},
	{"ErrReferenceValuesRejected", ErrReferenceValuesRejected, xkmsappraisal.ErrReferenceValuesRejected},
	{"ErrResultContended", ErrResultContended, xkmsappraisal.ErrResultContended},
	{"ErrResultExists", ErrResultExists, xkmsappraisal.ErrResultExists},
	{"ErrResultKeepNotAtomic", ErrResultKeepNotAtomic, xkmsappraisal.ErrResultKeepNotAtomic},
	{"ErrResultsConfig", ErrResultsConfig, xkmsappraisal.ErrResultsConfig},
	{"ErrSigningKeyRefused", ErrSigningKeyRefused, xkmsappraisal.ErrSigningKeyRefused},
	{"ErrStoreUnavailable", ErrStoreUnavailable, xkmsappraisal.ErrStoreUnavailable},
	{"ErrUnsupportedResultFormat", ErrUnsupportedResultFormat, xkmsappraisal.ErrUnsupportedResultFormat},
	{"EvidenceRefusedCode", EvidenceRefusedCode, xkmsappraisal.EvidenceRefusedCode},
	{"LaunchCoverageSinceBoot", LaunchCoverageSinceBoot, xkmsappraisal.LaunchCoverageSinceBoot},
	{"LaunchCoverageSinceReset", LaunchCoverageSinceReset, xkmsappraisal.LaunchCoverageSinceReset},
	{"LaunchCoverageUnproven", LaunchCoverageUnproven, xkmsappraisal.LaunchCoverageUnproven},
	{"LaunchLogFormat", LaunchLogFormat, xkmsappraisal.LaunchLogFormat},
	{"MeasurementLogAnchor", MeasurementLogAnchor, xkmsappraisal.MeasurementLogAnchor},
	{"MeasurementLogLaunch", MeasurementLogLaunch, xkmsappraisal.MeasurementLogLaunch},
	{"PlatformClassTPM", PlatformClassTPM, xkmsappraisal.PlatformClassTPM},
	{"PolicyExceptionAllowUnsigned", PolicyExceptionAllowUnsigned, xkmsappraisal.PolicyExceptionAllowUnsigned},
	{"ReleaseSigningKeyID", ReleaseSigningKeyID, xkmsappraisal.ReleaseSigningKeyID},
	{"ResultFormatVersion", ResultFormatVersion, xkmsappraisal.ResultFormatVersion},
	{"StageAbsent", StageAbsent, xkmsappraisal.StageAbsent},
	{"StageEndorsed", StageEndorsed, xkmsappraisal.StageEndorsed},
	{"StageMeasured", StageMeasured, xkmsappraisal.StageMeasured},
	{"StageUnclassified", StageUnclassified, xkmsappraisal.StageUnclassified},
	{"StageUnlisted", StageUnlisted, xkmsappraisal.StageUnlisted},
	{"UEFIStageCommandLine", UEFIStageCommandLine, xkmsappraisal.UEFIStageCommandLine},
	{"UEFIStageFirmware", UEFIStageFirmware, xkmsappraisal.UEFIStageFirmware},
	{"UEFIStageFirstMeasurement", UEFIStageFirstMeasurement, xkmsappraisal.UEFIStageFirstMeasurement},
	{"UEFIStageForbiddenDB", UEFIStageForbiddenDB, xkmsappraisal.UEFIStageForbiddenDB},
	{"UEFIStageInitrd", UEFIStageInitrd, xkmsappraisal.UEFIStageInitrd},
	{"UEFIStageKernel", UEFIStageKernel, xkmsappraisal.UEFIStageKernel},
	{"UEFIStageKeyExchangeKey", UEFIStageKeyExchangeKey, xkmsappraisal.UEFIStageKeyExchangeKey},
	{"UEFIStageOptionROM", UEFIStageOptionROM, xkmsappraisal.UEFIStageOptionROM},
	{"UEFIStagePCRPolicySigner", UEFIStagePCRPolicySigner, xkmsappraisal.UEFIStagePCRPolicySigner},
	{"UEFIStagePlatformKey", UEFIStagePlatformKey, xkmsappraisal.UEFIStagePlatformKey},
	{"UEFIStageSectionPrefix", UEFIStageSectionPrefix, xkmsappraisal.UEFIStageSectionPrefix},
	{"UEFIStageSecureBoot", UEFIStageSecureBoot, xkmsappraisal.UEFIStageSecureBoot},
	{"UEFIStageSecureBootAuthority", UEFIStageSecureBootAuthority, xkmsappraisal.UEFIStageSecureBootAuthority},
	{"UEFIStageSecureBootConfig", UEFIStageSecureBootConfig, xkmsappraisal.UEFIStageSecureBootConfig},
	{"UEFIStageSignatureDB", UEFIStageSignatureDB, xkmsappraisal.UEFIStageSignatureDB},
	{"UEFIStageUnifiedKernelImage", UEFIStageUnifiedKernelImage, xkmsappraisal.UEFIStageUnifiedKernelImage},
	{"TrustLevelAttested", TrustLevelAttested, xkmsappraisal.TrustLevelAttested},
	{"TrustLevelDefault", TrustLevelDefault, xkmsappraisal.TrustLevelDefault},
	{"TrustLevelMeasured", TrustLevelMeasured, xkmsappraisal.TrustLevelMeasured},
	{"TrustLevelNone", TrustLevelNone, xkmsappraisal.TrustLevelNone},
	{"TrustLevelPinned", TrustLevelPinned, xkmsappraisal.TrustLevelPinned},
}

// serverOnly names the exports of pkg/attestation/appraisal that stay
// inside the server: helpers its own appraisers (vtpmappraisal) share, not
// part of the surface a host builds on.
var serverOnly = map[string]bool{}

// sdkDeclared returns the top-level names declared in the non-test files of
// the given directory.
func sdkDeclared(t *testing.T, dir string) map[string]bool {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read %s: %v", dir, err)
	}
	declared := map[string]bool{}
	fset := token.NewFileSet()
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(fset, filepath.Join(dir, name), nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatalf("parse %s: %v", name, err)
		}
		for _, decl := range file.Decls {
			switch d := decl.(type) {
			case *ast.FuncDecl:
				if d.Recv == nil {
					declared[d.Name.Name] = true
				}
			case *ast.GenDecl:
				for _, spec := range d.Specs {
					switch s := spec.(type) {
					case *ast.TypeSpec:
						declared[s.Name.Name] = true
					case *ast.ValueSpec:
						for _, ident := range s.Names {
							declared[ident.Name] = true
						}
					}
				}
			}
		}
	}
	return declared
}

// The server-only helpers have no SDK name: neither this package nor the
// sdk/go root (whose appraisal names carry an Attestation prefix) declares
// one.
func TestAppraisalServerOnlyNotReExported(t *testing.T) {
	here := sdkDeclared(t, ".")
	root := sdkDeclared(t, filepath.Join("..", ".."))
	for source := range serverOnly {
		if here[source] {
			t.Errorf("sdk/go/attestation/appraisal declares server-only %s", source)
		}
		if root["Attestation"+source] {
			t.Errorf("sdk/go declares server-only Attestation%s", source)
		}
	}
}

// serverOnlyMethods names methods the server's appraisers share that the
// Appraiser alias must not carry: the SPEC row virtual-tpm-appraisal has
// the verifier apply platform trust-root withdrawals and names no public
// operation that enumerates them (#3481).
var serverOnlyMethods = []string{"WithdrawnPlatformRoots"}

// The Appraiser alias exposes no method of the server-only list, nor any
// method returning a fingerprint set: the method set is read by
// reflection, which the top-level declaration scan above cannot see.
func TestAppraiserAliasExposesNoWithdrawalSet(t *testing.T) {
	fingerprints := reflect.TypeOf(map[string]struct{}{})
	for _, typ := range []reflect.Type{reflect.TypeOf(Appraiser{}), reflect.TypeOf(&Appraiser{})} {
		for _, name := range serverOnlyMethods {
			if _, ok := typ.MethodByName(name); ok {
				t.Errorf("%s exposes server-only method %s", typ, name)
			}
		}
		for i := 0; i < typ.NumMethod(); i++ {
			m := typ.Method(i)
			for j := 0; j < m.Type.NumOut(); j++ {
				if m.Type.Out(j) == fingerprints {
					t.Errorf("%s.%s returns a fingerprint set", typ, m.Name)
				}
			}
		}
	}
}

// sourceExports returns the exported top-level types, and the other exported
// top-level names (functions, constants, variables), declared in the
// non-test files of pkg/attestation/appraisal.
func sourceExports(t *testing.T) (types, others map[string]bool) {
	t.Helper()
	dir := filepath.Join("..", "..", "..", "..", "pkg", "attestation", "appraisal")
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read %s: %v", dir, err)
	}
	types, others = map[string]bool{}, map[string]bool{}
	fset := token.NewFileSet()
	parsed := 0
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(fset, filepath.Join(dir, name), nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatalf("parse %s: %v", name, err)
		}
		parsed++
		for _, decl := range file.Decls {
			switch d := decl.(type) {
			case *ast.FuncDecl:
				if d.Recv == nil && d.Name.IsExported() {
					others[d.Name.Name] = true
				}
			case *ast.GenDecl:
				for _, spec := range d.Specs {
					switch s := spec.(type) {
					case *ast.TypeSpec:
						if s.Name.IsExported() {
							types[s.Name.Name] = true
						}
					case *ast.ValueSpec:
						for _, ident := range s.Names {
							if ident.IsExported() {
								others[ident.Name] = true
							}
						}
					}
				}
			}
		}
	}
	if parsed == 0 {
		t.Fatalf("no Go files in %s", dir)
	}
	return types, others
}

// A downstream host (go-quicbaas, go-trusted-platform) builds the appraisal
// from this package alone: every exported appraisal symbol has an alias here
// that is the very same type, function or value, and the tables name every
// exported symbol of pkg/attestation/appraisal but the server-only ones, and
// no other.
func TestAppraisalAliasSurface(t *testing.T) {
	named := map[string]string{}
	name := func(source, table string) {
		if prev, dup := named[source]; dup {
			t.Errorf("%s is named twice (%s and %s)", source, prev, table)
		}
		named[source] = table
	}

	for _, tc := range aliasTypes {
		name(tc.source, "types")
		if tc.alias != tc.want {
			t.Errorf("alias of appraisal.%s is %v, want the identical type %v", tc.source, tc.alias, tc.want)
		}
		if tc.want.Name() != tc.source {
			t.Errorf("table row %s names appraisal.%s", tc.source, tc.want.Name())
		}
	}
	for _, tc := range aliasFuncs {
		name(tc.source, "funcs")
		got, want := reflect.ValueOf(tc.alias), reflect.ValueOf(tc.want)
		if got.Kind() != reflect.Func || want.Kind() != reflect.Func {
			t.Errorf("re-export of appraisal.%s is a %v, want a func", tc.source, got.Kind())
			continue
		}
		if got.Type() != want.Type() || got.Pointer() != want.Pointer() {
			t.Errorf("re-export of appraisal.%s is not the appraisal function", tc.source)
		}
	}
	for _, tc := range aliasValues {
		name(tc.source, "values")
		if reflect.TypeOf(tc.alias) != reflect.TypeOf(tc.want) || tc.alias != tc.want {
			t.Errorf("re-export of appraisal.%s = %#v, want %#v", tc.source, tc.alias, tc.want)
		}
	}

	types, others := sourceExports(t)
	var missing, stale []string
	for source := range types {
		if named[source] != "types" {
			missing = append(missing, "type "+source)
		}
	}
	for source := range others {
		if serverOnly[source] {
			if _, ok := named[source]; ok {
				t.Errorf("server-only appraisal.%s is named in the alias tables", source)
			}
			continue
		}
		if table := named[source]; table != "funcs" && table != "values" {
			missing = append(missing, source)
		}
	}
	for source := range named {
		if !types[source] && !others[source] {
			stale = append(stale, source)
		}
	}
	sort.Strings(missing)
	sort.Strings(stale)
	if len(missing) > 0 {
		t.Errorf("exported appraisal symbols missing from the alias tables:\n%s", strings.Join(missing, "\n"))
	}
	if len(stale) > 0 {
		t.Errorf("alias tables name symbols the appraisal package no longer exports:\n%s", strings.Join(stale, "\n"))
	}
}
