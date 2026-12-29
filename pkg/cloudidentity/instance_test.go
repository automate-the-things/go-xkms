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

package cloudidentity_test

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/cloudidentity"
)

const instanceSecret = "machine-secret-value"

// instanceProviders are the providers that give a machine an identity, each
// with the scope its key service is asked for.
var instanceProviders = map[cloudidentity.Provider]string{
	cloudidentity.ProviderAWS:   "",
	cloudidentity.ProviderGCP:   "https://www.googleapis.com/auth/cloudkms",
	cloudidentity.ProviderAzure: "https://vault.azure.net/.default",
}

// metadataService answers in place of the metadata service and records what
// it was asked, one "METHOD URL" for each request.
type metadataService struct {
	handler http.HandlerFunc

	mu    sync.Mutex
	asked []string
}

func (m *metadataService) RoundTrip(req *http.Request) (*http.Response, error) {
	m.mu.Lock()
	m.asked = append(m.asked, req.Method+" "+req.URL.String())
	m.mu.Unlock()
	w := httptest.NewRecorder()
	m.handler(w, req)
	return w.Result(), nil
}

func (m *metadataService) requests() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]string(nil), m.asked...)
}

func newInstance(t *testing.T, provider cloudidentity.Provider, handler http.HandlerFunc) (cloudidentity.Source, *metadataService) {
	t.Helper()
	service := &metadataService{handler: handler}
	source, err := cloudidentity.NewInstanceSourceVia(provider, "seal-account", service)
	require.NoError(t, err)
	return source, service
}

// awsMetadata serves the session token and the role name; key answers the
// request for the role's key.
func awsMetadata(key http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/latest/api/token" {
			if r.Method != http.MethodPut || r.Header.Get("X-aws-ec2-metadata-token-ttl-seconds") == "" {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			_, _ = io.WriteString(w, "session-1")
			return
		}
		if r.Method != http.MethodGet || r.Header.Get("X-aws-ec2-metadata-token") != "session-1" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/latest/meta-data/iam/security-credentials/":
			_, _ = io.WriteString(w, "seal-role")
		case "/latest/meta-data/iam/security-credentials/seal-role":
			key(w, r)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}
}

// TestInstanceSource_ReadsTheMachineIdentity proves each provider's request
// form, the credential read from the answer, and that it is held.
func TestInstanceSource_ReadsTheMachineIdentity(t *testing.T) {
	expires := time.Now().Add(time.Hour).Truncate(time.Second)
	const root = "http://169.254.169.254"
	tests := map[cloudidentity.Provider]struct {
		handler http.HandlerFunc
		asked   []string
	}{
		cloudidentity.ProviderAWS: {
			handler: awsMetadata(func(w http.ResponseWriter, _ *http.Request) {
				_, _ = fmt.Fprintf(w, `{"Code":"Success","Type":"AWS-HMAC","AccessKeyId":"ASIAROLE","SecretAccessKey":%q,"Token":"role-session","Expiration":%q}`,
					instanceSecret, expires.UTC().Format(time.RFC3339))
			}),
			asked: []string{
				"PUT " + root + "/latest/api/token",
				"GET " + root + "/latest/meta-data/iam/security-credentials/",
				"GET " + root + "/latest/meta-data/iam/security-credentials/seal-role",
			},
		},
		cloudidentity.ProviderGCP: {
			handler: func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get("Metadata-Flavor") != "Google" {
					w.WriteHeader(http.StatusForbidden)
					return
				}
				_, _ = fmt.Fprintf(w, `{"access_token":%q,"expires_in":3600,"token_type":"Bearer"}`, instanceSecret)
			},
			asked: []string{"GET " + root + "/computeMetadata/v1/instance/service-accounts/default/token"},
		},
		cloudidentity.ProviderAzure: {
			handler: func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get("Metadata") != "true" {
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				// A token the service has held: expires_in is no longer true.
				_, _ = fmt.Fprintf(w, `{"access_token":%q,"refresh_token":"","expires_in":"86399","expires_on":"%d","not_before":"1","resource":"https://vault.azure.net","token_type":"Bearer"}`,
					instanceSecret, expires.Unix())
			},
			asked: []string{"GET " + root + "/metadata/identity/oauth2/token?api-version=2018-02-01&resource=https%3A%2F%2Fvault.azure.net"},
		},
	}
	require.Len(t, tests, len(instanceProviders))
	for provider, tt := range tests {
		t.Run(string(provider), func(t *testing.T) {
			source, service := newInstance(t, provider, tt.handler)
			for range 2 {
				cred, err := source.Credential(context.Background(), instanceProviders[provider])
				require.NoError(t, err)
				assert.Equal(t, provider, cred.Provider)
				assert.Equal(t, "seal-account", cred.Account)
				assert.WithinDuration(t, expires, cred.Expires, 5*time.Second)
				if provider == cloudidentity.ProviderAWS {
					assert.Equal(t, "ASIAROLE", cred.KeyID)
					assert.Equal(t, instanceSecret, string(cred.Secret))
					assert.Equal(t, "role-session", string(cred.Token))
				} else {
					assert.Empty(t, cred.KeyID)
					assert.Empty(t, cred.Secret)
					assert.Equal(t, instanceSecret, string(cred.Token))
				}
				cred.Zero()
			}
			assert.Equal(t, tt.asked, service.requests(), "one exchange serves both calls")
		})
	}
}

// offerOtherChains sets up every other place a provider's own library takes a
// credential from, each with a usable one.
func offerOtherChains(t *testing.T) {
	t.Helper()
	home := t.TempDir()
	write := func(name, content string) string {
		path := filepath.Join(home, name)
		require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o700))
		require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
		return path
	}
	keyFile, _ := gcpKeyFile(t, "file-key")
	identity := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		answerToken(w, instanceSecret, 3600)
	}))
	t.Cleanup(identity.Close)

	for name, value := range map[string]string{
		"HOME":                               home,
		"AWS_ACCESS_KEY_ID":                  "AKIAENVIRONMENT",
		"AWS_SECRET_ACCESS_KEY":              instanceSecret,
		"AWS_SESSION_TOKEN":                  "environment-session",
		"AWS_PROFILE":                        "default",
		"AWS_SHARED_CREDENTIALS_FILE":        write(".aws/credentials", "[default]\naws_access_key_id = AKIAFILE\naws_secret_access_key = "+instanceSecret+"\n"),
		"AWS_CONFIG_FILE":                    write(".aws/config", "[default]\nregion = us-east-1\n"),
		"AWS_CONTAINER_CREDENTIALS_FULL_URI": identity.URL,
		"AWS_EC2_METADATA_SERVICE_ENDPOINT":  identity.URL,
		"GOOGLE_APPLICATION_CREDENTIALS":     write(".config/gcloud/application_default_credentials.json", keyFile),
		"GCE_METADATA_HOST":                  strings.TrimPrefix(identity.URL, "http://"),
		"AZURE_TENANT_ID":                    "tenant",
		"AZURE_CLIENT_ID":                    "client",
		"AZURE_CLIENT_SECRET":                instanceSecret,
		"IDENTITY_ENDPOINT":                  identity.URL,
		"IDENTITY_HEADER":                    "header",
		"MSI_ENDPOINT":                       identity.URL,
		"HTTP_PROXY":                         identity.URL,
	} {
		t.Setenv(name, value)
	}
}

// TestInstanceSource_NoOtherChainIsTried proves that a machine the metadata
// service refuses gets an error, with a usable credential in every place the
// provider's own library would look next.
func TestInstanceSource_NoOtherChainIsTried(t *testing.T) {
	offerOtherChains(t)
	for provider, scope := range instanceProviders {
		t.Run(string(provider), func(t *testing.T) {
			source, service := newInstance(t, provider, func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusForbidden)
				_, _ = io.WriteString(w, instanceSecret)
			})
			cred, err := source.Credential(context.Background(), scope)
			assert.Nil(t, cred)
			var refused *cloudidentity.AuthError
			require.ErrorAs(t, err, &refused)
			assert.Equal(t, provider, refused.Provider)
			assert.Equal(t, "seal-account", refused.Account)
			assert.Contains(t, err.Error(), "seal-account")
			assert.NotContains(t, fmt.Sprintf("%v %v", err, refused.Err), instanceSecret)

			asked := service.requests()
			require.Len(t, asked, 1, "a refusal ends the exchange")
			assert.Contains(t, asked[0], " http://169.254.169.254/")
		})
	}
	assert.Nil(t, cloudidentity.MetadataTransport().Proxy, "a proxy of the environment would see the credential")
}

// TestInstanceSource_AWSWithoutASessionTokenAsksNothingMore proves there is no
// step back to the form of the service without a session token.
func TestInstanceSource_AWSWithoutASessionTokenAsksNothingMore(t *testing.T) {
	source, service := newInstance(t, cloudidentity.ProviderAWS, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPut {
			w.WriteHeader(http.StatusOK)
			return
		}
		_, _ = io.WriteString(w, "seal-role")
	})
	_, err := source.Credential(context.Background(), "")
	require.ErrorContains(t, err, "no usable session token")
	assert.Len(t, service.requests(), 1)
}

// TestInstanceSource_UnusableAnswer proves that an outage, an answer that is
// too long and one of a wrong form are errors, no refusal of the account, and
// carry nothing of the answer.
func TestInstanceSource_UnusableAnswer(t *testing.T) {
	past := time.Now().Add(-time.Minute)
	answers := map[string]http.HandlerFunc{
		"outage": func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = io.WriteString(w, instanceSecret)
		},
		"rate limit": func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusTooManyRequests)
		},
		"redirect": func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Location", "http://elsewhere.example.com/")
			w.WriteHeader(http.StatusFound)
		},
		"too long": func(w http.ResponseWriter, _ *http.Request) {
			// Usable but for its length.
			_, _ = fmt.Fprintf(w, `{"access_token":%[1]q,"token_type":"Bearer","expires_in":3600,"expires_on":%[2]d,"AccessKeyId":"ASIAROLE","SecretAccessKey":%[1]q,"Token":"t","Expiration":%[3]q}%[4]s`,
				instanceSecret, time.Now().Add(time.Hour).Unix(), time.Now().Add(time.Hour).UTC().Format(time.RFC3339), strings.Repeat(" ", 64<<10))
		},
		"not JSON": func(w http.ResponseWriter, _ *http.Request) {
			_, _ = io.WriteString(w, instanceSecret)
		},
		"no credential": func(w http.ResponseWriter, _ *http.Request) {
			_, _ = io.WriteString(w, `{"Code":"Failed","token_type":"Bearer"}`)
		},
		"expired": func(w http.ResponseWriter, _ *http.Request) {
			_, _ = fmt.Fprintf(w, `{"access_token":%[1]q,"token_type":"Bearer","expires_in":0,"expires_on":"%[2]d","AccessKeyId":"ASIAROLE","SecretAccessKey":%[1]q,"Token":"t","Expiration":%[3]q}`,
				instanceSecret, past.Unix(), past.UTC().Format(time.RFC3339))
		},
	}
	for provider, scope := range instanceProviders {
		for name, answer := range answers {
			t.Run(string(provider)+"/"+name, func(t *testing.T) {
				handler := answer
				if provider == cloudidentity.ProviderAWS {
					handler = awsMetadata(answer)
				}
				source, service := newInstance(t, provider, handler)
				cred, err := source.Credential(context.Background(), scope)
				require.Error(t, err)
				assert.Nil(t, cred)
				assert.NotErrorIs(t, err, cloudidentity.ErrAuthentication)
				assert.Contains(t, err.Error(), "seal-account")
				assert.NotContains(t, err.Error(), instanceSecret)
				if name == "too long" {
					assert.Contains(t, err.Error(), "is longer than")
				}
				for _, asked := range service.requests() {
					assert.NotContains(t, asked, "elsewhere")
				}
			})
		}
	}
}

// TestInstanceSource_AzureStillStarting proves the two answers Azure asks its
// callers to repeat are no refusal of the account.
func TestInstanceSource_AzureStillStarting(t *testing.T) {
	for _, status := range []int{http.StatusNotFound, http.StatusGone} {
		source, _ := newInstance(t, cloudidentity.ProviderAzure, func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(status)
		})
		_, err := source.Credential(context.Background(), "https://vault.azure.net/.default")
		require.Error(t, err)
		assert.NotErrorIs(t, err, cloudidentity.ErrAuthentication)
	}
}

func TestInstanceSource_AzureScopeWithoutAResource_Refused(t *testing.T) {
	for _, scope := range []string{"", "/.default", "https://vault.azure.net"} {
		source, service := newInstance(t, cloudidentity.ProviderAzure, http.NotFound)
		_, err := source.Credential(context.Background(), scope)
		require.ErrorContains(t, err, "needs a scope")
		assert.Empty(t, service.requests())
	}
}

func TestNewInstanceSource_RefusesIncompleteArguments(t *testing.T) {
	for provider := range instanceProviders {
		source, err := cloudidentity.NewInstanceSource(provider, "seal-account")
		require.NoError(t, err)
		require.NotNil(t, source)

		source, err = cloudidentity.NewInstanceSource(provider, " ")
		require.ErrorContains(t, err, "names no account")
		require.Nil(t, source)
	}
	for _, provider := range []cloudidentity.Provider{cloudidentity.ProviderCloudflare, "other"} {
		source, err := cloudidentity.NewInstanceSource(provider, "seal-account")
		require.ErrorContains(t, err, "no identity")
		require.Nil(t, source)
	}
}
