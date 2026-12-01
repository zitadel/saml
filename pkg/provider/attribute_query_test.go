package provider

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/beevik/etree"
	"github.com/golang/mock/gomock"
	dsig "github.com/russellhaering/goxmldsig"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/zitadel/saml/pkg/provider/key"
	"github.com/zitadel/saml/pkg/provider/mock"
	"github.com/zitadel/saml/pkg/provider/models"
	"github.com/zitadel/saml/pkg/provider/serviceprovider"
)

const (
	aqIssuer     = "http://localhost:50002"
	aqSPEntityID = "http://localhost:8000/saml/metadata"
	aqSPAppID    = "app-1"
	aqLoginName  = "victim@example.com"
)

type aqKeyPair struct {
	key     *rsa.PrivateKey
	certDER []byte
}

func newAQKeyPair(t *testing.T) aqKeyPair {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	require.NoError(t, err)
	return aqKeyPair{key: k, certDER: der}
}

func (kp aqKeyPair) spMetadata() string {
	keyDescriptor := ""
	if kp.certDER != nil {
		keyDescriptor = fmt.Sprintf(`<KeyDescriptor use="signing"><KeyInfo xmlns="http://www.w3.org/2000/09/xmldsig#"><X509Data><X509Certificate>%s</X509Certificate></X509Data></KeyInfo></KeyDescriptor>`,
			base64.StdEncoding.EncodeToString(kp.certDER))
	}
	return fmt.Sprintf(`<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="%s"><SPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">%s<AssertionConsumerService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="http://localhost:8000/saml/acs" index="1"></AssertionConsumerService></SPSSODescriptor></EntityDescriptor>`,
		aqSPEntityID, keyDescriptor)
}

type aqQuery struct {
	issuer       string
	destination  string
	issueInstant time.Time
	nameID       string
}

func (q aqQuery) element(t *testing.T) *etree.Element {
	t.Helper()
	destination := ""
	if q.destination != "" {
		destination = fmt.Sprintf(` Destination="%s"`, q.destination)
	}
	doc := etree.NewDocument()
	require.NoError(t, doc.ReadFromString(fmt.Sprintf(
		`<samlp:AttributeQuery xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_q1" Version="2.0" IssueInstant="%s"%s><saml:Issuer>%s</saml:Issuer><saml:Subject><saml:NameID>%s</saml:NameID></saml:Subject></samlp:AttributeQuery>`,
		q.issueInstant.UTC().Format(time.RFC3339), destination, q.issuer, q.nameID)))
	return doc.Root()
}

func signAQ(t *testing.T, el *etree.Element, kp aqKeyPair) *etree.Element {
	t.Helper()
	ctx := dsig.NewDefaultSigningContext(dsig.TLSCertKeyStore(tls.Certificate{Certificate: [][]byte{kp.certDER}, PrivateKey: kp.key}))
	ctx.Canonicalizer = dsig.MakeC14N10ExclusiveCanonicalizerWithPrefixList("")
	signed, err := ctx.SignEnveloped(el)
	require.NoError(t, err)
	return signed
}

func soapEnvelope(t *testing.T, bodyChildren ...*etree.Element) string {
	t.Helper()
	doc := etree.NewDocument()
	env := doc.CreateElement("soap:Envelope")
	env.CreateAttr("xmlns:soap", soapEnvelopeNamespace)
	body := env.CreateElement("soap:Body")
	for _, c := range bodyChildren {
		body.AddChild(c.Copy())
	}
	s, err := doc.WriteToString()
	require.NoError(t, err)
	return s
}

// attributeQueryStorage adds AttributeQueryStorage to the generated mock.
type attributeQueryStorage struct {
	*mock.MockIDPStorage
	setUserinfo func(applicationID string, userinfo models.AttributeSetter, loginName string) error
}

func (s *attributeQueryStorage) SetUserinfoForAttributeQuery(_ context.Context, applicationID string, userinfo models.AttributeSetter, loginName string, _ []int) error {
	return s.setUserinfo(applicationID, userinfo, loginName)
}

func TestAttributeQuery_handler(t *testing.T) {
	idpKP := newAQKeyPair(t)
	spKP := newAQKeyPair(t)
	otherKP := newAQKeyPair(t)

	config := &IdentityProviderConfig{
		SignatureAlgorithm:   dsig.RSASHA256SignatureMethod,
		MetadataIDPConfig:    &MetadataIDPConfig{},
		EnableAttributeQuery: true,
	}
	attributeURL := NewEndpoint(DefaultAttributeEndpoint).Absolute(aqIssuer)
	now := time.Now()
	valid := aqQuery{issuer: aqSPEntityID, destination: attributeURL, issueInstant: now, nameID: aqLoginName}

	tamper := func(el *etree.Element) *etree.Element {
		el.FindElement("./Subject/NameID").SetText("admin@example.com")
		return el
	}

	tests := []struct {
		name       string
		spMetadata string
		body       func(t *testing.T) string
		userErr    error
		wantOK     bool
	}{
		{
			name:       "unsigned query is rejected",
			spMetadata: spKP.spMetadata(),
			body:       func(t *testing.T) string { return soapEnvelope(t, valid.element(t)) },
		},
		{
			name:       "unsigned query for SP without certificate is rejected",
			spMetadata: aqKeyPair{}.spMetadata(),
			body:       func(t *testing.T) string { return soapEnvelope(t, valid.element(t)) },
		},
		{
			name:       "query signed by a key not in SP metadata is rejected",
			spMetadata: spKP.spMetadata(),
			body:       func(t *testing.T) string { return soapEnvelope(t, signAQ(t, valid.element(t), otherKP)) },
		},
		{
			name:       "query changed after signing is rejected",
			spMetadata: spKP.spMetadata(),
			body:       func(t *testing.T) string { return soapEnvelope(t, tamper(signAQ(t, valid.element(t), spKP))) },
		},
		{
			name:       "second unsigned query beside a signed one is rejected",
			spMetadata: spKP.spMetadata(),
			body: func(t *testing.T) string {
				evil := valid
				evil.nameID = "admin@example.com"
				return soapEnvelope(t, signAQ(t, valid.element(t), spKP), evil.element(t))
			},
		},
		{
			name:       "signed query without destination is rejected",
			spMetadata: spKP.spMetadata(),
			body: func(t *testing.T) string {
				q := valid
				q.destination = ""
				return soapEnvelope(t, signAQ(t, q.element(t), spKP))
			},
		},
		{
			name:       "signed query for another destination is rejected",
			spMetadata: spKP.spMetadata(),
			body: func(t *testing.T) string {
				q := valid
				q.destination = "https://other.example.com/saml/v2/attribute"
				return soapEnvelope(t, signAQ(t, q.element(t), spKP))
			},
		},
		{
			name:       "stale signed query is rejected",
			spMetadata: spKP.spMetadata(),
			body: func(t *testing.T) string {
				q := valid
				q.issueInstant = now.Add(-time.Hour)
				return soapEnvelope(t, signAQ(t, q.element(t), spKP))
			},
		},
		{
			name:       "signed query from unknown issuer is rejected",
			spMetadata: spKP.spMetadata(),
			body: func(t *testing.T) string {
				q := valid
				q.issuer = "https://unknown.example.com"
				return soapEnvelope(t, signAQ(t, q.element(t), spKP))
			},
		},
		{
			name:       "user lookup failure looks like any other rejection",
			spMetadata: spKP.spMetadata(),
			body:       func(t *testing.T) string { return soapEnvelope(t, signAQ(t, valid.element(t), spKP)) },
			userErr:    errors.New("user not found"),
		},
		{
			name:       "valid signed query is answered",
			spMetadata: spKP.spMetadata(),
			body:       func(t *testing.T) string { return soapEnvelope(t, signAQ(t, valid.element(t), spKP)) },
			wantOK:     true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			sp, err := serviceprovider.NewServiceProvider(aqSPAppID, &serviceprovider.Config{Metadata: []byte(tt.spMetadata)}, func(string) string { return "" })
			require.NoError(t, err)

			ctrl := gomock.NewController(t)
			storage := mock.NewMockIDPStorage(ctrl)
			storage.EXPECT().GetResponseSigningKey(gomock.Any()).Return(&key.CertificateAndKey{Certificate: idpKP.certDER, Key: idpKP.key}, nil).AnyTimes()
			storage.EXPECT().GetEntityByID(gomock.Any(), aqSPEntityID).Return(sp, nil).AnyTimes()
			storage.EXPECT().GetEntityByID(gomock.Any(), gomock.Not(aqSPEntityID)).Return(nil, errors.New("not found")).AnyTimes()
			userCalls := 0
			aqStorage := &attributeQueryStorage{
				MockIDPStorage: storage,
				setUserinfo: func(applicationID string, setter models.AttributeSetter, loginName string) error {
					userCalls++
					assert.Equal(t, aqSPAppID, applicationID)
					assert.Equal(t, aqLoginName, loginName)
					if tt.userErr != nil {
						return tt.userErr
					}
					setter.SetUserID("user-1")
					setter.SetEmail(loginName)
					return nil
				},
			}

			idp, err := NewIdentityProvider(NewEndpoint("/saml/metadata"), config, aqStorage)
			require.NoError(t, err)

			req := httptest.NewRequest(http.MethodPost, idp.endpoints.attributeEndpoint.Relative(), strings.NewReader(tt.body(t)))
			w := httptest.NewRecorder()
			callHandlerFuncWithIssuerInterceptor(aqIssuer, w, req, idp.attributeQueryHandleFunc)

			res := w.Result()
			defer res.Body.Close()
			body, _ := io.ReadAll(res.Body)

			if !tt.wantOK {
				assert.Equal(t, http.StatusForbidden, res.StatusCode, string(body))
				assert.Equal(t, errAttributeQueryDenied.Error()+"\n", string(body))
				if tt.userErr == nil {
					assert.Zero(t, userCalls, "user must not be looked up for a rejected query")
				}
				return
			}
			require.Equal(t, http.StatusOK, res.StatusCode, string(body))
			assert.Contains(t, string(body), aqLoginName)
			assert.NotContains(t, string(body), "SubjectConfirmation", "attribute assertion must not be usable as a login")
			assert.Equal(t, 1, userCalls)
		})
	}
}

func TestAttributeQuery_verifyIssueInstant(t *testing.T) {
	now := time.Date(2026, 11, 23, 12, 0, 0, 0, time.UTC)
	assert.NoError(t, verifyAttributeQueryIssueInstant("2026-11-23T11:58:00Z", now))
	assert.NoError(t, verifyAttributeQueryIssueInstant("2026-11-23T11:58:00.123Z", now))
	assert.Error(t, verifyAttributeQueryIssueInstant("2026-11-23T11:50:00Z", now))
	assert.Error(t, verifyAttributeQueryIssueInstant("2026-11-23T12:05:00Z", now))
	assert.Error(t, verifyAttributeQueryIssueInstant("", now))
}

func TestAttributeQuery_enableRequiresAttributeQueryStorage(t *testing.T) {
	ctrl := gomock.NewController(t)
	_, err := NewIdentityProvider(NewEndpoint("/saml/metadata"), &IdentityProviderConfig{
		SignatureAlgorithm:   dsig.RSASHA256SignatureMethod,
		MetadataIDPConfig:    &MetadataIDPConfig{},
		EnableAttributeQuery: true,
	}, mock.NewMockIDPStorage(ctrl))
	assert.Error(t, err, "the deprecated SetUserinfoWithLoginName must never answer a query")
}

func TestAttributeQuery_disabledByDefault(t *testing.T) {
	kp := newAQKeyPair(t)
	ctrl := gomock.NewController(t)
	storage := mock.NewMockIDPStorage(ctrl)
	storage.EXPECT().GetResponseSigningKey(gomock.Any()).Return(&key.CertificateAndKey{Certificate: kp.certDER, Key: kp.key}, nil).AnyTimes()

	idp, err := NewIdentityProvider(NewEndpoint("/saml/metadata"), &IdentityProviderConfig{
		SignatureAlgorithm: dsig.RSASHA256SignatureMethod,
		MetadataIDPConfig:  &MetadataIDPConfig{},
	}, storage)
	require.NoError(t, err)

	for _, route := range idp.GetRoutes() {
		assert.NotEqual(t, idp.endpoints.attributeEndpoint.Relative(), route.Endpoint, "attribute endpoint must not be routed")
	}

	idpMetadata, aaMetadata, err := idp.GetMetadata(ContextWithIssuer(context.Background(), aqIssuer))
	require.NoError(t, err)
	assert.NotNil(t, idpMetadata)
	assert.Nil(t, aaMetadata, "metadata must not advertise an attribute service")

	req := httptest.NewRequest(http.MethodPost, idp.endpoints.attributeEndpoint.Relative(), strings.NewReader(""))
	w := httptest.NewRecorder()
	callHandlerFuncWithIssuerInterceptor(aqIssuer, w, req, idp.attributeQueryHandleFunc)
	assert.Equal(t, http.StatusNotFound, w.Result().StatusCode)
}

func TestAttributeQuery_internalFailuresAreMarked(t *testing.T) {
	idpKP := newAQKeyPair(t)
	spKP := newAQKeyPair(t)
	config := &IdentityProviderConfig{
		SignatureAlgorithm:   dsig.RSASHA256SignatureMethod,
		MetadataIDPConfig:    &MetadataIDPConfig{},
		EnableAttributeQuery: true,
	}
	attributeURL := NewEndpoint(DefaultAttributeEndpoint).Absolute(aqIssuer)
	valid := aqQuery{issuer: aqSPEntityID, destination: attributeURL, issueInstant: time.Now(), nameID: aqLoginName}
	stale := valid
	stale.issueInstant = time.Now().Add(-time.Hour)

	tests := []struct {
		name         string
		query        aqQuery
		signingKey   func() (*key.CertificateAndKey, error)
		wantInternal bool
	}{
		{
			name:  "rejected query is not internal",
			query: stale,
			signingKey: func() (*key.CertificateAndKey, error) {
				return &key.CertificateAndKey{Certificate: idpKP.certDER, Key: idpKP.key}, nil
			},
		},
		{
			name:         "missing signing key is internal",
			query:        valid,
			signingKey:   func() (*key.CertificateAndKey, error) { return nil, errors.New("no key") },
			wantInternal: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			sp, err := serviceprovider.NewServiceProvider(aqSPAppID, &serviceprovider.Config{Metadata: []byte(spKP.spMetadata())}, func(string) string { return "" })
			require.NoError(t, err)
			ctrl := gomock.NewController(t)
			storage := mock.NewMockIDPStorage(ctrl)
			storage.EXPECT().GetResponseSigningKey(gomock.Any()).DoAndReturn(func(context.Context) (*key.CertificateAndKey, error) { return tt.signingKey() }).AnyTimes()
			storage.EXPECT().GetEntityByID(gomock.Any(), aqSPEntityID).Return(sp, nil).AnyTimes()
			aqStorage := &attributeQueryStorage{
				MockIDPStorage: storage,
				setUserinfo:    func(string, models.AttributeSetter, string) error { return nil },
			}
			idp, err := NewIdentityProvider(NewEndpoint("/saml/metadata"), config, aqStorage)
			require.NoError(t, err)

			req := httptest.NewRequest(http.MethodPost, idp.endpoints.attributeEndpoint.Relative(), strings.NewReader(soapEnvelope(t, signAQ(t, tt.query.element(t), spKP))))
			var handleErr error
			callHandlerFuncWithIssuerInterceptor(aqIssuer, httptest.NewRecorder(), req, func(_ http.ResponseWriter, r *http.Request) {
				_, handleErr = idp.handleAttributeQuery(r)
			})
			require.Error(t, handleErr)
			var internal *attributeQueryInternalError
			assert.Equal(t, tt.wantInternal, errors.As(handleErr, &internal), handleErr.Error())
		})
	}
}
