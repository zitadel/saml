package provider

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/beevik/etree"
	"github.com/zitadel/logging"

	"github.com/zitadel/saml/pkg/provider/serviceprovider"
	"github.com/zitadel/saml/pkg/provider/xml"
	"github.com/zitadel/saml/pkg/provider/xml/md"
	"github.com/zitadel/saml/pkg/provider/xml/samlp"
	"github.com/zitadel/saml/pkg/provider/xml/soap"
)

const (
	soapEnvelopeNamespace = "http://schemas.xmlsoap.org/soap/envelope/"
	samlProtocolNamespace = "urn:oasis:names:tc:SAML:2.0:protocol"
	samlAssertionNS       = "urn:oasis:names:tc:SAML:2.0:assertion"

	// maxAttributeQuerySize bounds the request body read before any check.
	maxAttributeQuerySize = 1 << 20
	// attributeQueryMaxAge and attributeQueryMaxSkew bound IssueInstant.
	attributeQueryMaxAge  = 5 * time.Minute
	attributeQueryMaxSkew = time.Minute
)

// errAttributeQueryDenied is the only error a caller of the attribute
// endpoint sees, so that responses do not reveal which check failed.
var errAttributeQueryDenied = errors.New("attribute query denied")

// attributeQueryInternalError marks a failure on the identity provider's side,
// such as missing metadata or a signing key, as opposed to a rejected query.
// The caller still sees errAttributeQueryDenied; only the log level differs.
type attributeQueryInternalError struct{ err error }

func (e *attributeQueryInternalError) Error() string { return e.err.Error() }
func (e *attributeQueryInternalError) Unwrap() error { return e.err }

func internalAttributeQueryError(format string, args ...any) error {
	return &attributeQueryInternalError{err: fmt.Errorf(format, args...)}
}

func (p *IdentityProvider) attributeQueryHandleFunc(w http.ResponseWriter, r *http.Request) {
	if !p.conf.EnableAttributeQuery {
		http.NotFound(w, r)
		return
	}
	response, err := p.handleAttributeQuery(r)
	if err != nil {
		var internal *attributeQueryInternalError
		if errors.As(err, &internal) {
			logging.WithError(err).Error("saml: attribute query failed")
		} else {
			logging.WithError(err).Info("saml: attribute query rejected")
		}
		http.Error(w, errAttributeQueryDenied.Error(), http.StatusForbidden)
		return
	}
	soapResponse := &soap.ResponseEnvelope{
		Body: soap.ResponseBody{
			Response: response,
		},
	}
	if err := xml.WriteXMLMarshalled(w, soapResponse); err != nil {
		logging.WithError(err).Error("saml: failed to send attribute query response")
	}
}

// handleAttributeQuery authenticates the requesting service provider by the
// mandatory signature on the AttributeQuery element, checks the request is
// addressed to this attribute authority and fresh, and answers with the
// subject's attributes.
func (p *IdentityProvider) handleAttributeQuery(r *http.Request) (*samlp.ResponseType, error) {
	ctx := r.Context()
	_, aaMetadata, err := p.GetMetadata(ctx)
	if err != nil {
		return nil, internalAttributeQueryError("failed to read idp metadata: %w", err)
	}
	if aaMetadata == nil {
		return nil, internalAttributeQueryError("attribute authority is not enabled")
	}

	body, err := io.ReadAll(io.LimitReader(r.Body, maxAttributeQuerySize+1))
	if err != nil {
		return nil, fmt.Errorf("failed to read body: %w", err)
	}
	if len(body) > maxAttributeQuerySize {
		return nil, fmt.Errorf("request body too large")
	}

	attrQuery, sp, err := p.verifyAttributeQuery(ctx, body)
	if err != nil {
		return nil, err
	}
	if err := verifyAttributeQueryDestination(aaMetadata.AttributeService, attrQuery.Destination); err != nil {
		return nil, err
	}
	if err := verifyAttributeQueryIssueInstant(attrQuery.IssueInstant, time.Now()); err != nil {
		return nil, err
	}
	if attrQuery.Subject.NameID == nil || attrQuery.Subject.NameID.Text == "" {
		return nil, fmt.Errorf("attribute query has no subject")
	}

	storage, ok := p.storage.(AttributeQueryStorage)
	if !ok {
		return nil, internalAttributeQueryError("storage does not implement AttributeQueryStorage")
	}
	attrs := &Attributes{}
	if err := storage.SetUserinfoForAttributeQuery(ctx, sp.ID, attrs, attrQuery.Subject.NameID.Text, []int{}); err != nil {
		return nil, fmt.Errorf("failed to get userinfo: %w", err)
	}
	response := makeAttributeQueryResponse(attrQuery.Id, p.GetEntityID(ctx), sp.GetEntityID(), attrs, attrQuery.Attribute, p.TimeFormat, p.Expiration)

	cert, key, err := getResponseCert(ctx, p.storage)
	if err != nil {
		return nil, internalAttributeQueryError("failed to get response certificate: %w", err)
	}
	if err := createPostSignature(response, key, cert, p.conf.SignatureAlgorithm); err != nil {
		return nil, internalAttributeQueryError("failed to sign response: %w", err)
	}
	return response, nil
}

// verifyAttributeQuery finds the single AttributeQuery in the SOAP body, looks
// up the service provider named by its Issuer, verifies the element's
// signature against that provider's certificates and decodes the query from
// the verified element only.
func (p *IdentityProvider) verifyAttributeQuery(ctx context.Context, body []byte) (*samlp.AttributeQueryType, *serviceprovider.ServiceProvider, error) {
	doc := etree.NewDocument()
	if err := doc.ReadFromBytes(body); err != nil {
		return nil, nil, fmt.Errorf("failed to parse request: %w", err)
	}
	queryEl, err := findAttributeQueryElement(doc)
	if err != nil {
		return nil, nil, err
	}
	issuer, err := elementIssuer(queryEl)
	if err != nil {
		return nil, nil, err
	}
	sp, err := p.GetServiceProvider(ctx, issuer)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to find registered serviceprovider: %w", err)
	}
	if sp == nil {
		return nil, nil, fmt.Errorf("no registered serviceprovider for issuer")
	}

	verified, err := sp.VerifySignedElement(queryEl)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to verify signature: %w", err)
	}
	verifiedDoc := etree.NewDocument()
	verifiedDoc.SetRoot(verified.Copy())
	verifiedXML, err := verifiedDoc.WriteToString()
	if err != nil {
		return nil, nil, internalAttributeQueryError("failed to serialize verified query: %w", err)
	}
	attrQuery, err := xml.DecodeAttributeQueryElement(verifiedXML)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to decode request: %w", err)
	}
	if attrQuery.Issuer == nil || attrQuery.Issuer.Text != sp.GetEntityID() {
		return nil, nil, fmt.Errorf("signed issuer does not match the service provider")
	}
	return attrQuery, sp, nil
}

func findAttributeQueryElement(doc *etree.Document) (*etree.Element, error) {
	env := doc.Root()
	if env == nil || env.Tag != "Envelope" || env.NamespaceURI() != soapEnvelopeNamespace {
		return nil, fmt.Errorf("request is not a SOAP envelope")
	}
	var body *etree.Element
	for _, child := range env.ChildElements() {
		if child.Tag == "Body" && child.NamespaceURI() == soapEnvelopeNamespace {
			if body != nil {
				return nil, fmt.Errorf("SOAP envelope has more than one body")
			}
			body = child
		}
	}
	if body == nil {
		return nil, fmt.Errorf("SOAP envelope has no body")
	}
	children := body.ChildElements()
	if len(children) != 1 || children[0].Tag != "AttributeQuery" || children[0].NamespaceURI() != samlProtocolNamespace {
		return nil, fmt.Errorf("SOAP body must hold exactly one AttributeQuery")
	}
	return children[0], nil
}

func elementIssuer(el *etree.Element) (string, error) {
	for _, child := range el.ChildElements() {
		if child.Tag == "Issuer" && child.NamespaceURI() == samlAssertionNS {
			return child.Text(), nil
		}
	}
	return "", fmt.Errorf("attribute query has no issuer")
}

// verifyAttributeQueryDestination requires the Destination of a signed query
// to name this attribute authority, so a query signed for another IdP cannot
// be replayed here.
func verifyAttributeQueryDestination(services []md.EndpointType, destination string) error {
	if destination == "" {
		return fmt.Errorf("attribute query has no destination")
	}
	for _, service := range services {
		if service.Location == destination {
			return nil
		}
	}
	return fmt.Errorf("destination of attribute query is unknown")
}

func verifyAttributeQueryIssueInstant(issueInstant string, now time.Time) error {
	issued, err := time.Parse(time.RFC3339, issueInstant)
	if err != nil {
		return fmt.Errorf("failed to parse IssueInstant: %w", err)
	}
	if issued.After(now.Add(attributeQueryMaxSkew)) {
		return fmt.Errorf("attribute query issued in the future")
	}
	if issued.Before(now.Add(-attributeQueryMaxAge)) {
		return fmt.Errorf("attribute query expired")
	}
	return nil
}
