// Package cbom writes the crypto inventory as a CycloneDX 1.6 CBOM: one component per
// algorithm, key and certificate, with where each key was found as evidence.
package cbom

import (
	"crypto/rand"
	"encoding/json"
	"fmt"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	cryptocheck "github.com/corefense-security/trowl/internal/checks/crypto"
	"github.com/corefense-security/trowl/internal/pyjson"
)

// The inventory as report.json has it. Only the fields the CBOM uses are read.
type inventory struct {
	Keys []row `json:"keys"`
}

type row struct {
	ID           string   `json:"id"`
	Kind         string   `json:"kind"`
	Alg          string   `json:"alg"`
	Bits         int      `json:"bits"`
	Curve        string   `json:"curve"`
	Label        string   `json:"label"`
	Grade        string   `json:"grade"`
	Rule         string   `json:"rule"`
	Paths        []string `json:"paths"`
	FoundIn      []place  `json:"found_in"`
	PrivateKey   bool     `json:"private_key"`
	TrustStore   bool     `json:"trust_store"`
	KnownTestKey string   `json:"known_test_key"`
	Certificate  *cert    `json:"certificate"`
	Embedded     []copyAt `json:"embedded"`
}

type place struct {
	Path  string   `json:"path"`
	Forms []string `json:"forms"`
}

type copyAt struct {
	Path    string `json:"path"`
	Offset  int    `json:"offset"`
	Format  string `json:"format"`
	Section string `json:"section"`
}

type cert struct {
	Subject      string `json:"subject"`
	Issuer       string `json:"issuer"`
	SigAlg       string `json:"sig_alg"`
	SigHash      string `json:"sig_hash"`
	NotAfterTime string `json:"not_after_time"`
	SHA256       string `json:"sha256"`
	Path         string `json:"path"`
}

// Doc is a CycloneDX BOM holding cryptographic assets only.
type Doc struct {
	BOMFormat    string      `json:"bomFormat"`
	SpecVersion  string      `json:"specVersion"`
	SerialNumber string      `json:"serialNumber"`
	Version      int         `json:"version"`
	Metadata     metadata    `json:"metadata"`
	Components   []component `json:"components"`
}

type metadata struct {
	Timestamp string         `json:"timestamp"`
	Tools     tools          `json:"tools"`
	Component *metaComponent `json:"component,omitempty"`
}

type tools struct {
	Components []tool `json:"components"`
}

type tool struct {
	Type    string `json:"type"`
	Name    string `json:"name"`
	Version string `json:"version"`
}

type metaComponent struct {
	Type   string `json:"type"`
	BOMRef string `json:"bom-ref"`
	Name   string `json:"name"`
}

type component struct {
	Type       string      `json:"type"`
	BOMRef     string      `json:"bom-ref"`
	Name       string      `json:"name"`
	Crypto     cryptoProps `json:"cryptoProperties"`
	Evidence   *evidence   `json:"evidence,omitempty"`
	Properties []property  `json:"properties,omitempty"`
}

type cryptoProps struct {
	AssetType   string          `json:"assetType"`
	Algorithm   *algorithmProps `json:"algorithmProperties,omitempty"`
	Certificate *certProps      `json:"certificateProperties,omitempty"`
	Material    *materialProps  `json:"relatedCryptoMaterialProperties,omitempty"`
	OID         string          `json:"oid,omitempty"`
}

type algorithmProps struct {
	Primitive        string `json:"primitive"`
	ParameterSet     string `json:"parameterSetIdentifier,omitempty"`
	Curve            string `json:"curve,omitempty"`
	ClassicalLevel   int    `json:"classicalSecurityLevel,omitempty"`
	NISTQuantumLevel *int   `json:"nistQuantumSecurityLevel,omitempty"`
}

type certProps struct {
	SubjectName           string `json:"subjectName,omitempty"`
	IssuerName            string `json:"issuerName,omitempty"`
	NotValidAfter         string `json:"notValidAfter,omitempty"`
	SignatureAlgorithmRef string `json:"signatureAlgorithmRef,omitempty"`
	SubjectPublicKeyRef   string `json:"subjectPublicKeyRef,omitempty"`
	CertificateFormat     string `json:"certificateFormat"`
}

type materialProps struct {
	Type         string `json:"type"`
	ID           string `json:"id,omitempty"`
	AlgorithmRef string `json:"algorithmRef,omitempty"`
	Size         int    `json:"size,omitempty"`
}

type evidence struct {
	Occurrences []occurrence `json:"occurrences"`
}

type occurrence struct {
	Location          string `json:"location"`
	Offset            *int   `json:"offset,omitempty"`
	AdditionalContext string `json:"additionalContext,omitempty"`
}

type property struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// Build turns a report's crypto inventory into a CBOM. It returns nil when the report holds no
// keys or certificates, as in an SBOM-only scan.
func Build(report *pyjson.Obj, version string, now time.Time) (*Doc, error) {
	raw := report.G("crypto_inventory")
	if raw == nil {
		return nil, nil
	}
	var inv inventory
	if err := json.Unmarshal([]byte(pyjson.Compact(raw)), &inv); err != nil {
		return nil, fmt.Errorf("reading the crypto inventory: %w", err)
	}
	if len(inv.Keys) == 0 {
		return nil, nil
	}
	d := &Doc{BOMFormat: "CycloneDX", SpecVersion: "1.6", SerialNumber: "urn:uuid:" + uuid4(), Version: 1,
		Metadata: metadata{Timestamp: now.UTC().Format(time.RFC3339),
			Tools: tools{Components: []tool{{Type: "application", Name: "Trowl", Version: version}}}}}
	if img, ok := report.G("image").(*pyjson.Obj); ok {
		if p, _ := img.G("path").(string); p != "" {
			d.Metadata.Component = &metaComponent{Type: "firmware", BOMRef: "image", Name: filepath.Base(p)}
		}
	}

	algs := map[string]component{}
	var keys, certs []component
	for _, r := range inv.Keys {
		algRef := ""
		if r.Label != "" && !strings.HasPrefix(r.Alg, "unknown") {
			algRef = "crypto/algorithm/" + r.Label
			if _, ok := algs[algRef]; !ok {
				algs[algRef] = keyAlgorithm(r, algRef)
			}
		}
		keyRef := "crypto/key/" + r.ID
		keys = append(keys, component{Type: "cryptographic-asset", BOMRef: keyRef, Name: keyName(r),
			Crypto:     cryptoProps{AssetType: "related-crypto-material", Material: &materialProps{Type: materialType(r), ID: r.ID, AlgorithmRef: algRef, Size: r.Bits}},
			Evidence:   keyEvidence(r),
			Properties: keyProperties(r)})
		if c := r.Certificate; c != nil {
			sigRef := ""
			if c.SigAlg != "" {
				name := sigName(c.SigAlg, c.SigHash)
				sigRef = "crypto/algorithm/" + name
				if _, ok := algs[sigRef]; !ok {
					algs[sigRef] = sigAlgorithm(c, name, sigRef)
				}
			}
			cc := component{Type: "cryptographic-asset", BOMRef: "crypto/certificate/" + c.SHA256, Name: c.Subject,
				Crypto: cryptoProps{AssetType: "certificate", Certificate: &certProps{SubjectName: c.Subject, IssuerName: c.Issuer,
					NotValidAfter: c.NotAfterTime, SignatureAlgorithmRef: sigRef, SubjectPublicKeyRef: keyRef, CertificateFormat: "X.509"}}}
			if c.Path != "" {
				cc.Evidence = &evidence{Occurrences: []occurrence{{Location: c.Path}}}
			}
			certs = append(certs, cc)
		}
	}
	refs := make([]string, 0, len(algs))
	for ref := range algs {
		refs = append(refs, ref)
	}
	sort.Strings(refs)
	for _, ref := range refs {
		d.Components = append(d.Components, algs[ref])
	}
	d.Components = append(append(d.Components, keys...), certs...)
	return d, nil
}

// Counts says how many algorithms, keys and certificates the CBOM holds.
func (d *Doc) Counts() (algs, keys, certs int) {
	for _, c := range d.Components {
		switch c.Crypto.AssetType {
		case "algorithm":
			algs++
		case "certificate":
			certs++
		default:
			keys++
		}
	}
	return
}

// Write saves the CBOM as indented JSON.
func (d *Doc) Write(path string, write func(string, []byte) error) error {
	data, err := json.MarshalIndent(d, "", "  ")
	if err != nil {
		return err
	}
	return write(path, append(data, '\n'))
}

func keyAlgorithm(r row, ref string) component {
	p := &algorithmProps{Primitive: primitive(r.Alg), Curve: r.Curve, ClassicalLevel: classicalLevel(r.Alg, r.Bits)}
	switch r.Alg {
	case "RSA", "RSA-PSS", "DSA", "DH", "Elgamal":
		if r.Bits > 0 {
			p.ParameterSet = strconv.Itoa(r.Bits)
		}
	}
	if lvl, ok := quantumLevel(r.Alg); ok {
		p.NISTQuantumLevel = &lvl
	}
	return component{Type: "cryptographic-asset", BOMRef: ref, Name: r.Label,
		Crypto: cryptoProps{AssetType: "algorithm", Algorithm: p, OID: cryptocheck.AlgOID(r.Alg, r.Bits)}}
}

func sigAlgorithm(c *cert, name, ref string) component {
	oid := cryptocheck.SigAlgOID(c.SigAlg, c.SigHash)
	if oid == "" {
		oid = cryptocheck.SigAlgOID(c.SigAlg, "")
	}
	p := &algorithmProps{Primitive: "signature"}
	if lvl, ok := quantumLevel(c.SigAlg); ok {
		p.NISTQuantumLevel = &lvl
	}
	return component{Type: "cryptographic-asset", BOMRef: ref, Name: name,
		Crypto: cryptoProps{AssetType: "algorithm", Algorithm: p, OID: oid}}
}

// sigName names a signature algorithm the way CBOMs usually do, such as SHA256withRSA.
func sigName(alg, hash string) string {
	if hash == "" {
		return alg
	}
	return strings.ToUpper(hash) + "with" + alg
}

func keyName(r row) string {
	label := r.Label
	if label == "" {
		label = r.Alg
	}
	switch materialType(r) {
	case "private-key":
		return label + " private key"
	case "public-key":
		return label + " public key"
	}
	return label + " DH parameters"
}

func materialType(r row) string {
	switch {
	case r.PrivateKey:
		return "private-key"
	case r.Kind == "dh-parameters":
		return "other"
	}
	return "public-key"
}

// keyEvidence lists every place the key sits. A copy in a binary carries its offset.
func keyEvidence(r row) *evidence {
	var occ []occurrence
	seen := map[string]bool{}
	for _, e := range r.Embedded {
		off := e.Offset
		ctx := e.Format
		if e.Section != "" {
			ctx += " in " + e.Section
		}
		occ = append(occ, occurrence{Location: e.Path, Offset: &off, AdditionalContext: ctx})
		seen[e.Path] = true
	}
	for _, p := range r.FoundIn {
		if !seen[p.Path] {
			occ = append(occ, occurrence{Location: p.Path, AdditionalContext: strings.Join(p.Forms, ", ")})
			seen[p.Path] = true
		}
	}
	for _, p := range r.Paths {
		if !seen[p] {
			occ = append(occ, occurrence{Location: p})
			seen[p] = true
		}
	}
	if len(occ) == 0 {
		return nil
	}
	return &evidence{Occurrences: occ}
}

func keyProperties(r row) []property {
	var out []property
	if r.Grade != "" {
		out = append(out, property{"trowl:grade", r.Grade})
	}
	if r.Rule != "" {
		out = append(out, property{"trowl:rule", r.Rule})
	}
	if r.TrustStore {
		out = append(out, property{"trowl:trust-store", "true"})
	}
	if r.KnownTestKey != "" {
		out = append(out, property{"trowl:known-test-key", r.KnownTestKey})
	}
	return out
}

// primitive is the CycloneDX cryptographic primitive of a key algorithm. A bare EC key can
// sign or agree keys, so its primitive is unknown.
func primitive(alg string) string {
	switch {
	case alg == "RSA" || alg == "Elgamal":
		return "pke"
	case alg == "DH" || alg == "X25519" || alg == "X448":
		return "key-agree"
	case strings.HasPrefix(alg, "ML-KEM") || strings.Contains(alg, "+ML-KEM"):
		return "kem"
	case alg == "EC":
		return "unknown"
	case alg == "RSA-PSS", alg == "DSA", alg == "Ed25519", alg == "Ed448", alg == "ECDSA", alg == "SM2",
		strings.HasPrefix(alg, "GOST"), alg == "LMS", strings.HasPrefix(alg, "XMSS"),
		strings.Contains(alg, "ML-DSA"), strings.Contains(alg, "SLH-DSA"), cryptocheck.PreStandard(alg):
		return "signature"
	}
	return "unknown"
}

// classicalLevel is a key's classical security in bits, per NIST SP 800-57 Part 1, or 0 when
// it doesn't apply or isn't known.
func classicalLevel(alg string, bits int) int {
	switch alg {
	case "RSA", "RSA-PSS", "DSA", "DH", "Elgamal":
		for _, s := range []struct{ bits, level int }{{15360, 256}, {7680, 192}, {3072, 128}, {2048, 112}, {1024, 80}} {
			if bits >= s.bits {
				return s.level
			}
		}
	case "Ed25519", "X25519":
		return 128
	case "Ed448", "X448":
		return 224
	case "EC", "ECDSA", "SM2", "GOST R 34.10-2001", "GOST R 34.10-2012":
		return bits / 2
	}
	return 0
}

// quantumLevel is NIST's post-quantum security category for an algorithm: 0 for a classical
// one that a quantum computer breaks. ok is false when no category applies.
func quantumLevel(alg string) (int, bool) {
	if cryptocheck.QuantumVulnerable(alg) || alg == "ECDSA" || alg == "RSA-PSS" {
		return 0, true
	}
	base := alg
	if i := strings.Index(alg, "+"); i > 0 && strings.HasPrefix(alg, "ML-") {
		base = alg[:i] // a composite holds as long as its ML-DSA or ML-KEM half does
	}
	base = strings.TrimPrefix(base, "Hash")
	switch base {
	case "ML-KEM-512", "Falcon-512", "Falcon-padded-512":
		return 1, true
	case "ML-DSA-44":
		return 2, true
	case "ML-KEM-768", "ML-DSA-65":
		return 3, true
	case "ML-KEM-1024", "ML-DSA-87", "Falcon-1024", "Falcon-padded-1024", "P-384+ML-KEM-1024":
		return 5, true
	}
	if strings.HasPrefix(base, "SLH-DSA-") {
		switch {
		case strings.Contains(base, "-128"):
			return 1, true
		case strings.Contains(base, "-192"):
			return 3, true
		case strings.Contains(base, "-256"):
			return 5, true
		}
	}
	return 0, false
}

func uuid4() string {
	var b [16]byte
	rand.Read(b[:])
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}
