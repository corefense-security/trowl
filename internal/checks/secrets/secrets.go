// Package secrets finds private keys, baked-in host keys and well-known token formats.
//
// Matched values are never written to the report. Evidence carries their SHA-256
// so identical secrets across images can be correlated.
package secrets

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"strings"

	cryptocheck "github.com/corefense-security/trowl/internal/checks/crypto"
	"github.com/corefense-security/trowl/internal/model"
	"github.com/corefense-security/trowl/internal/py"
	"github.com/corefense-security/trowl/internal/pyjson"
)

const maxBytes = 4 * 1024 * 1024

// pemBegin matches the BEGIN line. The matching END line (same kind, within pemMaxBody) is found
// by hand because Go's regexp has no backreferences.
var pemBegin = regexp.MustCompile(`-----BEGIN ((?:RSA |EC |DSA |OPENSSH |ENCRYPTED |ED25519 )?PRIVATE KEY)-----`)

// As long as crypto accepts: every private key it inventories also gets its finding here.
const pemMaxBody = 64 << 10

var putty = regexp.MustCompile(`PuTTY-User-Key-File-\d: [\w-]+\r?\nEncryption: ([\w-]+)`)
var puttyEnd = regexp.MustCompile(`(?m)^Private-(?:MAC|Hash): [0-9a-fA-F]+\r?$`)
var privateKeyJSON = regexp.MustCompile(`"private_key"\s*:\s*("-----BEGIN)`)

var (
	pgpBegin = []byte("-----BEGIN PGP PRIVATE KEY BLOCK-----")
	pgpEnd   = []byte("-----END PGP PRIVATE KEY BLOCK-----")
)

// pgpPrivateBlocks finds armored PGP private key blocks, each at most 64 KiB.
func pgpPrivateBlocks(data []byte) [][2]int {
	var out [][2]int
	for pos := 0; ; {
		i := bytes.Index(data[pos:], pgpBegin)
		if i < 0 {
			return out
		}
		start := pos + i
		window := data[start:min(len(data), start+64<<10)]
		j := bytes.Index(window, pgpEnd)
		if j < 0 {
			pos = start + len(pgpBegin)
			continue
		}
		out = append(out, [2]int{start, start + j + len(pgpEnd)})
		pos = start + j + len(pgpEnd)
	}
}

type token struct {
	check, title string
	re           *regexp.Regexp
}

// Kept to formats with a low false-positive rate.
var tokens = []token{
	{"secrets.aws-access-key", "AWS access key ID", regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`)},
	{"secrets.github-token", "GitHub token", regexp.MustCompile(`\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{60,})\b`)},
	{"secrets.gitlab-token", "GitLab personal access token", regexp.MustCompile(`\bglpat-[A-Za-z0-9_-]{20,}\b`)},
	{"secrets.slack-token", "Slack token", regexp.MustCompile(`\bxox[abposr]-[A-Za-z0-9-]{10,}\b`)},
	{"secrets.google-api-key", "Google API key", regexp.MustCompile(`\bAIza[0-9A-Za-z_-]{35}\b`)},
}

// Host keys generated at build time are shared by every device flashed with the image.
var hostKeyPaths = regexp.MustCompile(`^/etc/(?:ssh/ssh_host_\w+_key|dropbear/dropbear_\w+_host_key)$`)

func setHash(value []byte, ev *pyjson.Obj) {
	sum := sha256.Sum256(value)
	ev.Set("sha256", hex.EncodeToString(sum[:]))
}

// setStrength adds what the crypto check makes of the key. key_id is the crypto inventory row
// for the same key, the report can link the two. The finding stays one per key: its
// strength goes here, not into a crypto finding of its own.
func setStrength(imagePath string, info cryptocheck.Info, ok bool, ev *pyjson.Obj) {
	if !ok {
		return
	}
	ev.Set("alg", info.Alg)
	ev.Set("bits", nilIfZero(info.Bits))
	ev.Set("curve", nilIfEmpty(info.Curve))
	ev.Set("spki_sha256", nilIfEmpty(info.SPKI))
	ev.Set("key_id", info.ID)
	ev.Set("grade", info.Grade.Level)
	ev.Set("rule", nilIfEmpty(info.Grade.Rule))
	ev.Set("test_material", cryptocheck.IsTestPath(imagePath))
}

func nilIfZero(n int) any {
	if n == 0 {
		return nil
	}
	return n
}

func nilIfEmpty(s string) any {
	if s == "" {
		return nil
	}
	return s
}

type pemMatch struct {
	start, end int
	kind       string
	body       []byte
}

// pemMatches finds each -----BEGIN (KIND)----- with its -----END KIND----- within pemMaxBody.
func pemMatches(data []byte) []pemMatch {
	var out []pemMatch
	pos := 0
	for pos <= len(data) {
		loc := pemBegin.FindSubmatchIndex(data[pos:])
		if loc == nil {
			break
		}
		start, bodyStart := pos+loc[0], pos+loc[1]
		kind := string(data[pos+loc[2] : pos+loc[3]])
		end := []byte("-----END " + kind + "-----")
		limit := bodyStart + pemMaxBody + len(end)
		if limit > len(data) {
			limit = len(data)
		}
		if i := bytes.Index(data[bodyStart:limit], end); i >= 0 {
			out = append(out, pemMatch{start, bodyStart + i + len(end), kind, data[bodyStart : bodyStart+i]})
			pos = bodyStart + i + len(end)
			continue
		}
		pos = start + 1
	}
	return out
}

// wholeFileKeys reports secret keys that make up a whole binary file: an OpenPGP secret
// keyring, a PKCS #12 keystore, or a GnuPG agent key. The hash covers the file. A file with
// several keys gets a finding for each, told apart by key_id.
func wholeFileKeys(imagePath string, data []byte) []model.Finding {
	finding := func(title string, encrypted bool, info cryptocheck.Info, ok bool, detail string) model.Finding {
		ev := pyjson.O("offset", 0, "encrypted", encrypted, "embedded", false)
		setHash(data, ev)
		setStrength(imagePath, info, ok, ev)
		return model.Finding{Check: "secrets.private-key", Path: imagePath, Title: title, Detail: detail, Evidence: ev}
	}
	if cryptocheck.IsPGPSecretKeyring(data) {
		return pgpFindings(imagePath, 0, data, "secret keyring")
	}
	if len(data) > 0 && data[0] == 0x30 {
		if keys, protected, ok := cryptocheck.DescribePFX(data); ok {
			if protected {
				return []model.Finding{finding("Password-protected PKCS#12 keystore", true, cryptocheck.Info{}, false,
					"Its contents can't be read without the password, which may well ship alongside it.")}
			}
			var out []model.Finding
			for _, info := range keys {
				out = append(out, finding("Unprotected PKCS#12 keystore", false, info, true,
					"The keystore opens with an empty password, its private key is as good as in the clear."))
			}
			if out != nil {
				return out
			}
		}
	}
	if info, encrypted, ok := cryptocheck.DescribeDER(data); ok {
		return []model.Finding{finding(encryptedWord(encrypted)+" DER private key", encrypted, info, true, "")}
	}
	if info, ok := cryptocheck.DescribeDropbear(data); ok {
		return []model.Finding{finding("Unencrypted Dropbear private key", false, info, true, "")}
	}
	if keys := cryptocheck.DescribeJWK(data); len(keys) > 0 {
		var out []model.Finding
		for _, info := range keys {
			out = append(out, finding("Private key in a JSON Web Key", false, info, true, ""))
		}
		return out
	}
	if info, protected, ok := cryptocheck.DescribeGnuPG(data); ok {
		return []model.Finding{finding(encryptedWord(protected)+" GnuPG private key", protected, info, true, "")}
	}
	return nil
}

// pgpFindings reports each secret key, primary or subkey, in an armored block or a binary
// keyring at offset. The hash covers the block. When no key in it can be read, its one finding
// leaves encrypted out.
func pgpFindings(imagePath string, offset int, block []byte, what string) []model.Finding {
	keys := cryptocheck.PGPSecrets(block)
	if len(keys) == 0 {
		ev := pyjson.O("offset", offset, "embedded", false)
		setHash(block, ev)
		return []model.Finding{{Check: "secrets.private-key", Path: imagePath, Title: "PGP " + what, Evidence: ev}}
	}
	out := make([]model.Finding, 0, len(keys))
	for _, k := range keys {
		ev := pyjson.O("offset", offset, "encrypted", k.Encrypted, "embedded", false)
		setHash(block, ev)
		setStrength(imagePath, k.Info, true, ev)
		out = append(out, model.Finding{Check: "secrets.private-key", Path: imagePath,
			Title: encryptedWord(k.Encrypted) + " PGP " + what, Evidence: ev})
	}
	return out
}

// embeddedKeys reports the private keys compiled into a binary. The hash covers the key's bytes
// as they sit in the file: the PEM text, or the DER.
func embeddedKeys(imagePath, real string) []model.Finding {
	var out []model.Finding
	found, _ := cryptocheck.ScanELF(real)
	for _, e := range found {
		if !e.Private() {
			continue // public keys and certificates aren't secrets; the crypto check grades them
		}
		info := e.Info()
		// A library's own test key is published with its source, shipping it exposes
		// nothing. It still gets its inventory row, tagged, from the crypto check.
		if _, known := cryptocheck.KnownTestKey(info.ID); known {
			continue
		}
		title := "Private key embedded in binary"
		switch {
		case e.Format == "PKCS#12" && e.Encrypted:
			title = "Password-protected PKCS#12 keystore embedded in binary"
		case e.Format == "PKCS#12":
			title = "Unprotected PKCS#12 keystore embedded in binary"
		case e.Encrypted:
			title = "Encrypted private key embedded in binary"
		}
		ev := pyjson.O("offset", e.Offset, "encrypted", e.Encrypted, "embedded", true, "format", e.Format,
			"section", nilIfEmpty(e.Where.Section))
		setHash(e.Raw, ev)
		setStrength(imagePath, info, true, ev)
		out = append(out, model.Finding{Check: "secrets.private-key", Path: imagePath, Title: title,
			Detail: "Anyone with a copy of the firmware can extract it.", Evidence: ev})
	}
	return out
}

// pemEncrypted says whether a PEM private key is passphrase protected.
func pemEncrypted(m pemMatch) bool {
	if strings.HasPrefix(m.kind, "ENCRYPTED") || bytes.Contains(m.body, []byte("Proc-Type: 4,ENCRYPTED")) {
		return true
	}
	if m.kind != "OPENSSH PRIVATE KEY" {
		return false
	}
	// The base64 body names the cipher, and "none" means an unprotected key.
	// Split on ASCII whitespace only, as Python's bytes.split() does with no argument.
	joined := bytes.Join(bytes.FieldsFunc(m.body, func(r rune) bool {
		return r == ' ' || r == '\t' || r == '\n' || r == '\r' || r == '\v' || r == '\f'
	}), nil)
	if len(joined) > 200 {
		joined = joined[:200]
	}
	raw, ok := py.B64DecodeLenient(append(append([]byte{}, joined...), '=', '='))
	if !ok {
		return false
	}
	if len(raw) > 64 {
		raw = raw[:64]
	}
	return !bytes.Contains(raw, []byte("none"))
}

func encryptedWord(encrypted bool) string {
	if encrypted {
		return "Encrypted"
	}
	return "Unencrypted"
}

func inRanges(ranges [][2]int, i int) bool {
	for _, r := range ranges {
		if i >= r[0] && i < r[1] {
			return true
		}
	}
	return false
}

// jsonPrivateKeys reports each "private_key" field holding a PEM key, as in a service account
// file, and where in data each string value sits. The hash covers the PEM block once its
// escapes are decoded, the same bytes as the key saved on its own, so copies match.
func jsonPrivateKeys(imagePath string, data []byte) (out []model.Finding, values [][2]int) {
	for _, loc := range privateKeyJSON.FindAllSubmatchIndex(data, -1) {
		var key string
		dec := json.NewDecoder(bytes.NewReader(data[loc[2]:]))
		if err := dec.Decode(&key); err != nil {
			continue
		}
		values = append(values, [2]int{loc[2], loc[2] + int(dec.InputOffset())})
		block, encrypted := []byte(strings.TrimSpace(key)), false
		if ms := pemMatches(block); len(ms) > 0 {
			block, encrypted = block[ms[0].start:ms[0].end], pemEncrypted(ms[0])
		}
		ev := pyjson.O("offset", loc[0], "encrypted", encrypted, "embedded", false)
		setHash(block, ev)
		info, ok := cryptocheck.DescribePrivateKey(block)
		setStrength(imagePath, info, ok, ev)
		out = append(out, model.Finding{Check: "secrets.private-key-json", Path: imagePath,
			Title: "Private key embedded in JSON", Evidence: ev})
	}
	return out, values
}

// ScanFile finds the secrets in one file.
func ScanFile(imagePath, real string) []model.Finding {
	findings, data := scanFile(imagePath, real)
	if hostKeyPaths.MatchString(imagePath) {
		findings = markHostKey(findings, imagePath, data)
	}
	return findings
}

const (
	hostKeyTitle  = "SSH host key baked into the image"
	hostKeyDetail = "Every device flashed with this image shares the same host identity; " +
		"generate host keys on first boot instead."
)

// markHostKey flags the file's key as a host key. A key we couldn't parse still gets a
// finding, hashed over the whole file if we read it.
func markHostKey(findings []model.Finding, imagePath string, data []byte) []model.Finding {
	for i, f := range findings {
		if f.Check == "secrets.private-key" {
			f.Evidence.Set("host_key", true)
			findings[i].Title, findings[i].Detail = hostKeyTitle, hostKeyDetail
			return findings
		}
	}
	ev := pyjson.O("host_key", true)
	if data != nil {
		setHash(data, ev)
	}
	return append(findings, model.Finding{Check: "secrets.private-key", Path: imagePath,
		Title: hostKeyTitle, Detail: hostKeyDetail, Evidence: ev})
}

// scanFile also returns the file's contents when it read them. A file that trips a bug in a
// parser keeps whatever was found before it, and the scan goes on.
func scanFile(imagePath, real string) (findings []model.Finding, data []byte) {
	defer func() { recover() }()
	if cryptocheck.IsELFFile(real) {
		// Only private keys are looked for in binaries, and only ones the crypto check can
		// prove are real; tokens and the like would be guesswork among machine code.
		return embeddedKeys(imagePath, real), nil
	}
	fi, err := os.Stat(real)
	if err != nil || fi.Size() > maxBytes {
		return nil, nil
	}
	data, err = os.ReadFile(real)
	if err != nil {
		return nil, nil
	}

	// A key pasted into JSON is reported once, by the JSON scan below, not again as the PEM or
	// PGP text inside the string.
	jsonKeys, inJSON := jsonPrivateKeys(imagePath, data)
	for _, m := range pemMatches(data) {
		if inRanges(inJSON, m.start) {
			continue
		}
		encrypted := pemEncrypted(m)
		ev := pyjson.O("offset", m.start, "encrypted", encrypted, "embedded", false)
		setHash(data[m.start:m.end], ev)
		info, ok := cryptocheck.DescribePrivateKey(data[m.start:m.end])
		setStrength(imagePath, info, ok, ev)
		findings = append(findings, model.Finding{Check: "secrets.private-key", Path: imagePath,
			Title: fmt.Sprintf("%s %s", encryptedWord(encrypted), strings.ToLower(m.kind)), Evidence: ev})
	}
	puttyMatches := putty.FindAllSubmatchIndex(data, -1)
	for i, loc := range puttyMatches {
		encrypted := string(data[loc[2]:loc[3]]) != "none"
		end := len(data)
		if i+1 < len(puttyMatches) {
			end = puttyMatches[i+1][0]
		}
		// Include the key body, stopping at its MAC instead of unrelated trailing text.
		if tail := puttyEnd.FindIndex(data[loc[1]:end]); tail != nil {
			end = loc[1] + tail[1]
		}
		ev := pyjson.O("offset", loc[0], "encrypted", encrypted, "embedded", false)
		setHash(bytes.TrimSpace(data[loc[0]:end]), ev)
		info, ok := cryptocheck.DescribePuTTY(data[loc[0]:end])
		setStrength(imagePath, info, ok, ev)
		findings = append(findings, model.Finding{Check: "secrets.private-key", Path: imagePath,
			Title: encryptedWord(encrypted) + " PuTTY private key", Evidence: ev})
	}
	for _, loc := range pgpPrivateBlocks(data) {
		if !inRanges(inJSON, loc[0]) {
			findings = append(findings, pgpFindings(imagePath, loc[0], data[loc[0]:loc[1]], "private key")...)
		}
	}
	findings = append(findings, wholeFileKeys(imagePath, data)...)
	for _, t := range tokens {
		for _, loc := range t.re.FindAllIndex(data, -1) {
			ev := pyjson.O("offset", loc[0])
			setHash(data[loc[0]:loc[1]], ev)
			findings = append(findings, model.Finding{Check: t.check, Path: imagePath,
				Title: t.title, Evidence: ev})
		}
	}
	findings = append(findings, jsonKeys...)
	return findings, data
}
