package crypto

import (
	_ "embed"
	"path"

	"gopkg.in/yaml.v3"
)

//go:embed policy/default.yaml
var defaultPolicy []byte

type rule struct {
	ID      string   `yaml:"id"`
	Alg     []string `yaml:"alg"`
	Curve   []string `yaml:"curve"`
	MinBits int      `yaml:"min_bits"`
	MaxBits int      `yaml:"max_bits"`
	Digest  []string `yaml:"digest"`
	Grade   string   `yaml:"grade"`
	Why     string   `yaml:"why"`
	Note    string   `yaml:"note"`
	Ref     string   `yaml:"ref"`
	URL     string   `yaml:"url"`
}

type policyFile struct {
	Keys, Signatures []rule
	Expiry           struct {
		WarnDays int `yaml:"warn_days"`
	}
}

var policy = func() policyFile {
	var p policyFile
	if err := yaml.Unmarshal(defaultPolicy, &p); err != nil {
		panic("crypto policy: " + err.Error()) // embedded, a test catches this
	}
	return p
}()

// The grades, worst first.
const (
	Broken  = "broken"
	Flagged = "flagged"
	Unknown = "unknown"
	OK      = "ok"
)

var rank = map[string]int{Broken: 0, Flagged: 1, Unknown: 2, OK: 3}

// Grade is a policy verdict, the rule behind it, and the guidance that rule follows.
type Grade struct {
	Level, Rule, Why, Note, Ref, URL string
}

// Worse returns whichever grade is the more serious.
func Worse(a, b Grade) Grade {
	if rank[b.Level] < rank[a.Level] {
		return b
	}
	return a
}

func anyMatch(patterns []string, s string) bool {
	for _, p := range patterns {
		if ok, _ := path.Match(p, s); ok {
			return true
		}
	}
	return false
}

func verdict(r rule) Grade {
	return Grade{Level: r.Grade, Rule: r.ID, Why: r.Why, Note: r.Note, Ref: r.Ref, URL: r.URL}
}

// GradeKey grades a key by algorithm, size and curve.
func GradeKey(alg string, bits int, curveName string) Grade {
	switch {
	case alg == "" || len(alg) >= 7 && alg[:7] == "unknown":
		return Grade{Level: Unknown, Why: "algorithm not readable"}
	case (alg == "RSA" || alg == "EC" || alg == "DH" || alg == "Elgamal") && bits == 0:
		// A key we couldn't open, or a curve we don't know: no size to judge.
		return Grade{Level: Unknown, Why: "key size not readable"}
	}
	for _, r := range policy.Keys {
		if len(r.Alg) > 0 && !anyMatch(r.Alg, alg) {
			continue
		}
		if len(r.Curve) > 0 && !anyMatch(r.Curve, curveName) {
			continue
		}
		if (r.MinBits > 0 && bits < r.MinBits) || (r.MaxBits > 0 && bits > r.MaxBits) {
			continue
		}
		return verdict(r)
	}
	return Grade{Level: Unknown}
}

// GradeDigest grades the hash a signature was made with. ok is false when no rule covers it,
// which means the digest is fine.
func GradeDigest(digest string) (Grade, bool) {
	for _, r := range policy.Signatures {
		if anyMatch(r.Digest, digest) {
			return verdict(r), true
		}
	}
	return Grade{Level: OK}, false
}
