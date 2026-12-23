package crypto

import (
	_ "embed"
	"strings"
)

//go:embed known_keys.txt
var knownKeysTxt string

// knownKeys maps an inventory id to where the key is published.
var knownKeys = func() map[string]string {
	m := map[string]string{}
	for _, line := range strings.Split(knownKeysTxt, "\n") {
		line, _, _ = strings.Cut(line, "#")
		id, source, ok := strings.Cut(strings.TrimSpace(line), " ")
		if ok {
			m[id] = strings.TrimSpace(source)
		}
	}
	return m
}()

// KnownTestKey says whether a key is one that libraries ship for their own tests, and whose.
func KnownTestKey(id string) (string, bool) {
	s, ok := knownKeys[id]
	return s, ok
}
