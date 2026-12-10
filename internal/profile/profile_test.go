package profile

import "testing"

func TestSPIFFEID(t *testing.T) {
	for id, ok := range map[string]bool{
		"spiffe://example.org":                true,
		"spiffe://example.org/ns/prod/sa/api": true,
		"spiffe://example.org/":               false,
		"spiffe://Example.org/a":              false,
		"spiffe:///a":                         false,
		"spiffe://example.org/a//b":           false,
		"spiffe://example.org/a/./b":          false,
		"spiffe://example.org/a?x=1":          false,
		"spiffe://example.org/a b":            false,
	} {
		if err := checkSPIFFEID(id); (err == nil) != ok {
			t.Errorf("%s: %v", id, err)
		}
	}
}

func TestGitHubSubject(t *testing.T) {
	for sub, want := range map[string]string{
		"repo:o/r:ref:refs/heads/main": "repository o/r, refs/heads/main, with no environment",
		"repo:o/r:pull_request":        "repository o/r, a pull_request run: a trust policy matching this subject admits any pull request's workflow",
		"repo_owner_id:7:repo:o/r":     "a customized subject: the repository or organization chose its claims",
	} {
		if got := ghSubject(sub); got != want {
			t.Errorf("%s: %s", sub, got)
		}
	}
}
