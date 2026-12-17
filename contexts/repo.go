package contexts

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"
)

// Repo names a repository, or every repository under a path prefix, by host
// and path: "uber.entire.io/et/system/component", "github.com/acme". The host
// is part of the name, so the same path on two clusters names two different
// repositories.
//
// A Repo is only made by ParseRepo, so it is always in canonical form: host
// and path lower-cased, credentials, a default port (22, 80 or 443) and a
// trailing ".git" dropped.
type Repo struct {
	host string
	path string
}

// ParseRepo reads a git remote URL, in any form git accepts for a network
// remote ("entire://host/path", "https://host/path.git",
// "ssh://git@host:2222/path", "git@host:path"), or a canonical "host/path" as
// Repo.String writes it. The path may be empty or a prefix, naming a whole
// host or project.
//
// A forge shorthand such as "gh/acme/repo" is refused rather than guessed at:
// "gh" is not a host.
func ParseRepo(s string) (Repo, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return Repo{}, errors.New("empty repository")
	}
	host, port, path, err := splitRemote(s)
	if err != nil {
		return Repo{}, fmt.Errorf("repository %q: %w", s, err)
	}
	r, err := newRepo(host, port, path)
	if err != nil {
		return Repo{}, fmt.Errorf("repository %q: %w", s, err)
	}
	return r, nil
}

func splitRemote(s string) (host, port, path string, err error) {
	if strings.Contains(s, "://") {
		u, err := url.Parse(s)
		if err != nil {
			return "", "", "", errors.New("not a valid URL")
		}
		if u.Host == "" {
			return "", "", "", errors.New("a local path names no host")
		}
		return u.Hostname(), u.Port(), u.Path, nil
	}
	if bracketed, ok := strings.CutPrefix(s, "["); ok {
		host, rest, found := strings.Cut(bracketed, "]")
		if !found {
			return "", "", "", errors.New("unclosed [ in host")
		}
		if withPort, ok := strings.CutPrefix(rest, ":"); ok {
			port, path, _ = strings.Cut(withPort, "/")
			return host, port, path, nil
		}
		return host, "", strings.TrimPrefix(rest, "/"), nil
	}
	colon := strings.IndexByte(s, ':')
	slash := strings.IndexByte(s, '/')
	if colon >= 0 && (slash < 0 || colon < slash) {
		authority, rest := s[:colon], s[colon+1:]
		if at := strings.LastIndexByte(authority, '@'); at >= 0 {
			return authority[at+1:], "", rest, nil
		}
		if p, tail, _ := strings.Cut(rest, "/"); isPort(p) {
			return authority, p, tail, nil
		}
		return authority, "", rest, nil
	}
	host, path, _ = strings.Cut(s, "/")
	return host, "", path, nil
}

func newRepo(host, port, path string) (Repo, error) {
	host = strings.ToLower(strings.Trim(host, "[]"))
	if host == "" {
		return Repo{}, errors.New("no host")
	}
	if !validHost(host) {
		return Repo{}, fmt.Errorf("%q is not a host name", host)
	}
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	switch port {
	case "", "22", "80", "443":
	default:
		if !isPort(port) {
			return Repo{}, fmt.Errorf("%q is not a port", port)
		}
		host += ":" + port
	}

	path = strings.TrimSuffix(strings.Trim(path, "/"), ".git")
	path = strings.ToLower(strings.Trim(path, "/"))
	if path != "" {
		for seg := range strings.SplitSeq(path, "/") {
			if seg == "" || seg == "." || seg == ".." || strings.ContainsAny(seg, " \t") {
				return Repo{}, fmt.Errorf("path %q has an invalid segment", path)
			}
		}
	}
	return Repo{host: host, path: path}, nil
}

// validHost accepts an IP address, localhost, or a dotted DNS name. A single
// label is refused, so forge shorthands like "gh" and "et" never pass as hosts.
func validHost(host string) bool {
	if host == "localhost" || net.ParseIP(host) != nil {
		return true
	}
	labels := strings.Split(host, ".")
	if len(labels) < 2 {
		return false
	}
	for _, label := range labels {
		if label == "" {
			return false
		}
		for _, r := range label {
			if (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '-' && r != '_' {
				return false
			}
		}
	}
	return true
}

func isPort(s string) bool {
	if s == "" || len(s) > 5 {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

// String is the canonical "host/path" form, the key contexts.json stores.
func (r Repo) String() string {
	if r.path == "" {
		return r.host
	}
	return r.host + "/" + r.path
}

// IsZero reports whether r names nothing.
func (r Repo) IsZero() bool { return r.host == "" }

// Contains reports whether r is other or a path prefix of it on the same
// host: "github.com/acme" contains "github.com/acme/work" but not
// "github.com/acme-labs/work" or "ghe.acme.com/acme/work".
func (r Repo) Contains(other Repo) bool {
	if r.IsZero() || r.host != other.host {
		return false
	}
	return r.path == "" || other.path == r.path || strings.HasPrefix(other.path, r.path+"/")
}

func (r Repo) depth() int {
	if r.path == "" {
		return 0
	}
	return strings.Count(r.path, "/") + 1
}
