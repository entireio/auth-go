package contexts

import (
	"errors"
	"fmt"
	"net/url"
	"strings"
)

// Repo names a repository, or every repository under a path prefix, by
// cluster host and path: "uber.entire.io/et/system/component",
// "aws-us-east-2.entire.io/gh/acme". The host is part of the name, so the same
// path on two clusters names two different repositories.
//
// A Repo is only made by ParseRepo, so it is always in canonical form: host
// and path lower-cased, credentials, port 443 and a trailing ".git" dropped.
type Repo struct {
	host string
	path string
}

// ParseRepo reads an entire:// remote URL ("entire://host/gh/acme/work.git")
// or a canonical "host/path" as Repo.String writes it. The path may be empty
// or a prefix, naming a whole cluster or project.
//
// A forge shorthand such as "gh/acme/work" is refused rather than guessed at:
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
	if scheme, _, ok := strings.Cut(s, "://"); ok {
		if !strings.EqualFold(scheme, "entire") {
			return "", "", "", fmt.Errorf("only entire:// remotes are supported, not %s://", scheme)
		}
		u, err := url.Parse(s)
		if err != nil {
			return "", "", "", errors.New("not a valid URL")
		}
		return u.Hostname(), u.Port(), u.Path, nil
	}
	hostPort, path, _ := strings.Cut(s, "/")
	host, port, _ = strings.Cut(hostPort, ":")
	return host, port, path, nil
}

func newRepo(host, port, path string) (Repo, error) {
	host = strings.ToLower(host)
	if host == "" {
		return Repo{}, errors.New("no host")
	}
	if !validHost(host) {
		return Repo{}, fmt.Errorf("%q is not a host name", host)
	}
	switch port {
	case "", "443":
	default:
		if !isPort(port) {
			return Repo{}, fmt.Errorf("%q is not a port", port)
		}
		host += ":" + port
	}

	path = strings.ToLower(strings.Trim(path, "/"))
	for strings.HasSuffix(path, ".git") {
		path = strings.Trim(strings.TrimSuffix(path, ".git"), "/")
	}
	if path != "" {
		for seg := range strings.SplitSeq(path, "/") {
			if seg == "" || seg == "." || seg == ".." || strings.ContainsAny(seg, " \t") {
				return Repo{}, fmt.Errorf("path %q has an invalid segment", path)
			}
		}
	}
	return Repo{host: host, path: path}, nil
}

// validHost accepts localhost or a dotted name such as a cluster host or an
// IPv4 address. A single label is refused, so forge shorthands like "gh" and
// "et" never pass as hosts.
func validHost(host string) bool {
	if host == "localhost" {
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
// host: "uber.entire.io/gh/acme" contains "uber.entire.io/gh/acme/work" but
// not "uber.entire.io/gh/acme-labs/work" or "infosys.entire.io/gh/acme/work".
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
