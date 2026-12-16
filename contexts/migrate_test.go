package contexts_test

import (
	"context"
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/entireio/auth-go/contexts"
	"github.com/entireio/auth-go/tokenmanager"
	"github.com/entireio/auth-go/tokens"
)

const testClientID = "entire-cli"

const legacyFile = `{
  "current_context": "gh",
  "contexts": [
    {"name": "gh", "core_url": "https://us.example", "handle": "octocat", "keychain_service": "kc:gh"},
    {"name": "goog", "core_url": "https://au.example", "handle": "google-1018", "keychain_service": "kc:goog"},
    {"name": "gone", "core_url": "https://eu.example", "handle": "ghost", "keychain_service": "kc:gone"},
    {"name": "done", "core_url": "https://us.example", "provider_id": "workos:user_01J8", "sub": "acct-2", "keychain_service": "kc:done"}
  ]
}`

var storedClaims = map[string]*tokens.UnverifiedClaims{
	"octocat":     {Subject: "acct-1", Handle: "octocat", Provider: "github", ProviderUserID: "583231"},
	"google-1018": {Subject: "acct-1", Handle: "google-1018", Provider: "google", ProviderUserID: "1018"},
}

func claimsByHandle(c *contexts.Context) (*tokens.UnverifiedClaims, error) {
	return storedClaims[c.LegacyHandle], nil
}

func migration(t *testing.T) contexts.HandleMigration {
	t.Helper()
	return contexts.HandleMigration{
		ClientID: testClientID,
		LockDir:  t.TempDir(),
		Claims:   claimsByHandle,
		Copy:     func(*contexts.Context, string) error { return nil },
		Retire:   func(*contexts.Context, string) error { return nil },
	}
}

func TestMigrateLegacyHandles(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	writeRaw(t, dir, legacyFile)
	path := filepath.Join(dir, contexts.FileName)

	var copied, retired []string
	m := migration(t)
	m.Copy = func(c *contexts.Context, providerID string) error {
		copied = append(copied, c.Name+"="+providerID)
		return nil
	}
	m.Retire = func(c *contexts.Context, legacyHandle string) error {
		if raw := readRaw(t, path); !strings.Contains(raw, `"provider_id": "`+c.ProviderID+`"`) {
			t.Errorf("Retire(%q) ran before contexts.json named %s:\n%s", c.Name, c.ProviderID, raw)
		}
		retired = append(retired, c.Name+"="+legacyHandle)
		return nil
	}
	if err := contexts.MigrateLegacyHandles(t.Context(), dir, m); err != nil {
		t.Fatalf("MigrateLegacyHandles: %v", err)
	}
	if want := []string{"gh=github:583231", "goog=google:1018"}; !slices.Equal(copied, want) {
		t.Errorf("Copy ran for %v, want %v", copied, want)
	}
	if want := []string{"gh=octocat", "goog=google-1018"}; !slices.Equal(retired, want) {
		t.Errorf("Retire ran for %v, want %v", retired, want)
	}

	doc := readDoc(t, dir)
	for name, want := range map[string]map[string]any{
		"gh":   {"provider_id": "github:583231", "sub": "acct-1", "handle": nil},
		"goog": {"provider_id": "google:1018", "sub": "acct-1", "handle": nil},
		"gone": {"provider_id": nil, "sub": nil, "handle": "ghost"},
		"done": {"provider_id": "workos:user_01J8", "sub": "acct-2", "handle": nil},
	} {
		c := contextByName(t, doc, name)
		for k, v := range want {
			wantField(t, c, k, v)
		}
	}
}

func TestMigrateLegacyHandles_MigratesOnce(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	writeRaw(t, dir, legacyFile)
	var asked []string
	m := migration(t)
	m.Claims = func(c *contexts.Context) (*tokens.UnverifiedClaims, error) {
		asked = append(asked, c.Name)
		return claimsByHandle(c)
	}
	for range 2 {
		if err := contexts.MigrateLegacyHandles(t.Context(), dir, m); err != nil {
			t.Fatalf("MigrateLegacyHandles: %v", err)
		}
	}
	if want := []string{"gh", "goog", "gone", "gone"}; !slices.Equal(asked, want) {
		t.Errorf("Claims ran for %v, want %v: only the unmigrated gone is retried", asked, want)
	}
}

func TestMigrateLegacyHandles_ErrorsSkipOnlyTheirContext(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	writeRaw(t, dir, legacyFile)
	errClaims := errors.New("keychain locked")
	errCopy := errors.New("keychain full")
	errRetire := errors.New("keychain busy")
	m := migration(t)
	m.Claims = func(c *contexts.Context) (*tokens.UnverifiedClaims, error) {
		if c.Name == "gh" {
			return nil, errClaims
		}
		return &tokens.UnverifiedClaims{Subject: "acct-" + c.Name, Provider: "google", ProviderUserID: c.Name}, nil
	}
	m.Copy = func(c *contexts.Context, _ string) error {
		if c.Name == "gone" {
			return errCopy
		}
		return nil
	}
	m.Retire = func(*contexts.Context, string) error { return errRetire }
	err := contexts.MigrateLegacyHandles(t.Context(), dir, m)
	for _, want := range []error{errClaims, errCopy, errRetire} {
		if !errors.Is(err, want) {
			t.Errorf("MigrateLegacyHandles = %v, want it to include %v", err, want)
		}
	}
	doc := readDoc(t, dir)
	wantField(t, contextByName(t, doc, "gh"), "handle", "octocat")
	wantField(t, contextByName(t, doc, "goog"), "provider_id", "google:goog")
	wantField(t, contextByName(t, doc, "gone"), "handle", "ghost")
}

func TestMigrateLegacyHandles_NothingToMigrateLeavesFileAlone(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name   string
		claims *tokens.UnverifiedClaims
	}{
		{"no stored token", nil},
		{"token without provider claims", &tokens.UnverifiedClaims{Subject: "acct-1", Handle: "octocat"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			writeRaw(t, dir, legacyFile)
			path := filepath.Join(dir, contexts.FileName)
			before := readRaw(t, path)
			m := migration(t)
			m.Claims = func(*contexts.Context) (*tokens.UnverifiedClaims, error) { return tc.claims, nil }
			m.Copy = func(*contexts.Context, string) error { t.Error("Copy called"); return nil }
			m.Retire = func(*contexts.Context, string) error { t.Error("Retire called"); return nil }
			if err := contexts.MigrateLegacyHandles(t.Context(), dir, m); err != nil {
				t.Fatalf("MigrateLegacyHandles: %v", err)
			}
			if after := readRaw(t, path); after != before {
				t.Errorf("file rewritten\nbefore: %s\nafter:  %s", before, after)
			}
		})
	}
}

func TestMigrateLegacyHandles_RequiresClientIDAndFuncs(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name  string
		spoil func(*contexts.HandleMigration)
	}{
		{"no client ID", func(m *contexts.HandleMigration) { m.ClientID = "" }},
		{"no Claims", func(m *contexts.HandleMigration) { m.Claims = nil }},
		{"no Copy", func(m *contexts.HandleMigration) { m.Copy = nil }},
		{"no Retire", func(m *contexts.HandleMigration) { m.Retire = nil }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			m := migration(t)
			tc.spoil(&m)
			if err := contexts.MigrateLegacyHandles(t.Context(), t.TempDir(), m); err == nil {
				t.Fatal("MigrateLegacyHandles = nil error")
			}
		})
	}
}

func TestMigrateLegacyHandles_WaitsForTheRefreshLock(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	writeRaw(t, dir, legacyFile)
	m := migration(t)
	release, err := tokenmanager.AcquireRefreshLock(t.Context(), m.LockDir, testClientID, "https://US.example/")
	if err != nil {
		t.Fatalf("AcquireRefreshLock: %v", err)
	}
	defer release()

	ctx, cancel := context.WithTimeout(t.Context(), 200*time.Millisecond)
	defer cancel()
	var asked []string
	m.Claims = func(c *contexts.Context) (*tokens.UnverifiedClaims, error) {
		asked = append(asked, c.Name)
		return claimsByHandle(c)
	}
	err = contexts.MigrateLegacyHandles(ctx, dir, m)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("MigrateLegacyHandles = %v, want the us.example lock to time out", err)
	}
	if want := []string{"goog", "gone"}; !slices.Equal(asked, want) {
		t.Errorf("Claims ran for %v, want %v: gh's login server was locked", asked, want)
	}
	doc := readDoc(t, dir)
	wantField(t, contextByName(t, doc, "gh"), "handle", "octocat")
	wantField(t, contextByName(t, doc, "goog"), "provider_id", "google:1018")
}

func TestKeychainAccount(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		c    *contexts.Context
		want string
	}{
		{"provider ID", &contexts.Context{ProviderID: "github:583231"}, "github:583231"},
		{"legacy handle", &contexts.Context{LegacyHandle: "octocat"}, "octocat"},
		{"provider ID wins", &contexts.Context{ProviderID: "github:583231", LegacyHandle: "octocat"}, "github:583231"},
		{"nil", nil, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := tc.c.KeychainAccount(); got != tc.want {
				t.Errorf("KeychainAccount() = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestLegacyHandle_DroppedOnceProviderIDIsSet(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	writeRaw(t, dir, `{"contexts":[{"name":"a","provider_id":"github:1","handle":"octocat"},{"name":"b","handle":"hubot"}]}`)
	f, err := contexts.Load(dir)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if got := f.Find("a").LegacyHandle; got != "" {
		t.Errorf(`LegacyHandle of an entry with a provider_id = %q, want ""`, got)
	}
	if got := f.Find("b").LegacyHandle; got != "hubot" {
		t.Errorf("LegacyHandle = %q, want hubot", got)
	}
	f.Find("b").ProviderID = "github:2"
	if got := mustJSON(t, f); strings.Contains(got, `"handle"`) {
		t.Errorf("saved %s, want no handle once every entry has a provider_id", got)
	}
}
