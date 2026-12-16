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
)

const testClientID = "entire-cli"

const legacyFile = `{
  "current_context": "gh",
  "contexts": [
    {"name": "gh", "core_url": "https://us.example", "handle": "octocat", "keychain_service": "kc:gh"},
    {"name": "goog", "core_url": "https://au.example", "handle": "google-1018", "keychain_service": "kc:goog"},
    {"name": "gone", "core_url": "https://eu.example", "handle": "ghost", "keychain_service": "kc:gone"},
    {"name": "done", "core_url": "https://us.example", "provider_id": "workos:user_01J8", "keychain_service": "kc:done"}
  ]
}`

func TestMigrateLegacyHandles(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	writeRaw(t, dir, legacyFile)
	path := filepath.Join(dir, contexts.FileName)

	ids := map[string]string{"octocat": "github:583231", "google-1018": "google:1018"}
	var copied []string
	var retired []string
	err := contexts.MigrateLegacyHandles(t.Context(), dir, contexts.HandleMigration{
		ClientID: testClientID,
		LockDir:  t.TempDir(),
		Copy: func(c *contexts.Context) (string, error) {
			copied = append(copied, c.Name)
			return ids[c.LegacyHandle], nil
		},
		Retire: func(c *contexts.Context, legacyHandle string) error {
			if raw := readRaw(t, path); !strings.Contains(raw, `"provider_id": "`+c.ProviderID+`"`) {
				t.Errorf("Retire(%q) ran before contexts.json named %s:\n%s", c.Name, c.ProviderID, raw)
			}
			retired = append(retired, c.Name+"="+legacyHandle)
			return nil
		},
	})
	if err != nil {
		t.Fatalf("MigrateLegacyHandles: %v", err)
	}
	if want := []string{"gh", "goog", "gone"}; !slices.Equal(copied, want) {
		t.Errorf("Copy ran for %v, want %v", copied, want)
	}
	if want := []string{"gh=octocat", "goog=google-1018"}; !slices.Equal(retired, want) {
		t.Errorf("Retire ran for %v, want %v", retired, want)
	}

	doc := readDoc(t, dir)
	for name, want := range map[string]map[string]any{
		"gh":   {"provider_id": "github:583231", "handle": nil},
		"goog": {"provider_id": "google:1018", "handle": nil},
		"gone": {"provider_id": nil, "handle": "ghost"},
		"done": {"provider_id": "workos:user_01J8", "handle": nil},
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
	calls := 0
	m := contexts.HandleMigration{
		ClientID: testClientID,
		LockDir:  t.TempDir(),
		Copy: func(c *contexts.Context) (string, error) {
			calls++
			if c.Name == "gone" {
				return "", nil
			}
			return "github:" + c.Name, nil
		},
		Retire: func(*contexts.Context, string) error { return nil },
	}
	for range 2 {
		if err := contexts.MigrateLegacyHandles(t.Context(), dir, m); err != nil {
			t.Fatalf("MigrateLegacyHandles: %v", err)
		}
	}
	if calls != 4 {
		t.Errorf("Copy ran %d times, want 4: gh, goog and gone, then only the declined gone", calls)
	}
}

func TestMigrateLegacyHandles_ErrorsSkipOnlyTheirContext(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	writeRaw(t, dir, legacyFile)
	errCopy := errors.New("keychain locked")
	errRetire := errors.New("keychain busy")
	err := contexts.MigrateLegacyHandles(t.Context(), dir, contexts.HandleMigration{
		ClientID: testClientID,
		LockDir:  t.TempDir(),
		Copy: func(c *contexts.Context) (string, error) {
			if c.Name == "gh" {
				return "", errCopy
			}
			return "google:" + c.Name, nil
		},
		Retire: func(c *contexts.Context, _ string) error {
			if c.Name == "goog" {
				return errRetire
			}
			return nil
		},
	})
	if !errors.Is(err, errCopy) || !errors.Is(err, errRetire) {
		t.Fatalf("MigrateLegacyHandles = %v, want both %v and %v", err, errCopy, errRetire)
	}
	doc := readDoc(t, dir)
	wantField(t, contextByName(t, doc, "gh"), "handle", "octocat")
	wantField(t, contextByName(t, doc, "goog"), "provider_id", "google:goog")
	wantField(t, contextByName(t, doc, "gone"), "provider_id", "google:gone")
}

func TestMigrateLegacyHandles_NothingToMigrateLeavesFileAlone(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	writeRaw(t, dir, legacyFile)
	path := filepath.Join(dir, contexts.FileName)
	before := readRaw(t, path)
	err := contexts.MigrateLegacyHandles(t.Context(), dir, contexts.HandleMigration{
		ClientID: testClientID,
		LockDir:  t.TempDir(),
		Copy:     func(*contexts.Context) (string, error) { return "", nil },
		Retire:   func(*contexts.Context, string) error { t.Error("Retire called"); return nil },
	})
	if err != nil {
		t.Fatalf("MigrateLegacyHandles: %v", err)
	}
	if after := readRaw(t, path); after != before {
		t.Errorf("file rewritten\nbefore: %s\nafter:  %s", before, after)
	}
}

func TestMigrateLegacyHandles_RequiresClientIDAndFuncs(t *testing.T) {
	t.Parallel()
	copyFn := func(*contexts.Context) (string, error) { return "", nil }
	retireFn := func(*contexts.Context, string) error { return nil }
	for _, tc := range []struct {
		name string
		m    contexts.HandleMigration
	}{
		{"no client ID", contexts.HandleMigration{Copy: copyFn, Retire: retireFn}},
		{"no Copy", contexts.HandleMigration{ClientID: testClientID, Retire: retireFn}},
		{"no Retire", contexts.HandleMigration{ClientID: testClientID, Copy: copyFn}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if err := contexts.MigrateLegacyHandles(t.Context(), t.TempDir(), tc.m); err == nil {
				t.Fatal("MigrateLegacyHandles = nil error")
			}
		})
	}
}

func TestMigrateLegacyHandles_WaitsForTheRefreshLock(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	writeRaw(t, dir, legacyFile)
	lockDir := t.TempDir()
	release, err := tokenmanager.AcquireRefreshLock(t.Context(), lockDir, testClientID, "https://US.example/")
	if err != nil {
		t.Fatalf("AcquireRefreshLock: %v", err)
	}
	defer release()

	ctx, cancel := context.WithTimeout(t.Context(), 200*time.Millisecond)
	defer cancel()
	var copied []string
	err = contexts.MigrateLegacyHandles(ctx, dir, contexts.HandleMigration{
		ClientID: testClientID,
		LockDir:  lockDir,
		Copy: func(c *contexts.Context) (string, error) {
			copied = append(copied, c.Name)
			return "google:" + c.Name, nil
		},
		Retire: func(*contexts.Context, string) error { return nil },
	})
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("MigrateLegacyHandles = %v, want the us.example lock to time out", err)
	}
	if want := []string{"goog", "gone"}; !slices.Equal(copied, want) {
		t.Errorf("Copy ran for %v, want %v: gh's login server was locked", copied, want)
	}
	doc := readDoc(t, dir)
	wantField(t, contextByName(t, doc, "gh"), "handle", "octocat")
	wantField(t, contextByName(t, doc, "goog"), "provider_id", "google:goog")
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
