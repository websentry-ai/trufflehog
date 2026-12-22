package main

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/trufflesecurity/trufflehog/v3/cmd/analyzer/customdetectors"
)

func passwordEntities(t *testing.T, s *scanner, text, password string) []string {
	t.Helper()
	at := strings.LastIndex(text, ":"+password+"@")
	require.GreaterOrEqual(t, at, 0, text)
	start, end := at+1, at+1+len(password)
	var got []string
	for _, r := range s.scan(context.Background(), []byte(text), 0.75) {
		if r.Start < end && r.End > start {
			got = append(got, r.EntityType)
		}
	}
	return got
}

func TestURLLogin_WordPasswordOnLocalHostIsNotReported(t *testing.T) {
	s := prodScanner(t)
	for _, tc := range []struct{ text, password string }{
		{"DATABASE_URL=postgresql+asyncpg://console:unused@127.0.0.1:1/console", "unused"},
		{"postgres://app:not-a-real-password@127.0.0.1:1/app", "not-a-real-password"},
		{"sftp://deploy:nothing@localhost:22/srv", "nothing"},
		{"mysql://root:whatever@[::1]:3306/db", "whatever"},
		{"https://bot:sample_token@api.example.com/v1", "sample_token"},
		{"https://bot:unused@localhost/hook", "unused"},
		{"ldap://svc:ignored@broker.test:389", "ignored"},
		{"ldap://svc:ignored@broker.test.:389", "ignored"},
		{"sftp://deploy:nothing@localhost.:22/srv", "nothing"},
		{"nothing here is real: postgres://nobody:nothing@127.0.0.1:1/postgres", "nothing"},
		{"postgresql://studio:studio@localhost:5433/demo_studio", "studio"},
		{"postgresql+asyncpg://registry_migrator:kind-migrator@127.0.0.1:5432/registry", "kind-migrator"},
		{"postgresql://app:app@127.0.0.1:15432/experiments", "app"},
	} {
		require.Empty(t, passwordEntities(t, s, tc.text, tc.password), tc.text)
	}
}

func TestURLLogin_RealLookingLoginsAreStillReported(t *testing.T) {
	s := prodScanner(t)
	random := fakePassword(14, 7)
	for _, tc := range []struct{ text, password string }{
		{"postgres://app:" + random + "@127.0.0.1:5432/app", random},
		{"postgres://app:" + random + "@localhost/app", random},
		{"postgres://app:unused@db.acme-corp.io:5432/app", "unused"},
		{"postgres://app:sunshine@10.4.2.17:5432/app", "sunshine"},
		{"postgres://app:winter2024@127.0.0.1:5432/app", "winter2024"},
		{"postgres://app:Tr0ub4dor@127.0.0.1:5432/app", "Tr0ub4dor"},
		{"postgres://app:qzxvkw@127.0.0.1:5432/app", "qzxvkw"},
		{"postgres://app:correct-horse-battery-staple@db.internal:5432/app", "correct-horse-battery-staple"},
		{"sftp://default:hunter@cache.local:22", "hunter"},
		{"postgresql://studio:studio@db.acme-corp.io:5432/demo", "studio"},
		{"postgresql://studio:" + random + "@localhost:5433/demo", random},
		{"ftp://svc:Winter2026!@files.partner.com/", "Winter2026!"},
		{"https://bot:unused@hooks.acme-corp.io/hook", "unused"},
	} {
		require.NotEmpty(t, passwordEntities(t, s, tc.text, tc.password), tc.text)
	}
}

func TestURLLogin_WordPasswordIsReportedWhenAnyHostIsRoutable(t *testing.T) {
	s := prodScanner(t)
	for _, remote := range []string{
		"postgres://app:sunshine@db.acme-corp.io/app",
		"ssh://o'brien:sunshine@db.acme-corp.io/app",
		"postgres://svc+prod:sunshine@db.acme-corp.io/app",
		"postgres://" + strings.Repeat("u", 120) + ":sunshine@db.acme-corp.io/app",
	} {
		text := "postgres://app:sunshine@localhost/app\n" + remote
		require.NotEmpty(t, passwordEntities(t, s, text, "sunshine"), remote)
	}
}

func TestURLLogin_ManyLocalLoginsAreDecidedOnce(t *testing.T) {
	s := prodScanner(t)
	text := strings.Repeat("postgres://console:unused@127.0.0.1:1/console\n", 15000)
	findings := make([]analyzeResult, 15000)
	for i := range findings {
		findings[i] = analyzeResult{EntityType: customdetectors.URLLoginCredentialName, raw: "unused"}
	}
	started := time.Now()
	kept := s.applySuppression(context.Background(), findings, []byte(text), nil)
	require.Empty(t, kept)
	require.Less(t, time.Since(started), 2*time.Second)
}

func TestURLLogin_SeedListWithARoutableMemberIsReported(t *testing.T) {
	s := prodScanner(t)
	text := "mongodb://app:sunshine@localhost:27017,db.acme-corp.io:27017/app"
	require.NotEmpty(t, passwordEntities(t, s, text, "sunshine"))
	local := "mongodb://admin:sunshine@localhost:27017,127.0.0.1:27018/app"
	require.Empty(t, passwordEntities(t, s, local, "sunshine"))
}

func TestLocalPlaceholderLoginURL(t *testing.T) {
	token := "ghp_" + fakePassword(36, 5)
	for raw, want := range map[string]bool{
		"https://bot:unused@localhost/hook":                            true,
		"https://admin,bot:unused@localhost/hook":                      true,
		"redis://:unused@localhost":                                    true,
		"mongodb://admin:sunshine@localhost:27017,127.0.0.1:27018/app": true,
		"https://" + token + ":unused@localhost/hook":                  false,
		"mongodb://admin:sunshine@localhost:27017,db.acme.io/app":      false,
		"https://bot:unused@hooks.acme-corp.io/hook":                   false,
		"https://bot:" + fakePassword(14, 7) + "@localhost/hook":       false,
		"https://localhost/hook":                                       false,
	} {
		require.Equal(t, want, isLocalPlaceholderLoginURL(raw), raw)
	}
}

func TestDBConnectionURI_LocalPlaceholderIsSuppressed(t *testing.T) {
	s := &scanner{vendorMode: suppressionEnforce}
	for raw, want := range map[string]bool{
		"redis://:unused@localhost":          true,
		"redis://:unused@cache.acme-corp.io": false,
	} {
		f := analyzeResult{EntityType: customdetectors.DBConnectionURIName, raw: raw}
		suppress, _, _ := s.decideAny(f, nil, []byte(raw), &documentFacts{data: []byte(raw)})
		require.Equal(t, want, suppress, raw)
	}
}
