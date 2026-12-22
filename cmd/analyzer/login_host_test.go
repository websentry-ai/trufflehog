package main

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestURLLogin_WordPasswordOnLocalHostIsNotReported(t *testing.T) {
	s := prodScanner(t)
	for _, tc := range []struct{ text, password string }{
		{"DATABASE_URL=postgresql+asyncpg://console:unused@127.0.0.1:1/console", "unused"},
		{"postgres://app:not-a-real-password@127.0.0.1:1/app", "not-a-real-password"},
		{"sftp://deploy:nothing@localhost:22/srv", "nothing"},
		{"mysql://root:whatever@[::1]:3306/db", "whatever"},
		{"https://bot:sample_token@api.example.com/v1", "sample_token"},
		{"ldap://svc:ignored@broker.test:389", "ignored"},
		{"nothing here is real: postgres://nobody:nothing@127.0.0.1:1/postgres", "nothing"},
		{"postgresql://studio:studio@localhost:5433/demo_studio", "studio"},
		{"postgresql+asyncpg://registry_migrator:kind-migrator@127.0.0.1:5432/registry", "kind-migrator"},
		{"postgresql://app:app@127.0.0.1:15432/experiments", "app"},
	} {
		require.Empty(t, entitiesOver(t, s, tc.text, tc.password), tc.text)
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
		{"redis://default:hunter@cache.local:6379", "hunter"},
		{"postgresql://studio:studio@db.acme-corp.io:5432/demo", "studio"},
		{"postgresql://studio:" + random + "@localhost:5433/demo", random},
		{"ftp://svc:Winter2026!@files.partner.com/", "Winter2026!"},
	} {
		require.NotEmpty(t, entitiesOver(t, s, tc.text, tc.password), tc.text)
	}
}

func TestURLLogin_WordPasswordIsReportedWhenAnyHostIsRoutable(t *testing.T) {
	s := prodScanner(t)
	text := "postgres://app:unused@127.0.0.1:1/app\npostgres://app:unused@db.acme-corp.io/app"
	require.NotEmpty(t, entitiesOver(t, s, text, "unused"))
}
