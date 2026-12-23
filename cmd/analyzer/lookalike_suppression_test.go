package main

import (
	"context"
	"encoding/base64"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/trufflesecurity/trufflehog/v3/cmd/analyzer/classify"
)

func lookalikeScanner(t *testing.T) *scanner {
	t.Helper()
	cfg := defaultScannerConfig()
	cfg.genericSecretsEnabled = false
	cfg.entropyProximityEnabled = false
	cfg.mode = suppressionEnforce
	cfg.vendorMode = suppressionEnforce
	s, err := buildScanner(cfg)
	require.NoError(t, err)
	return s
}

func scanTypes(s *scanner, text string) []string {
	var types []string
	for _, f := range s.scan(context.Background(), []byte(text), 0.75) {
		types = append(types, f.EntityType)
	}
	return types
}

func TestLookalike_DummyDatabasePasswords(t *testing.T) {
	s := lookalikeScanner(t)
	dropped := map[string]string{
		"unused password":  "_UNREACHABLE_DB_URL = 'postgresql://app:unused@127.0.0.1:1/none'",
		"fake password":    "DATABASE_URL=postgresql://admin:fake@127.0.0.1:5432/app",
		"invalid password": "DATABASE_URL=mysql://svc:invalid@localhost/app",
	}
	for name, text := range dropped {
		t.Run(name, func(t *testing.T) {
			require.Empty(t, scanTypes(s, text))
		})
	}
	pw := fakePassword(18, 23)
	kept := map[string]string{
		"real password":            "DATABASE_URL=postgresql://app:" + pw + "@127.0.0.1:5432/app",
		"word glued to a real one": "DATABASE_URL=postgresql://app:unused" + pw + "@db.acme.io/app",
		"word beside a real one":   "DATABASE_URL=postgresql://app:invalid-" + pw + "@db.acme.io/app",
	}
	for name, text := range kept {
		t.Run(name, func(t *testing.T) {
			require.NotEmpty(t, entitiesOver(t, s, text, pw))
		})
	}
	// A token in the username is kept whatever the password says.
	require.NotEmpty(t, scanTypes(s, "GIT=https://"+fakePassword(64, 43)+":invalid@git.acme.io/org/repo.git"))
	require.Contains(t, scanTypes(s, "GIT=https://"+fakePassword(40, 41)+":unused@git.acme.io/org/repo.git"), "URI")
}

// Class and field names next to a vendor keyword are not that vendor's key.
func TestLookalike_IdentifiersNextToVendorKeywords(t *testing.T) {
	s := lookalikeScanner(t)
	for name, text := range map[string]string{
		"tomorrow class import": "import { tomorrowRange } from './time';\nimport {\n  RecentTomorrowForecastsCardViews,\n} from './cards';",
		"maxmind json field":    `{"maxmindAsn": 13977, "dbipCountryCodes": "FL"}`,
	} {
		t.Run(name, func(t *testing.T) {
			require.Empty(t, scanTypes(s, text))
		})
	}
	for name, text := range map[string]string{
		"tomorrow key":             "TOMORROW_API_KEY=" + fakePassword(32, 31),
		"maxmind key":              "maxmind account 482913 license " + fakePassword(16, 37),
		"maxmind letters-only key": "maxmind account 482913 license " + "QaTow" + "EzRubIxKevo",
	} {
		t.Run(name, func(t *testing.T) {
			require.NotEmpty(t, scanTypes(s, text))
		})
	}
}

func TestLookalike_AzureFilePathIsNotASecret(t *testing.T) {
	for raw, want := range map[string]bool{
		"/Users/jdoe/projects/frontend-app":  true,
		"~/work/checkout/service":            true,
		"/aB3x/Qz9+kLm/Pw2r8TfYhN4vXc0Jq":    false,
		"Abc@def*ghi;jkl:mno[pqr]stu^vwx1":   false,
		"/QzkLm/PwrTfYhN/vXcJqAbDeFgHiJkLmN": false,
	} {
		got, _ := decideVendorSuppression(analyzeResult{EntityType: "Azure", raw: raw}, []byte("azure "+raw))
		require.Equal(t, want, got, raw)
	}
}

// The never-working words are for URL logins only; a registry password is kept.
func TestLookalike_UnusedWordsStayOutOfBasicAuth(t *testing.T) {
	auth := base64.StdEncoding.EncodeToString([]byte("deploy:fake"))
	require.False(t, classify.IsPlaceholderBasicAuth(auth))
	require.True(t, classify.IsUnusedPassword("Unused"))
}
