package main

import (
	"context"
	"encoding/base64"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/trufflesecurity/trufflehog/v3/cmd/analyzer/classify"
	"github.com/trufflesecurity/trufflehog/v3/cmd/analyzer/customdetectors"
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
	cfg := defaultScannerConfig()
	cfg.mode, cfg.vendorMode = suppressionEnforce, suppressionEnforce
	withGeneric, err := buildScanner(cfg)
	require.NoError(t, err)
	for name, text := range map[string]string{
		"prose code span":    "docstring; `_UNREACHABLE_DB_URL = \"postgresql+asyncpg://console:unused@127.0.0.1:1/none\"`; then `build_settings(data_root=\"\", db_url=_UNREACHABLE_DB_URL, cache=None)`",
		"escaped JSON":       `{"output":"docstring; ` + "`" + `_UNREACHABLE_DB_URL = \"postgresql+asyncpg://console:unused@127.0.0.1:1/none\"` + "`" + `; done"}`,
		"env file":           "DATABASE_URL=postgresql://admin:fake@127.0.0.1:5432/app\nDEBUG=1",
		"code block":         "```python\nDB_URL = \"mysql://svc:invalid@localhost/app\"\nconnect(DB_URL)\n```",
		"no username":        "DATABASE_URL=postgresql://:unused@127.0.0.1:1/none",
		"same username":      "DATABASE_URL=postgresql://fake:fake@127.0.0.1:1/none",
		"jdbc":               "JDBC_URL=jdbc:mysql://app:fake@localhost:3306/app",
		"escaped jdbc":       `{"output":"JDBC_URL=jdbc:mysql:\/\/app:fake@localhost:3306\/app"}`,
		"mongodb":            "MONGO=mongodb://app:unused@localhost:27017/app",
		"redis":              "Tests set `REDIS_URL=redis://admin:fake@127.0.0.1:6379/0`.",
		"ipv6 loopback":      "DATABASE_URL=postgresql://app:unused@[::1]:5432/none",
		"end of sentence":    "Point it at postgresql://app:fake@localhost/app.",
		"markdown link":      "Use the [database](postgresql://app:unused@127.0.0.1/none) for tests.",
		"repeated":           strings.Repeat("DB=postgresql://app:unused@127.0.0.1:1/none\n", 3),
		"shell statement":    "export JDBC_URL=jdbc:mysql://app:fake@localhost:3306/app;",
		"longer name nearby": "# see unusedHosts\nDB=postgresql://app:unused@127.0.0.1:1/none",
	} {
		t.Run(name, func(t *testing.T) {
			require.Empty(t, scanTypes(s, text))
			require.Empty(t, scanTypes(withGeneric, text), "with generic detection on")
		})
	}

	// A real password at localhost, or the word in a login to another machine, is reported.
	pw := fakePassword(18, 23)
	for _, text := range []string{
		"DATABASE_URL=postgresql://admin:" + pw + "@127.0.0.1:5432/app",
		"DATABASE_URL=postgresql://admin:fake@db.acme.io:5432/app",
		"REDIS_URL=redis://admin:fake@cache.acme.io:6379/0",
	} {
		require.NotEmpty(t, scanTypes(withGeneric, text), text)
	}

	dummy := func(raw, text string) bool {
		return dummyLogin(analyzeResult{EntityType: "db-connection-uri", raw: raw}, []byte(text))
	}
	for _, text := range []string{
		"DATABASE_URL=postgresql://admin:fake@db.acme.io:5432/app",                          // another machine
		"DATABASE_URL=postgresql://app:fake@localhost.acme.io/app",                          // a name that only starts with localhost
		"DATABASE_URL=postgresql://app:fake@[fd00::1a2b]:5432/none",                         // a private, not loopback, address
		"MONGO=mongodb://app:fake@db1:27017,db2:27017/app",                                  // a host list
		"DB=postgresql://app:fake@localhost/app\nPROD=postgresql://app:fake@db.acme.io/app", // the same word sent elsewhere
		"DB=postgresql://app:fake@localhost/app?password=" + pw,                             // a parameter can hold a real password
		"HOOK=https://deploy:fake@localhost/abcdefghij12",                                   // a web link's path can carry a token
		"DB=postgresql://kqzrtwxmplnbvcsdfghj:fake@localhost/app",                           // a token in the username
		"DATABASE_URL=postgresql://app:fake@localhost${SUFFIX}/app",                         // a templated host
		"DB=postgresql://app:fake@localhost/app\nprod login app:fake@db.acme.io",            // a login that cannot be read as a URL
		`{"url":"postgresql://app:fake@localhost\u002eacme.io/app"}`,
		`db = "postgresql://app:fake@localhost\x2eacme.io/app"`, // an escaped dot hides the rest of the host
		`{"out":"{\\"url\\":\\"postgresql://app:fake@localhost\\\\u002eacme.io/app\\"}"}`,
		`url = "postgresql://app:fake@localhost" + ".acme.io/app"`,       // a host joined in code
		`DATABASE_URL=postgresql://app:fake@localhost"${DB_SUFFIX}"/app`, // a host joined in shell
	} {
		require.False(t, dummy("fake", text), text)
	}
	require.True(t, dummy("fake", `{"output":"url = \"postgresql://app:fake@localhost/app\""}`))
	// a bare word from another detector is not known to be a login's password
	bare := "DB=postgresql://app:fake@localhost/app\nPGPASSWORD=fake psql -h db.acme.io -U app"
	require.False(t, dummyLogin(analyzeResult{EntityType: "generic-secret", raw: "fake"}, []byte(bare)))
	require.True(t, dummyLogin(analyzeResult{EntityType: customdetectors.URLLoginCredentialName, raw: "fake"}, []byte("DB=postgresql://app:fake@localhost/app")))
}

// Class and field names next to a vendor keyword are not that vendor's key.
func TestLookalike_IdentifiersNextToVendorKeywords(t *testing.T) {
	s := lookalikeScanner(t)
	for name, text := range map[string]string{
		"tomorrow import":            "import { tomorrowRange } from './time';\nimport {\n  RecentTomorrowForecastsCardViews,\n} from './cards';",
		"tomorrow class declaration": "// tomorrow forecast\nclass RecentTomorrowForecastsCardViews {}",
		"maxmind json field":         `{"maxmindAsn": 13977, "dbipCountryCodes": "FL"}`,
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
	// A credential label in front keeps even a name-shaped value, as for the other shape rules.
	for _, c := range [][3]string{
		{"TomorrowIO", "tomorrowClientName", "TOMORROW_API_KEY=tomorrowClientName"},
		{"MaxMindLicense", "dbipCountryCodes", "maxmind_license_key: dbipCountryCodes"},
		{"MaxMindLicense", "dbipCountryCodes", "AccountID 482913\nLicenseKey dbipCountryCodes"},
		{"MaxMindLicense", "dbipCountryCodes", "maxmind account 482913 license: dbipCountryCodes"},
		{"MaxMindLicense", "dbipCountryCodes", `{"out":"{\"maxmind_license_key\": \"dbipCountryCodes\"}"}`},
	} {
		got, _ := decideVendorSuppression(analyzeResult{EntityType: c[0], raw: c[1]}, []byte(c[2]))
		require.False(t, got, c[2])
	}
}

func TestLookalike_FilePathIsNotASecret(t *testing.T) {
	for _, tc := range []struct {
		raw, text string
		want      bool
	}{
		{"/Users/jdoe/projects/frontend-app", "worktree path: /Users/jdoe/projects/frontend-app", true},
		{"~/work/checkout/service", "azure cache at ~/work/checkout/service", true},
		{"/home/deploy/keys/main", "azure path /home/deploy/keys/main", true},
		{"/home/deploy/keys/main", "client_secret = /home/deploy/keys/main", false},
		{"/home/deploy/keys/main", "clientSecret := \"/home/deploy/keys/main\"", false},
		{"/aB3x/Qz9+kLm/Pw2r8TfYhN4vXc0Jq", "azure /aB3x/Qz9+kLm/Pw2r8TfYhN4vXc0Jq", false},
		{"/QzkLm/PwrTfYhN/vXcJqAbDeFgHiJkLmN", "azure /QzkLm/PwrTfYhN/vXcJqAbDeFgHiJkLmN", false},
	} {
		require.Equal(t, tc.want, wordOnlyPath(analyzeResult{EntityType: "Azure", raw: tc.raw}, []byte(tc.text)), tc.text)
	}
	// a label before a match that starts after the path's leading '/' still keeps it
	require.False(t, wordOnlyPath(analyzeResult{EntityType: "Azure", raw: "home/deploy/keys/main"}, []byte("borgbase_secret = /home/deploy/keys/main")))
	require.False(t, wordOnlyPath(analyzeResult{EntityType: "Azure", raw: "home/deploy/keys/main"}, []byte("cd /home/deploy/keys/main\nBORGBASE_API_KEY=home/deploy/keys/main")))
	// A secret paired with its key ID may contain '/', so a path-shaped one is still reported.
	require.False(t, wordOnlyPath(analyzeResult{EntityType: "AWS", raw: "/Quartz/jived/fox/waltz/Cymbals/hen/dugo"},
		[]byte("AKIAIOSFODNN7EXAMPLE\n/Quartz/jived/fox/waltz/Cymbals/hen/dugo")))
}

// A detector match that starts after the path's leading '/' is still read as the path.
func TestLookalike_FilePathWithoutLeadingSlash(t *testing.T) {
	path := "/home/deploy" + strings.Repeat("/projects", 15) + "/app"
	require.Empty(t, prodScanner(t).scan(context.Background(), []byte("borgbase "+path+"\n"), 0))
	// a repeated copy of a path ending in /keys is not a credential label for the next copy
	keys := "/home/deploy" + strings.Repeat("/projects", 15) + "/keys"
	require.Empty(t, prodScanner(t).scan(context.Background(), []byte("borgbase "+keys+"\nborgbase "+keys+"\n"), 0))
}

// The never-working words are for URL logins only; a registry password is kept.
func TestLookalike_UnusedWordsStayOutOfBasicAuth(t *testing.T) {
	auth := base64.StdEncoding.EncodeToString([]byte("deploy:fake"))
	require.False(t, classify.IsPlaceholderBasicAuth(auth))
	require.True(t, classify.IsUnusedPassword("Unused"))
}

func TestIsPlainUsername(t *testing.T) {
	for v, want := range map[string]bool{
		"app": true, "svc": true, "studio": true, "deploy-bot": true, "user1": true, "app_user": true,
		"": false, "a1b2c3d4e5f6": false, "kqzrtwxmplnb": false, "deadbeefcafe": false, "kj3xqmz9pa": false, "user12": true, "facade": true, "Admin": false, "averylongusername": false,
	} {
		require.Equal(t, want, classify.IsPlainUsername(v), v)
	}
}

// Many logins in one text are read in one pass.
func TestDummyLoginStaysLinear(t *testing.T) {
	text := []byte(strings.Repeat("u = \"postgresql://app:fake@127.0.0.1\"\n", 100_000))
	t0 := time.Now()
	require.True(t, dummyLogin(analyzeResult{EntityType: "db-connection-uri", raw: "fake"}, text))
	require.Less(t, time.Since(t0), 2*time.Second)
}

// The whole-request checks stop at the request's budget, so they add a bounded time to a large inventory of paths.
func TestVendorSuppressionStaysWithinBudget(t *testing.T) {
	var b strings.Builder
	for i := 0; b.Len() < 1<<18; i++ {
		fmt.Fprintf(&b, "borgbase /home/deploy%s/app%s\n", strings.Repeat("/projects", 15), strings.Map(func(r rune) rune { return r - '0' + 'a' }, fmt.Sprintf("%05d", i)))
	}
	timed := func(budget time.Duration) time.Duration {
		defer func(b time.Duration) { vendorSuppressionBudget = b }(vendorSuppressionBudget)
		vendorSuppressionBudget = budget
		t0 := time.Now()
		prodScanner(t).scan(context.Background(), []byte(b.String()), 0)
		return time.Since(t0)
	}
	// the whole-request checks add at most about the budget to what the other rules already spend
	require.Less(t, timed(vendorSuppressionBudget)-timed(0), vendorSuppressionBudget+time.Second)
}

// The vendor veto reads camelCase, license: and escaped-JSON labels; the shared label check used by the
// entropy detector stays narrow, so publicKey= does not turn into a credential label there.
func TestCredentialLabelForms(t *testing.T) {
	for _, v := range []string{"privacy_key=", "lithicApiToken: ", "clientSecret := ", "LicenseKey ", "license: ", "MAXMIND_LICENSE=", "maxmind_license: ", "maxmindLicense: ", `\"privacy_key\": \"`} {
		require.True(t, classify.IsCredentialLabel(v), v)
	}
	for _, v := range []string{"Jira Cloud ID: ", "monkey: ", "parentId: ", "sublicense: "} {
		require.False(t, classify.IsCredentialLabel(v), v)
	}
	for _, v := range []string{"publicKey=", "cacheKey=", "license="} {
		require.False(t, classify.IsCredentialSuffixLabel(v), v)
	}
}

// A full stop after a closing quote ends a sentence; it does not join anything onto the host.
func TestHostContinues(t *testing.T) {
	require.False(t, hostContinues([]byte("`. Next sentence")))
	require.False(t, hostContinues([]byte(`\"}`)))
	require.True(t, hostContinues([]byte(`\\u002eacme.io`)))
	require.True(t, hostContinues([]byte(`" + DOMAIN`)))
	require.True(t, hostContinues([]byte(`\" + DOMAIN\"}`)))
	require.True(t, hostContinues([]byte(`\"${DB_SUFFIX}\"/app`)))
	for _, joined := range []string{`" . ".acme.io/app";`, `".".acme.io"`, `" ".acme.io/app")`, `"'.acme.io'`, `\.acme.io`, `"-prod.acme.io/app`} {
		require.True(t, hostContinues([]byte(joined)), joined)
	}
	for _, ended := range []string{"` to run it locally.", "`.", "`.\nNext", `\"}`, `\n`, "", " and more", `", "next"`, "`, and", "`)", `\",\"next\"`} {
		require.False(t, hostContinues([]byte(ended)), ended)
	}
}
