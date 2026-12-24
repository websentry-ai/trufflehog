package main

import (
	"context"
	"encoding/base64"
	"strings"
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
		"no username":      "DATABASE_URL=postgresql://:unused@127.0.0.1:1/none",
		"fake password":    "DATABASE_URL=postgresql://admin:fake@127.0.0.1:5432/app",
		"invalid password": "DATABASE_URL=mysql://svc:invalid@localhost/app",
		"postgres host":    "DATABASE_URL=postgresql://admin:fake@db.acme.io:5432/app",
		"mongodb host":     "MONGO=mongodb://app:unused@mongo.acme.io:27017/app",
		"ftp host":         "FTP=ftp://svc:invalid@files.acme.io/in",
		"redis host":       "REDIS_URL=redis://admin:fake@cache.acme.io:6379/0",
		"ipv6 host":        "DATABASE_URL=postgresql://app:unused@[::1]:5432/none",
		"ipv6 hextets":     "DATABASE_URL=postgresql://app:unused@[fd00::1a2b]:5432/none",
		"compose host":     "DATABASE_URL=postgresql://app:unused@postgres-primary:5432/app",
		"seed list":        "MONGO=mongodb://app:unused@db1:27017,db2:27017/app",
		"markdown link":    "see [db](postgresql://app:unused@db.acme.io/app)",
	}
	cfg := defaultScannerConfig()
	cfg.mode, cfg.vendorMode = suppressionEnforce, suppressionEnforce
	withGeneric, err := buildScanner(cfg)
	require.NoError(t, err)
	for name, text := range dropped {
		t.Run(name, func(t *testing.T) {
			require.Empty(t, scanTypes(s, text))
			require.Empty(t, scanTypes(withGeneric, text), "with generic detection on")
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
	// A real password in the query is kept beside a dummy login.
	require.NotEmpty(t, entitiesOver(t, s, "JDBC=jdbc:mysql://app:fake@db.acme.io:3306/app?user=app&password="+pw, pw))
	// A real password in a query the detector cut off is kept.
	require.NotEmpty(t, scanTypes(s, "DATABASE_URL=postgresql://app:fake@db.acme.io:5432/app?sslmode=require&password="+pw))
	require.NotEmpty(t, scanTypes(s, "REDIS_URL=redis://admin:fake@cache.acme.io:6379/0?password="+pw))
	require.NotEmpty(t, scanTypes(s, "DB=postgresql://app:fake@db.acme.io/app;password="+pw))
	require.NotEmpty(t, scanTypes(s, "MONGO=mongodb://app:fake@h1.acme.io,h2.acme.io/app?password="+pw))
	require.NotEmpty(t, scanTypes(s, "DB=postgresql://app:fake@db.acme.io/app,password="+pw))
	require.NotEmpty(t, scanTypes(s, `DATABASE_URL=postgresql://app:fake@db.acme.io:5432/app\u003bpassword=`+pw))
	require.NotEmpty(t, scanTypes(s, `DATABASE_URL=postgresql://app:fake@db.acme.io:5432/caf\xc3\xa9?password=`+pw))
	require.False(t, dummyLogin(analyzeResult{EntityType: "db-connection-uri", raw: "fake"},
		[]byte(`{"output":"DB=postgresql:\/\/app:fake@db.acme.io\\bin?password=`+pw+`"}`)))
	require.False(t, dummyLogin(analyzeResult{EntityType: "db-connection-uri", raw: "fake"},
		[]byte(`{"output":"DB=postgresql:\/\/app:fake@db\/app\n{\"admin_password\": \"fake\"}"}`)))
	// The same word as a bare password elsewhere is kept.
	require.False(t, dummyLogin(analyzeResult{EntityType: "db-connection-uri", raw: "invalid"},
		[]byte("DB=postgresql://app:invalid@db/app\nADMIN_PASSWORD=invalid")))
	require.True(t, dummyLogin(analyzeResult{EntityType: "db-connection-uri", raw: "unused"},
		[]byte("# see unusedHosts\nDB=postgresql://app:unused@127.0.0.1:1/none")))
	require.True(t, dummyLogin(analyzeResult{EntityType: "db-connection-uri", raw: "unused"},
		[]byte(`{"output":"DB_URL = \"postgresql://app:unused@127.0.0.1:1/none\""}`)))
	require.False(t, dummyLogin(analyzeResult{EntityType: "db-connection-uri", raw: "fake"},
		[]byte(`{"output":"DB=postgresql:\/\/app:fake@db\/app\nPASSWORD:\nfake"}`)))
	// A token in the path is not covered by the dummy login.
	hook := "https://deploy:fake@hooks.acme.io/services/T0AB12CD/B0XY34ZQ/" + fakePassword(24, 41)
	require.False(t, dummyLogin(analyzeResult{EntityType: "URI", raw: hook}, []byte("HOOK="+hook)))
	// A webhook path behind a dummy login is not a database name.
	for _, hook := range []string{"https://deploy:fake@ci.acme.io/hooks/abcdefgh12", "https://deploy:fake@ci.acme.io/reset/83920174"} {
		require.False(t, dummyLogin(analyzeResult{EntityType: "URI", raw: hook}, []byte("HOOK="+hook)), hook)
	}
	// However many copies of the same dummy login a dump holds.
	require.True(t, dummyLogin(analyzeResult{EntityType: "db-connection-uri", raw: "unused"},
		[]byte(strings.Repeat("DB=postgresql://app:unused@127.0.0.1:1/none\n", 40))))
	// A web link behind a dummy login may carry a token in a one-part path.
	require.NotEmpty(t, scanTypes(s, "HOOK=https://deploy:fake@ci.acme.io/abcdefghij12"))
	require.False(t, dummyLogin(analyzeResult{EntityType: "URI", raw: "fake"}, []byte("WS=wss://deploy:fake@ci.acme.io/abcdefgh12")))
	require.False(t, dummyLogin(analyzeResult{EntityType: "URI", raw: "fake"}, []byte(`{"output":"HOOK=https:\/\/deploy:fake@ci.acme.io\/abcdefghij12"}`)))
	// A dummy-looking login inside a query value is not a login.
	jdbc := "jdbc:postgresql://db/app?user=app&password=demo/app:fake@db"
	require.False(t, dummyLogin(analyzeResult{EntityType: "JDBC", raw: jdbc}, []byte("DB="+jdbc)))
	// An IPv6 host does not end the login before its query.
	require.False(t, dummyLogin(analyzeResult{EntityType: "db-connection-uri", raw: "fake"},
		[]byte("DB=postgresql://app:fake@[::1]:5432/app?password="+pw)))
	// A login nested in another URL's parameter is that parameter's value, not a login.
	jdbc = "jdbc:aerospike:db:3000/app?user=app&password=redis://app:fake@cache/app"
	require.False(t, dummyLogin(analyzeResult{EntityType: "JDBC", raw: jdbc}, []byte("DB="+jdbc)))
	// A finding that runs on past its login may carry the real password in a query.
	jdbc = `jdbc:postgresql://app:fake@db/app\name?password=` + pw
	require.False(t, dummyLogin(analyzeResult{EntityType: "JDBC", raw: jdbc}, []byte("DB="+jdbc)))
	// The URI detector reports the URL without its path, so the path is read from the text.
	require.NotEmpty(t, scanTypes(s, "HOOK=https://deploy:fake@ci.acme.io/t/"+fakePassword(40, 43)))
	require.False(t, dummyLogin(analyzeResult{EntityType: "db-connection-uri", raw: "fake"},
		[]byte("DB=postgresql://app:fake@db.acme.io/app%3Fpassword%3D"+pw)))
	for _, hook := range []string{"https://deploy:fake@ci.acme.io/hook/QaTow" + "EzRubIxKevoAbCdEfGh", "https://deploy:fake@ci.acme.io/t/qatowezrubix" + "kevoabcdefgh", "https://deploy:fake@ci.acme.io/t/kqzr-twxm-" + "plnb-vcsd-fghj"} {
		require.False(t, dummyLogin(analyzeResult{EntityType: "URI", raw: hook}, []byte("HOOK="+hook)), hook)
	}
	for _, other := range []string{"'password' => 'invalid',", "mysql --password invalid", "KAFKA_PASSWORD=invalid", "REDIS_PASS=invalid", "pwd: invalid", "-p invalid", "mysql -uapp -pinvalid", `PASSWORD:\x20invalid`, `PASSWORD:\u0020invalid`, `ADMIN_PASSWORD\u003dinvalid`, `ADMIN_PASSWORD\x3dinvalid`, "password%3Dinvalid", `PASSWORD:\U00000020invalid`, "ldapsearch -winvalid", "redis-cli -ainvalid", "export PGPASSWORD=${PGPASSWORD:-invalid}", `PASSWORD\075invalid`, "PASSWORD%253Dinvalid", `PASSWORD\75invalid`, "PASSWORD=3Dinvalid"} {
		require.False(t, dummyLogin(analyzeResult{EntityType: "URI", raw: "kafka://app:invalid@broker.acme.io:9092"},
			[]byte("BROKER=kafka://app:invalid@broker.acme.io:9092\n"+other)), other)
	}
	require.False(t, dummyLogin(analyzeResult{EntityType: "db-connection-uri", raw: "fake"},
		[]byte(`DB=postgresql://app:fake@db/app`+"\n"+`{"admin_password": "fake"}`)))
	// Tool output arrives JSON-encoded: escaped slashes and line breaks.
	require.True(t, dummyLogin(analyzeResult{EntityType: "db-connection-uri", raw: "unused"},
		[]byte(`{"output":"DATABASE_URL=postgresql:\/\/app:unused@localhost:5432\/app\n# cache\nREDIS_URL=redis:\/\/cache:6379"}`)))
	require.False(t, dummyLogin(analyzeResult{EntityType: "db-connection-uri", raw: "unused"},
		[]byte(`{"output":"DATABASE_URL=postgresql:\/\/app:unused@db\/app?password=`+fakePassword(32, 9)+`"}`)))
	require.False(t, dummyLogin(analyzeResult{EntityType: "db-connection-uri", raw: "unused"},
		[]byte(`{"output":"DATABASE_URL=postgresql:\/\/app:unused@db\/app\u003fpassword=`+fakePassword(32, 9)+`"}`)))
	// A password that runs on past an unencoded '@' is kept.
	require.NotEmpty(t, scanTypes(s, "HOOK=https://deploy:fake@"+pw+"@ci.acme.io/hook"))
	// A random letters-only username is kept.
	require.NotEmpty(t, scanTypes(s, "GIT=ssh://kqzrtwxmplnbvcsdfghj:fake@git.acme.io/repo"))
	// A token in the username is kept whatever the password says.
	require.NotEmpty(t, scanTypes(s, "GIT=ssh://a1b2c3d4e5f6a7b8c9d0e1f2:fake@git.acme.io/repo"))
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
	// A name-shaped value under a camelCase key label is still that key.
	for _, c := range [][3]string{
		{"TomorrowIO", "tomorrowClientName", `const tomorrowKey = "tomorrowClientName"`},
		{"TomorrowIO", "tomorrowClientName", `tomorrowKey := "tomorrowClientName"`},
		{"TomorrowIO", "tomorrowClientName", `'tomorrowKey' => 'tomorrowClientName'`},
		{"TomorrowIO", "tomorrowClientName", `tomorrowKey: string = "tomorrowClientName"`},
		{"TomorrowIO", "tomorrowClientName", `var tomorrowKey string = "tomorrowClientName"`},
		{"TomorrowIO", "tomorrowClientName", `const tomorrowKey: string | undefined = "tomorrowClientName"`},
		{"TomorrowIO", "tomorrowClientName", `const TOMORROW_KEY: &'static str = "tomorrowClientName";`},
		{"TomorrowIO", "tomorrowClientName", `const tomorrowApiKey: Readonly<string> | undefined = "tomorrowClientName"`},
		{"MaxMindLicense", "dbipCountryCodes", "maxmind license: dbipCountryCodes"},
		{"MaxMindLicense", "dbipCountryCodes", "geoip_licensekey=dbipCountryCodes"},
		{"TomorrowIO", "tomorrowClientName", "tomorrowKEY=tomorrowClientName"},
		{"TomorrowIO", "tomorrowClientName", `val tomorrowKey: String? = "tomorrowClientName"`},
		{"TomorrowIO", "tomorrowClientName", `tomorrowKey: Annotated[str, "weather"] = "tomorrowClientName"`},
		{"TomorrowIO", "tomorrowClientName", `os.getenv("TOMORROW_KEY", "tomorrowClientName")`},
		{"TomorrowIO", "tomorrowClientName", `process.env.tomorrowKey ?? "tomorrowClientName"`},
		{"TomorrowIO", "tomorrowClientName", `${TOMORROW_KEY:-tomorrowClientName}`},
		{"TomorrowIO", "tomorrowClientName", `<tomorrowKey>tomorrowClientName</tomorrowKey>`},
		{"TomorrowIO", "tomorrowClientName", `const TOMORROW_KEY: &str = "tomorrowClientName";`},
		{"TomorrowIO", "tomorrowClientName", "TOMORROWKEY=tomorrowClientName"},
		{"TomorrowIO", "tomorrowClientName", "tomorrowKey -> tomorrowClientName"},
		{"TomorrowIO", "tomorrowClientName", `setTomorrowKey("tomorrowClientName")`},
		{"MaxMindLicense", "dbipCountryCodes", `maxmindLicense = "dbipCountryCodes"`},
		{"TomorrowIO", "tomorrowClientName", `const tomorrowAPIKey = "tomorrowClientName"`},
		{"TomorrowIO", "tomorrowClientName", `tomorrowToken := "tomorrowClientName"`},
		{"TomorrowIO", "tomorrowClientName", `'tomorrowSecret' => 'tomorrowClientName'`},
		{"MaxMindLicense", "dbipCountryCodes", "MAXMIND_LICENSE=dbipCountryCodes"},
		{"MaxMindLicense", "dbipCountryCodes", "maxmind_license: dbipCountryCodes"},
		{"TomorrowIO", "tomorrowClientName", `{"output":"{\"tomorrowKey\": \"tomorrowClientName\"}"}`},
		{"MaxMindLicense", "dbipCountryCodes", "maxmind\nLicenseKey dbipCountryCodes"},
	} {
		got, _ := decideVendorSuppression(analyzeResult{EntityType: c[0], raw: c[1]}, []byte(c[2]))
		require.False(t, got, c[2])
	}
	// Other rules keep ordinary camelCase names (cacheKey, i18nKey) as names.
	got, _ := decideVendorSuppression(analyzeResult{EntityType: "Box", raw: "boxFolderListViewStateCacheValue"},
		[]byte(`box settings {"cacheKey": "boxFolderListViewStateCacheValue"}`))
	require.True(t, got)
	require.False(t, credentialSuffixLabeled([]byte(`{"cacheKey": "eks-use1-dev-gen-a"}`), "eks-use1-dev-gen-a"))
}

func TestLookalike_FilePathIsNotASecret(t *testing.T) {
	for _, tc := range []struct {
		raw, text string
		want      bool
	}{
		{"/Users/jdoe/projects/frontend-app", "worktree path: /Users/jdoe/projects/frontend-app", true},
		{"~/work/checkout/service", "azure cache at ~/work/checkout/service", true},
		{"/home/deploy/keys/main", "azure path /home/deploy/keys/main", true},
		{"/home/deploy/keys/main", "Token: written to cache at /home/deploy/keys/main", true},
		{"/home/deploy/keys/main", "client_secret = /home/deploy/keys/main", false},
		{"/home/deploy/keys/main", `clientSecret := "/home/deploy/keys/main"`, false},
		{"/aB3x/Qz9+kLm/Pw2r8TfYhN4vXc0Jq", "azure /aB3x/Qz9+kLm/Pw2r8TfYhN4vXc0Jq", false},
		{"/QzkLm/PwrTfYhN/vXcJqAbDeFgHiJkLmN", "azure /QzkLm/PwrTfYhN/vXcJqAbDeFgHiJkLmN", false},
	} {
		got, _ := decideVendorSuppression(analyzeResult{EntityType: "Azure", raw: tc.raw}, []byte(tc.text))
		require.Equal(t, tc.want, got, tc.text)
	}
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
