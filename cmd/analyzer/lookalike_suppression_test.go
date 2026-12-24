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

// A document id inside a link is not a credential, also when the tool output
// carrying the link was JSON-encoded and its slashes escaped.
func TestLookalike_IDInsideEscapedURLIsNotASecret(t *testing.T) {
	s := lookalikeScanner(t)
	// The shape the PayPal detector reads as both its client id and its secret.
	docID := "1" + fakePassword(4, 7) + "-" + fakePassword(38, 8)
	for name, url := range map[string]string{
		"plain":                     "https://docs.example-docs.com/document/d/" + docID + "/edit",
		"json escaped":              `https:\/\/docs.example-docs.com\/document\/d\/` + docID + `\/edit`,
		"double escaped":            `https:\\\/\\\/docs.example-docs.com\\\/document\\\/d\\\/` + docID + `\\\/edit`,
		"escaped ampersand":         `https://api.acme.io/x?a=1\u0026doc=` + docID,
		"non-ascii path":            "https://de.example.org/wiki/Straße/" + docID,
		"apostrophe path":           "https://en.example.org/wiki/Côte_d’Ivoire/" + docID,
		"middle dot path":           "https://ja.example.org/wiki/東京・大阪/" + docID,
		"en dash path":              "https://x.example.org/a–b/" + docID,
		"escaped accented path":     `https:\/\/fr.example.org\/wiki\/Voilà\/` + docID,
		"escaped cyrillic path":     `https:\/\/ru.example.org\/wiki\/Рынок\/` + docID,
		"escaped non-ascii path":    `https:\/\/de.example.org\/wiki\/Stra\u00dfe\/` + docID,
		"long link, escape near":    "https://cdn.acme.io/f?sig=" + strings.Repeat("ab", 1600) + "&paypal_doc=" + docID + `\"`,
		"long link, newline after":  `https://cdn.acme.io/f?sig=` + strings.Repeat("ab", 1900) + "&paypal_doc=" + docID + `\n`,
		"long link, escape before":  `https://cdn.acme.io/f?sig=` + strings.Repeat("ab", 1900) + `\u0026paypal_doc=` + docID,
		"after a link with a query": `https:\/\/a.io\/?x=1\nhttps:\/\/docs.example-docs.com\/document\/d\/` + docID + `\/edit`,
		"shell-escaped query":       `curl https://api.acme.io/x\?a=1\&doc=` + docID,
	} {
		t.Run(name, func(t *testing.T) {
			text := `{"output":"paypal_payment_event_handler spec: ` + url + `"}`
			require.Empty(t, scanTypes(s, text), "a doc id in a link is not a secret")
		})
	}
}

// A secret in the login slot of an escaped link, or after the link ends, is still reported.
func TestLookalike_SecretBesideEscapedURLIsKept(t *testing.T) {
	s := lookalikeScanner(t)
	key := "1" + fakePassword(4, 7) + "-" + fakePassword(38, 8)
	link := `https:\/\/docs.acme.io`
	for name, text := range map[string]string{
		"login slot":                         `{"output":"paypal sync: https:\/\/svc:` + key + `@api.acme.io\/v1"}`,
		"long query, hex at sign":            `https://sso.acme.io/cb?state=` + strings.Repeat("ab", 2100) + `&paypal_next=https://svc:` + key + `\x40api.acme.io/v1`,
		"long query, double escaped at sign": `https://sso.acme.io/cb?state=` + strings.Repeat("ab", 2100) + `&paypal_next=https://svc:` + key + `\\u0040api.acme.io/v1`,
		"long query, escaped at sign":        `https://sso.acme.io/cb?state=` + strings.Repeat("ab", 2100) + `&paypal_next=https://svc:` + key + `\u0040api.acme.io/v1`,
		"escaped link query value":           `{"output":"paypal curl https:\/\/api.acme.io\/v1\/orders?auth=` + key + `"}`,
		"escaped link query pair":            `{"output":"paypal curl https:\/\/api.acme.io\/v1?auth=svc:` + key + `"}`,
		"escaped link fragment":              `{"output":"paypal redirect https:\/\/app.acme.io\/callback#access_token=` + key + `"}`,
		"labelled query key":                 `{"output":"paypal curl https:\/\/api.acme.io\/v1\/orders?apikey=` + key + `"}`,
		"escaped at sign":                    `{"output":"paypal sync: https:\/\/svc:` + key + `\u0040api.acme.io\/v1"}`,
		"outside link":                       `{"output":"paypal client ` + key + ` see ` + link + `\/setup"}`,
		"encoded newline":                    `{"output":"docs ` + link + `\npaypal_client=` + key + `"}`,
		"encoded form feed":                  `{"output":"docs ` + link + `\fpaypal_client=` + key + `"}`,
		"encoded paren":                      `{"output":"(docs ` + link + `\u0029paypal_client=` + key + `"}`,
		"encoded angle":                      `{"output":"\u003ca href=` + link + `\u003epaypal_client=` + key + `\u003c\/a\u003e"}`,
		"encoded separator":                  `{"output":"docs ` + link + `\u2028paypal_client=` + key + `"}`,
		"encoded em space":                   `{"output":"docs ` + link + `\u2003paypal_client=` + key + `"}`,
		"raw separator":                      "docs https://docs.acme.io\u2028paypal_client=" + key,
		"python hex newline":                 "docs https://docs.acme.io\\x0apaypal_client=" + key,
		"python utf-8 separator":             "docs https://docs.acme.io\\xe2\\x80\\xa8paypal_client=" + key,
		"long link newline":                  `{"output":"docs https://cdn.acme.io/f?sig=` + strings.Repeat("ab", 2100) + `\npaypal_client=` + key + `"}`,
		"encoded vertical tab":               `{"output":"docs ` + link + `\vpaypal_client=` + key + `"}`,
		"encoded c1 control":                 `{"output":"docs ` + link + `\u009bpaypal_client=` + key + `"}`,
		"encoded zero-width space":           `{"output":"docs ` + link + `\u200bpaypal_client=` + key + `"}`,
		"encoded surrogate pair":             `{"output":"docs ` + link + `\udb40\udc01paypal_client=` + key + `"}`,
		"encoded nul":                        `{"output":"docs ` + link + `\0paypal_client=` + key + `"}`,
		"encoded delete":                     `{"output":"docs ` + link + `\u007fpaypal_client=` + key + `"}`,
		"templated password":                 `{"output":"paypal sync: https:\/\/` + key + `:{{secret}}@api.acme.io\/v1"}`,
		"far encoded newline":                `{"output":"docs https://docs.acme.io\n` + strings.Repeat("ab", 2100) + `paypal_client=` + key + `"}`,
		"far double encoded newline":         `{"output": "{\"t\": \"docs https://docs.acme.io\\n` + strings.Repeat("ab", 2100) + `paypal_client=` + key + `\"}"}`,
		"far unicode escape":                 `docs https://docs.acme.io\U00002028` + strings.Repeat("ab", 2100) + `paypal_client=` + key,
		"far encoded em space":               `{"output":"docs https://docs.acme.io\u2003` + strings.Repeat("ab", 2100) + `paypal_client=` + key + `"}`,
		"plain link newline":                 `{"output":"docs https://docs.acme.io\npaypal_client=` + key + `"}`,
		"cjk full stop":                      `{"output":"参见 ` + link + `\/setup。PayPal密钥：` + key + `"}`,
		"plain cjk full stop":                "参见 https://docs.acme.io/setup。PayPal密钥：" + key,
		"past the link scan limit":           "https://cdn.acme.io/f/" + strings.Repeat("ab", 2100) + "/paypal/" + key,
	} {
		t.Run(name, func(t *testing.T) {
			require.Contains(t, scanTypes(s, text), "PaypalOauth")
		})
	}
	// An id:secret token in a link path is not a document id.
	bot := `{"output":"telegram https:\/\/api.telegram.org\/file\/5938472615:AAH` + fakePassword(32, 47) + `\/photo.jpg"}`
	require.Contains(t, scanTypes(s, bot), "TelegramBotToken")
}

// A key in an escaped link to the vendor's own host is still that vendor's key.
func TestLookalike_KeyInVendorLinkIsKept(t *testing.T) {
	s := lookalikeScanner(t)
	for _, c := range [][2]string{
		{"Infura", `{"output":"curl https:\/\/mainnet.infura.io\/v3\/3f9c1a7b2e8d4c6f0a5b9e1d7c3f8a2b"}`},
		{"Alchemy", `{"output":"curl https:\/\/eth-mainnet.g.alchemy.com\/v2\/Qa7xTw2mEz9rUb4IKe8voAbC1dEfGh3J"}`},
	} {
		require.Contains(t, scanTypes(s, c[1]), c[0], c[1])
	}
	// Only a whole host label names the vendor: box in sandbox does not.
	require.Empty(t, scanTypes(s, `{"output":"GET https:\/\/api.sandbox.acme.io\/v1\/orders\/3f9c1a7b2e8d4c6f0a5b9e1d7c3f8a2b"}`))
	// A plain share link keeps the in-link reading.
	require.Empty(t, scanTypes(s, "see https://app.box.com/s/k3j9x0q2m8w7v6u5t4s3r2p1o0n9m8l7"))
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
	require.False(t, dummyLogin(analyzeResult{EntityType: "URI", raw: "fake"}, []byte(`{"output":"HOOK=https:\/\/deploy:fake@ci.acme.io\/abcdefghij12"}`)))
	// The URI detector reports the URL without its path, so the path is read from the text.
	require.NotEmpty(t, scanTypes(s, "HOOK=https://deploy:fake@ci.acme.io/t/"+fakePassword(40, 43)))
	require.False(t, dummyLogin(analyzeResult{EntityType: "db-connection-uri", raw: "fake"},
		[]byte("DB=postgresql://app:fake@db.acme.io/app%3Fpassword%3D"+pw)))
	for _, hook := range []string{"https://deploy:fake@ci.acme.io/hook/QaTow" + "EzRubIxKevoAbCdEfGh", "https://deploy:fake@ci.acme.io/t/qatowezrubix" + "kevoabcdefgh", "https://deploy:fake@ci.acme.io/t/kqzr-twxm-" + "plnb-vcsd-fghj"} {
		require.False(t, dummyLogin(analyzeResult{EntityType: "URI", raw: hook}, []byte("HOOK="+hook)), hook)
	}
	for _, other := range []string{"'password' => 'invalid',", "mysql --password invalid", "KAFKA_PASSWORD=invalid", "REDIS_PASS=invalid", "pwd: invalid", "-p invalid", "mysql -uapp -pinvalid", `PASSWORD:\x20invalid`, `PASSWORD:\u0020invalid`, `ADMIN_PASSWORD\u003dinvalid`, `ADMIN_PASSWORD\x3dinvalid`} {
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
		{"/home/deploy/keys/main", "client_secret = /home/deploy/keys/main", false},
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

// A value that starts inside an escape is not read as part of the link before it.
func TestLookalike_ValueStartingInsideAnEscapeIsKept(t *testing.T) {
	key := fakePassword(40, 47)
	for escape, raw := range map[string]string{`\n`: "n" + key, `\u0020`: "0020" + key, `\\n`: "n" + key} {
		text := `{"output":"docs https:\/\/docs.acme.io` + escape + key + `"}`
		got, _ := decideURLAndUUID(analyzeResult{EntityType: "PaypalOauth", raw: raw}, []byte(text))
		require.False(t, got, escape)
	}
}

func TestEndsInEscape(t *testing.T) {
	for in, want := range map[string]bool{
		`docs\`: true, `docs\u00`: true, `docs\x2`: true, `docs\\`: false,
		`docs\x2f`: false, `docs\u0020`: false, `docs.io`: false,
	} {
		require.Equal(t, want, endsInEscape([]byte(in)), in)
	}
}

func TestIsPlainUsername(t *testing.T) {
	for v, want := range map[string]bool{
		"app": true, "svc": true, "studio": true, "deploy-bot": true, "user1": true, "app_user": true,
		"": false, "a1b2c3d4e5f6": false, "kqzrtwxmplnb": false, "deadbeefcafe": false, "kj3xqmz9pa": false, "user12": true, "facade": true, "Admin": false, "averylongusername": false,
	} {
		require.Equal(t, want, classify.IsPlainUsername(v), v)
	}
}
