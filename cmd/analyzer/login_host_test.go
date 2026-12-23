package main

import (
	"context"
	"encoding/base64"
	"strconv"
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
		{"https://admin:unused@localhost/hook", "unused"},
		{"ldap://svc:ignored@broker.test:389", "ignored"},
		{"ldap://svc:ignored@broker.test.:389", "ignored"},
		{"sftp://deploy:nothing@localhost.:22/srv", "nothing"},
		{"sftp://deploy:nothing@localhost./srv", "nothing"},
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
		"https://admin:unused@localhost/hook":                          true,
		"redis://:unused@localhost":                                    true,
		"https://bot:unused@localhost/hook":                            true,
		"redis://app:unused@localhost:6379":                            true,
		"https://svc:unused@localhost/hook":                            true,
		"https://K9X:unused@localhost/hook":                            false,
		"https://a1b:unused@localhost/hook":                            false,
		"mongodb://admin:sunshine@localhost:27017,127.0.0.1:27018/app": true,
		"https://" + token + ":unused@localhost/hook":                  false,
		"https://0a1b2c3d4e5f6a7b8c9d:unused@localhost/hook":           false,
		"https://x9a8b7c6d5e4f3:unused@127.0.0.1:8080/hook":            false,
		"https://admin:unused@localhost/?token=" + token:               false,
		"https://admin:unused@localhost/#" + token:                     false,
		"mongodb://admin:sunshine@localhost:27017,db.acme.io/app":      false,
		"https://admin:unused@hooks.acme-corp.io/hook":                 false,
		"https://admin:" + fakePassword(14, 7) + "@localhost/hook":     false,
		"https://localhost/hook":                                       false,
	} {
		facts := &documentFacts{data: []byte(raw)}
		require.Equal(t, want, facts.isLocalPlaceholderLoginURL(raw), raw)
	}
}

func TestLocalPlaceholderLoginURL_TruncatedRawIsJudgedByTheDocument(t *testing.T) {
	facts := &documentFacts{data: []byte("https://admin:sunshine@127.0.0.1@db.acme.io/x")}
	require.False(t, facts.isLocalPlaceholderLoginURL("https://admin:sunshine@127.0.0.1"))
}

func TestURLLogin_HostThatDoesNotEndCleanlyIsRoutable(t *testing.T) {
	for _, text := range []string{
		"ftp://admin:sunshine@example.com@ftp.acme-corp.io/files",
		"https://user:sunshine@example.com:443@real.io/x",
		"postgres://app:sunshine@127.0.0.1@db.acme.io/app",
		"postgres://app:sunshine@[::1]@db.acme.io/app",
		"postgres://app:sunshine@localhost:abc@db.acme.io/app",
		"postgres://app:sunshine@example_db:5432/app",
		"https://admin:sunshine@example_db.acme.io/x",
		"postgres://app:sunshine@test.${DOMAIN}:5432/app",
		"postgres://app:sunshine@localhost.{{ .Values.domain }}/app",
		"postgres://app:sunshine@[::1].acme.io/app",
		"postgres://app:sunshine@[::1]db.acme.io/app",
		"postgres://app:sunshine@localhost%2Eacme.io/app",
		"postgres://app:sunshine@localhost\\.acme.io/app",
		"postgres://app:sunshine@testé.acme.io/app",
		"postgres://app:sunshine@localhost#@db.acme.io/app",
		"postgres://app:sunshine@localhost?@db.acme.io/app",
		"postgres://app:sunshine@localhost:5432;db.acme.io:5432/app",
		"postgres://app:sunshine@localhost,/app",
		"postgres://app:sunshine@localhost/app?host=db.prod.acme.io",
		"postgres://app:sunshine@localhost/db?hostaddr=10.2.3.4",
		"postgres://app:sunshine@localhost#{DOMAIN_SUFFIX}/db",
		"postgres://app:sunshine@localhost<%= suffix %>/db",
		"postgres://app:sunshine@localhost/" + strings.Repeat("a", 4096),
	} {
		facts := &documentFacts{data: []byte(text)}
		require.False(t, facts.allLocalPlaceholders("sunshine"), text)
	}
	for _, text := range []string{
		"postgres://app:sunshine@localhost/app",
		"(postgres://app:sunshine@localhost)",
		"postgres://app:sunshine@localhost:5432/app?sslmode=disable",
		"postgres://app:sunshine@localhost.:5432/app",
	} {
		facts := &documentFacts{data: []byte(text)}
		require.True(t, facts.allLocalPlaceholders("sunshine"), text)
	}
}

func TestURLLogin_RandomPasswordEqualToTheUsernameIsReported(t *testing.T) {
	s := prodScanner(t)
	text := "postgres://Xk29fjqPz7:Xk29fjqPz7@localhost/app"
	require.NotEmpty(t, passwordEntities(t, s, text, "Xk29fjqPz7"))
}

func TestURLLogin_RoutableLoginBlocksTheSamePasswordInsideBase64(t *testing.T) {
	s := prodScanner(t)
	inner := "DATABASE_URL=postgres://admin:sunshine@localhost/app\nREDIS=redis://:sunshine@localhost\n"
	encoded := base64.StdEncoding.EncodeToString([]byte(inner))
	alone := s.scan(context.Background(), []byte("config: "+encoded), 0.75)
	require.Empty(t, alone)
	text := "prod: postgres://admin:sunshine@db.acme.io/app\nconfig: " + encoded
	at := strings.Index(text, encoded)
	covered := false
	for _, r := range s.scan(context.Background(), []byte(text), 0.75) {
		covered = covered || (r.Start < at+len(encoded) && r.End > at)
	}
	require.True(t, covered)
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
	for text, want := range map[string]bool{
		"redis://:unused@localhost":          true,
		"redis://:unused@cache.acme-corp.io": false,
	} {
		f := analyzeResult{EntityType: customdetectors.DBConnectionURIName, raw: "unused"}
		suppress, _, _ := s.decideAny(f, nil, []byte(text), &documentFacts{data: []byte(text)})
		require.Equal(t, want, suppress, text)
	}
}

func TestFindURLLogins_UnbrokenLoginsAreLinear(t *testing.T) {
	data := []byte(strings.Repeat("ssh://u:pwd9X@h;", 65536))
	started := time.Now()
	require.Len(t, customdetectors.FindURLLogins(data), 65536)
	require.Less(t, time.Since(started), 2*time.Second)
}

func TestURLLogin_PasswordUsedOutsideALocalLoginIsReported(t *testing.T) {
	s := prodScanner(t)
	local := "DEV=postgres://app:sunflower-meadow@localhost:5432/app\n"
	require.Empty(t, passwordEntities(t, s, local, "sunflower-meadow"))
	for _, other := range []string{
		"PROD=cockroachdb://app:sunflower-meadow@crdb.prod.acme.io:26257/app\n",
		"PROXY=socks5://app:sunflower-meadow@proxy.corp.acme.io:1080\n",
		"prod:\n  host: db.prod.acme.io\n  user: app\n  password: sunflower-meadow\n",
		"PGPASSWORD=sunflower-meadow psql -h db.prod.acme.io -U app\n",
		"password := \"sunflower-meadow\"\n",
		"'password' => 'sunflower-meadow',\n",
		"<password>sunflower-meadow</password>\n",
		"mysql -h db.prod.acme.io -u root --password sunflower-meadow\n",
		"password: str = \"sunflower-meadow\"\n",
		"CREATE USER app WITH PASSWORD 'sunflower-meadow';\n",
		"PASSWORD ?= sunflower-meadow\n",
		"| password | sunflower-meadow |\n",
		"DB_PW=sunflower-meadow\n",
		"requirepass sunflower-meadow\n",
		"| user | password |\n|---|---|\n| admin | sunflower-meadow |\n",
		"pw pw pw pw pw pw pw pw pw pw pw pw pw pw pw sunflower-meadow\n",
		"| host | user | password |\n|------|------|----------|\n| db.prod.acme.io | admin | sunflower-meadow |\n",
		"pw: x pass-sunflower-meadow\n",
		"password: db.password.sunflower-meadow\n",
		`{\"host\":\"db.prod.acme.io\",\"password\": \"sunflower-meadow\"}`,
		"https://api.prod.acme.io/login?user=app&password=sunflower-meadow&next=/home\n",
		"The prod password=sunflower-meadow.\n",
		"prod password: sunflower-meadow for db.prod.acme.io\n",
		"prod password is sunflower-meadow\n",
		`<property name="password" value="sunflower-meadow"/>`,
		`conn.setPassword("sunflower-meadow");`,
		"password:\n  sunflower-meadow\n",
		"PASSWORD=${PW:-sunflower-meadow}\n",
		`password := []byte("sunflower-meadow")`,
	} {
		facts := &documentFacts{data: []byte(local + other)}
		require.False(t, facts.allLocalPlaceholders("sunflower-meadow"), other)
	}
}

func TestURLLogin_BareReservedNameIsRoutable(t *testing.T) {
	for _, text := range []string{
		"postgres://app:sunshine@example/app",
		"postgres://app:sunshine@test/app",
		"postgres://app:sunshine@invalid:5432/app",
		`DB_URL="postgres://app:sunshine@localhost"$DOMAIN_SUFFIX`,
	} {
		facts := &documentFacts{data: []byte(text)}
		require.False(t, facts.allLocalPlaceholders("sunshine"), text)
	}
}

func TestLocalPlaceholders_ManyDistinctPasswordsAreLinear(t *testing.T) {
	var doc strings.Builder
	for i := range 40000 {
		doc.WriteString("ftp://a:your-word" + strconv.Itoa(i) + "@localhost password=x" + strconv.Itoa(i) + "\n")
	}
	facts := &documentFacts{data: []byte(doc.String())}
	started := time.Now()
	for i := range 40000 {
		require.False(t, facts.allLocalPlaceholders("your-word"+strconv.Itoa(i)))
	}
	require.Less(t, time.Since(started), 3*time.Second)
}

func TestURLLogin_OuterPlainUseBlocksBase64Placeholder(t *testing.T) {
	s := prodScanner(t)
	inner := "DATABASE_URL=postgres://admin:sunshine@localhost/app\nREDIS=redis://:sunshine@localhost\n"
	encoded := base64.StdEncoding.EncodeToString([]byte(inner))
	require.Empty(t, s.scan(context.Background(), []byte("config: "+encoded), 0.75))
	outer := "PROD=cockroachdb://app:sunshine@crdb.prod.acme.io:26257/app\nconfig: " + encoded
	require.NotEmpty(t, s.scan(context.Background(), []byte(outer), 0.75))
}

func TestURLLogin_EscapedQuoteEndsTheHost(t *testing.T) {
	facts := &documentFacts{data: []byte(`{\"url\":\"postgres://app:sunshine@localhost\"}`)}
	require.True(t, facts.allLocalPlaceholders("sunshine"))
}

func TestURLLogin_RealPasswordInsideBase64BlocksPlainPlaceholder(t *testing.T) {
	s := prodScanner(t)
	local := "DATABASE_URL=postgres://admin:sunshine@localhost:5432/app\n"
	require.Empty(t, passwordEntities(t, s, local, "sunshine"))
	env := base64.StdEncoding.EncodeToString([]byte("DB_HOST=db.acme.io\nDB_USER=admin\nDB_PASSWORD=sunshine\n"))
	require.NotEmpty(t, passwordEntities(t, s, local+"ENV_FILE_B64="+env, "sunshine"))
	both := "a " + base64.StdEncoding.EncodeToString([]byte(local)) + "\nb " + env
	require.NotEmpty(t, s.scan(context.Background(), []byte(both), 0.75))
}

func TestURLLogin_AlternateHostParameterIsRoutable(t *testing.T) {
	for _, text := range []string{
		"clickhouse://admin:sunshine@localhost:9000/db?alt_hosts=ch1.prod.acme.io:9000",
		"redis://admin:sunshine@localhost:6379?addr=db.acme.io:6379",
		"postgres://admin:sunshine@localhost/db?Host=db.acme.io",
		"postgres://admin:sunshine@localhost/db?server=db.acme.io",
		`"postgres://admin:sunshine@db.example." + tld`,
		"curl https://admin:sunshine@localhost\\\n.prod.acme.io/x",
	} {
		facts := &documentFacts{data: []byte(text)}
		require.False(t, facts.allLocalPlaceholders("sunshine"), text)
	}
}

func TestURLLogin_ManyLoginsAndEncodedPartsScanQuickly(t *testing.T) {
	s := prodScanner(t)
	var doc strings.Builder
	for range 14000 {
		doc.WriteString("postgres://admin:sunshine@localhost/db\n")
	}
	for i := range 14000 {
		doc.WriteString(base64.StdEncoding.EncodeToString([]byte("note number "+strconv.Itoa(100000+i)+" ok")) + " x ")
	}
	started := time.Now()
	s.scan(context.Background(), []byte(doc.String()), 0.75)
	require.Less(t, time.Since(started), 4*time.Second)
}

func TestDecodedFacts_ExpiredRequestKeepsTheLogin(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	text := []byte("DATABASE_URL=postgres://admin:sunshine@localhost:5432/app\n")
	facts := factsFor(withOuterRequest(ctx, text), text)
	cancel()
	require.False(t, facts.allLocalPlaceholders("sunshine"))
}
