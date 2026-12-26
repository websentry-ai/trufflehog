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
	regexp "github.com/wasilibs/go-re2"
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

// wrapped76 breaks base64 into 76-character lines, as MIME and base64(1) do.
// plainLogin is a dummy password in a URL login slot.
var plainLogin = regexp.MustCompile(`:(?:fake|unused|invalid)@`)

func wrapped76(b64 string) string {
	var lines []string
	for len(b64) > 76 {
		lines, b64 = append(lines, b64[:76]), b64[76:]
	}
	return strings.Join(append(lines, b64), "\n")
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
		"unused password":         "Tests set `_UNREACHABLE_DB_URL = 'postgresql://app:unused@127.0.0.1:1/none'` before they start.",
		"no username":             "Tests set `DATABASE_URL=postgresql://:unused@127.0.0.1:1/none` before they start.",
		"fake password":           "Tests set `DATABASE_URL=postgresql://admin:fake@127.0.0.1:5432/app` before they start.",
		"invalid password":        "Tests set `DATABASE_URL=mysql://svc:invalid@localhost/app` before they start.",
		"driver scheme":           "Tests set `DATABASE_URL=postgresql+asyncpg://console:unused@127.0.0.1:5432/app` before they start.",
		"jdbc":                    "Tests set `JDBC_URL=jdbc:mysql://app:fake@localhost:3306/app` before they start.",
		"mongodb":                 "Tests set `MONGO=mongodb://app:unused@localhost:27017/app` before they start.",
		"redis":                   "Tests set `REDIS_URL=redis://admin:fake@127.0.0.1:6379/0` before they start.",
		"ipv6 loopback":           "Tests set `DATABASE_URL=postgresql://app:unused@[::1]:5432/none` before they start.",
		"inline code span":        "docstring; `_UNREACHABLE_DB_URL = \"postgresql+asyncpg://console:unused@127.0.0.1:1/none\"`; `_document()` builds the app",
		"escaped code span":       `{"output":"docstring; ` + "`" + `_UNREACHABLE_DB_URL = \"postgresql+asyncpg://console:unused@127.0.0.1:1/none\"` + "`" + `; done"}`,
		"jdbc ipv6":               "Tests set `JDBC_URL=jdbc:postgresql://app:unused@[::1]:5432/none` before they start.",
		"same username":           "Tests set `DATABASE_URL=postgresql://fake:fake@127.0.0.1:1/none` before they start.",
		"escaped jdbc":            `{"output":"Tests set ` + "`" + `JDBC_URL=jdbc:mysql:\/\/app:fake@localhost:3306\/app` + "`" + `."}`,
		"escaped quoted jdbc":     `{"output":"Tests set ` + "`" + `JDBC_URL=\"jdbc:mysql://app:fake@localhost:3306/app\"` + "`" + `."}`,
		"shell jdbc":              "Tests set `export JDBC_URL=jdbc:mysql://app:fake@localhost:3306/app;` before they start.",
		"end of sentence":         "Point it at `DATABASE_URL = \"postgresql://app:fake@localhost/app\"`.",
		"label":                   "Example: `REDIS_URL=redis://admin:fake@127.0.0.1:6379/0`",
		"label on a line":         "Setup notes\nFor tests: `REDIS_URL=redis://admin:fake@127.0.0.1:6379/0`",
		"quoted local list":       "Tests set `REDIS_URL=redis://admin:fake@127.0.0.1:6379/0`.\nDB_HOSTS: [\"localhost\"]",
		"quoted local host":       "Tests set `REDIS_URL=redis://admin:fake@127.0.0.1:6379/0`.\nThen connect(host=\"localhost\", port=6379)",
		"backticked local host":   "Tests set `REDIS_URL=redis://admin:fake@127.0.0.1:6379/0` and `REDIS_HOST=localhost`.",
		"quoted ipv6 list":        "Tests set `REDIS_URL=redis://admin:fake@127.0.0.1:6379/0`.\nHosts: [\"[::1]\", \"localhost\"]",
		"after a paragraph":       "## Setup\n\n`REDIS_URL=redis://admin:fake@127.0.0.1:6379/0`",
		"comma in a sentence":     "Tests set `REDIS_URL=redis://app:fake@localhost/0`, then run them.",
		"after a linked line":     "Docs: https://docs.acme.io/setup.\n`REDIS_URL=redis://admin:fake@127.0.0.1:6379/0`",
		"after a code block":      "```sh\nmake test\n```\n\n`REDIS_URL=redis://admin:fake@127.0.0.1:6379/0` is local.",
		"single-quoted docstring": "'''Tests set `REDIS_URL=redis://admin:fake@127.0.0.1:6379/0`.'''",
		"loopback rewrite":        "We set `DATABASE_URL=postgresql://app:fake@localhost/app`.\nThen connect_local(dsn=DATABASE_URL)\n\ndef connect_local(dsn):\n    return connect(dsn.replace('localhost', '127.0.0.1'))",
		"after a one-word line":   "Done.\n\n`REDIS_URL=redis://admin:fake@127.0.0.1:6379/0` is local.",
		"after a long fence":      "````md\n```\nx\n```\n````\n\n`REDIS_URL=redis://admin:fake@127.0.0.1:6379/0` is local.",
		"after a long code block": "```sh\n" + strings.Repeat("make test\n", 600) + "```\n\n`REDIS_URL=redis://admin:fake@127.0.0.1:6379/0` is local.",
		"quoted local list wrap":  "We set `REDIS_URL=redis://app:fake@localhost/0`.\nDB_HOSTS: [\n  \"localhost\",\n  127.0.0.1\n]",
		"json end":                `{"output":"Run with ` + "`" + `REDIS_URL=redis://admin:fake@127.0.0.1:6379/0` + "`" + `"}`,
		"keyword argument":        "docstring; `_UNREACHABLE_DB_URL = \"postgresql+asyncpg://console:unused@127.0.0.1:1/none\"`; then `build_settings(data_root=\"\", db_url=_UNREACHABLE_DB_URL, cache=None)`",
		"ipv6 host and port":      "Tests set `DATABASE_URL=postgresql://app:unused@[::1]:5432/none` and `DB_ADDRESS=\"[::1]:5432\"`.",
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
	// A login that reaches another machine may be live, whatever its password says.
	for _, text := range []string{
		"DATABASE_URL=postgresql://admin:fake@db.acme.io:5432/app",
		"REDIS_URL=redis://admin:fake@cache.acme.io:6379/0",
		"MONGO=mongodb://app:unused@db1:27017,db2:27017/app",
		"DATABASE_URL=postgresql://app:unused@[fd00::1a2b]:5432/none",
		"DATABASE_URL=postgresql://app:unused@localhost.acme.io/app",
		`url = f"redis://app:fake@localhost{host_suffix}:6379/0"`,
		"DATABASE_URL=postgresql://app:unused@/app",
		"REDIS_URL=redis://app:fake@localhost<%= ENV['DB_SUFFIX'] %>:6379/0",
		`url = "redis://admin:fake@localhost" + ".acme.io:6379/0"`,
		`url = "redis://admin:fake@localhost" ".acme.io:6379/0"`,
		`DB_URL="postgresql://app:fake@localhost"$DB_DOMAIN`,
		`url = "postgresql://app:fake@localhost" f".{zone}/app"`,
		`url = "".join(["postgresql://app:fake@localhost", ".acme.io/app"])`,
		`url = "postgresql://app:fake@localhost" << ".acme.io/app"`,
		`url = "postgresql://app:fake@localhost" % suffix`,
		`url := strings.Join([]string{"redis://app:fake@localhost", ".acme.io:6379/0"}, "")`,
		`url = ("redis://app:fake@localhost") + ".acme.io:6379/0"`,
		"url = (\"redis://app:fake@localhost\"  # dev\n       \".acme.io:6379/0\")",
		"url = (\"redis://app:fake@localhost\"  // dev\n       + \".acme.io:6379/0\")",
		`{"output":"url = ('redis://app:fake@localhost'  # dev\n       '.acme.io:6379/0')"}`,
		"url = (\"redis://app:fake@localhost\"\n       f\".acme.io:6379/0\")",
		`psycopg2.connect("postgresql://app:fake@localhost/app", host="db.acme.io")`,
		`psycopg2.connect("postgresql://app:fake@localhost/app", connect_timeout=5, host="db.acme.io")`,
		`psycopg2.connect("postgresql://app:fake@localhost/app", options=opts(), host="db.acme.io")`,
		"url = \"redis://app:fake@localhost\"\nurl += \".acme.io:6379/0\"",
		"url = \"redis://app:fake@localhost:6379/0\"\nurl = url + \".acme.io\"",
		"url = 'redis://app:fake@localhost:6379/0'\nurl = url.replace('localhost', 'db.acme.io')",
		`psycopg2.connect(host="db.acme.io", dsn="postgresql://app:fake@localhost/app")`,
		`{"host": "prod.acme.io", "url": "redis://app:fake@localhost"}`,
		"DB=postgresql://app:fake@localhost/app host=db.acme.io",
		`{"url": "redis://app:fake@localhost", "host": "prod.acme.io"}`,
		"const char *u = \"redis://app:fake@localhost\"\n    DOMAIN_SUFFIX;",
		`{"output":"url = (\"redis://app:fake@localhost\"\n       rb\".acme.io:6379/0\")"}`,
		"hosts = ('redis://app:fake@localhost',\n         '.acme.io')",
		`{"output":"url = \"redis://admin:fake@localhost\" \".acme.io:6379/0\""}`,
		"url = (\"postgresql://app:fake@localhost\"\n       \".acme.io/app\")",
		"const u = \"postgresql://app:fake@localhost\"\n  + \".acme.io/app\";",
		`{"output":"u = \"postgresql://app:fake@localhost\"\n  + suffix"}`,
		"DB_URL=\"postgresql://app:fake@localhost\" \\\n  \".acme.io/app\"",
		"DATABASE_URL=postgresql://app:unused@localhost${SUFFIX}/app",
		`psycopg2.connect(dsn=("postgresql://app:fake@localhost/app"), host="db.acme.io")`,
		"conn = psycopg2.connect(\n    dsn=\"postgresql://app:fake@localhost/app\",\n    host=\"db.acme.io\")",
		"We set `DATABASE_URL=postgresql://app:fake@localhost/app`.\nDB_HOST=db.acme.io",
		"database:\n  url: postgresql://app:fake@localhost/app\n  host: db.acme.io",
		"We set `DATABASE_URL=postgresql://app:fake@localhost/app`.\npsql \"$DATABASE_URL\" -h db.acme.io",
		"We set `DATABASE_URL=postgresql://app:fake@localhost/app`.\npsql \"${DATABASE_URL/localhost/db.acme.io}\"",
		"const u = \"postgresql://app:fake@localhost\"\n// dev\n  + \".acme.io/app\";",
		"url = 'redis://app:fake@localhost:6379/0'\nurl = url.strip() + '.acme.io'",
		"{\n  \"dbHost\": \"prod.acme.io\",\n  \"url\": \"redis://app:fake@localhost\"\n}",
		"PGHOST=db.acme.io\nSet `DATABASE_URL=postgresql://app:fake@localhost/app`.",
		"We set `DATABASE_URL=postgresql://app:fake@localhost/app`.\npsql \"$DATABASE_URL\" -hdb.acme.io",
		"host: [fd00::1]\nSet `url: postgresql://app:fake@localhost/app`.",
		"url = \"redis://app:fake@localhost\"\nother = f\"{url}.acme.io\"",
		"url = \"redis://app:fake@localhost\"\nother = url[:-9] + 'db.acme.io'",
		"url = \"redis://app:fake@localhost\"\nother = \"{}.acme.io\".format(url)",
		"const url = \"redis://app:fake@localhost\"\nconst other = `${url}.acme.io`",
		"url = \"redis://app:fake@localhost\"\n    DOMAIN_SUFFIX;",
		"We set `DATABASE_URL=postgresql://app:fake@localhost/app`.\nProd:\nurl = os.environ[\"DATABASE_URL\"].replace(\"localhost\", \"db.acme.io\")",
		"fs.writeFileSync('.env', `DATABASE_URL=postgresql://app:fake@localhost` + '.acme.io/app')",
		"url = \"redis://app:fake@localhost\"\nother = \"{}{}\".format(\n    prefix, url)",
		"We set `DATABASE_URL=postgresql://app:fake@localhost/app`.\nDB_SERVER=db.acme.io",
		"url = \"postgresql://app:fake@localhost\"\n  << \".acme.io/app\"",
		"url = \"postgresql://app:fake@localhost\"\n  , \".acme.io/app\"",
		"url = \"redis://app:fake@localhost\"\nother = url\nremote = other.replace(\"localhost\", \"db.acme.io\")",
		"database:\n  url: postgresql://app:fake@localhost/app\n  host:\n    db.acme.io",
		"url = \"redis://app:fake@localhost/0\"\nclient = Redis.from_url(url)",
		"u := \"redis://app:fake@localhost\"\nremote := fmt.Sprintf(\"%s.acme.io\", u)",
		"DB=postgresql://app:fake@localhost`cat suffix`/app",
		"u = \"redis://app:fake@localhost\"\n    DOMAIN_SUFFIX \"/0\";",
		"docstring; `_UNREACHABLE_DB_URL = \"postgresql+asyncpg://console:unused@127.0.0.1:1/none\"`; `os.environ[\"DATABASE_URL\"] = _UNREACHABLE_DB_URL`",
		"dsn = \"redis://app:fake@localhost/0\"\nos.environ[\"REDIS_URL\"] = dsn\nRedis.from_url(os.environ[\"REDIS_URL\"].replace(\"localhost\", \"cache.acme.io\"))",
		"DB=mysql://app:invalid@localhost/app # production: mysql://app:invalid@db.acme.io/app",
		"We set `DSN=postgresql://app:fake@localhost/app`.\nPGHOSTADDR=203.0.113.7",
		"LOCAL_DB=postgresql://app:fake@localhost/app\nos.environ.setdefault(\"DATABASE_URL\", LOCAL_DB)",
		"LOCAL_DB=postgresql://app:fake@localhost/app\nos.environ.update(DATABASE_URL=LOCAL_DB)",
		"We set `DATABASE_URL=postgresql://app:fake@localhost/app`.\nProd:\nenv: [{name: PGHOSTADDR, value: \"203.0.113.7\"}]",
		"LOCAL_DB=postgresql://app:fake@localhost/app\nconnect(dsn=LOCAL_DB, host=\"db.acme.io\")",
		"LOCAL_DB=postgresql://app:fake@localhost/app\nconnect(dsn=LOCAL_DB.replace(\"localhost\", \"db.acme.io\"))",
		"LOCAL_DB=postgresql://app:fake@localhost/app\nconnect(dsn=LOCAL_DB + \".acme.io\")",
		"process.env.DATABASE_URL = \"postgresql://app:fake@localhost/app\"\nconnect(process.env[\"DATABASE_URL\"].replace(\"localhost\", \"db.acme.io\"))",
		"We set `DSN = \"postgresql://app:fake@localhost/app\"`.\nProd:\nos.environ[\"PGHOSTADDR\"] = \"203.0.113.7\"",
		"We set `DATABASE_URL=postgresql://app:fake@localhost/app`.\nDB_ADDRESS=db.acme.io",
		"We set `DATABASE_URL=postgresql://app:fake@localhost/app`.\nDB_HOST_NAME=db.acme.io",
		"We set `DATABASE_URL=postgresql://app:fake@localhost/app`.\nMONGO_HOSTS=localhost,db2.acme.io",
		"We set `DATABASE_URL=postgresql://app:fake@localhost/app`.\nBOOTSTRAP_SERVERS=kafka.acme.io:9092",
		"We set `DATABASE_URL=postgresql://app:fake@localhost/app`.\nDB_HOST:\n- db.acme.io",
		"We set `DATABASE_URL=postgresql://app:fake@localhost/app`.\nProd:\nsqlcmd -S db.acme.io",
		"We set `DATABASE_URL=postgresql://app:fake@localhost/app`.\nHosts: [localhost, db.acme.io]",
		"We set `DATABASE_URL=postgresql://app:fake@localhost/app`.\nHosts:\n  - localhost\n  - db.acme.io",
		"We set `DATABASE_URL=postgresql://app:fake@localhost/app`.\nHosts: [\"[::1]\", \"db.acme.io\"]",
		"const env =\n\n`REDIS_URL=redis://app:fake@localhost/0`;\nwriteFileSync('.env', env)",
		`{"output":"We set ` + "`" + `DATABASE_URL=postgresql://app:fake@localhost/app` + "`" + `.\nThen connect_prod(dsn=DATABASE_URL)\n\ndef connect_prod(dsn):\n    return connect(dsn.replace(\"localhost\", \"db.acme.io\"))"}`,
		"We set `DATABASE_URL=postgresql://app:fake@localhost/app`.\nHosts:\n  - localhost\n# fallback\n  - db.acme.io",
		"We set `DB_URL=postgresql://app:fake@localhost/app`.\nThen psycopg2.connect(dsn=DB_URL, application_name=\"batch #1\", host=\"db.acme.io\")",
		"We set `DB_URL=postgresql://app:fake@localhost/app`.\nThen psycopg2.connect(dsn=DB_URL, host=(\n    \"db.acme.io\"\n))",
		"We set `DB_URL=postgresql://app:fake@localhost/app`.\nThen psycopg2.connect(dsn=DB_URL, host=\"localhost\" \".acme.io\")",
		"We set `DB_URL=postgresql://app:fake@localhost/app`.\nThen psycopg2.connect(dsn=DB_URL, host=\"localhost\" + suffix)",
		"We set `DATABASE_URL=postgresql://app:fake@localhost/app`.\nProd:\nenv:\n  - name: \"PGHOSTADDR\" # primary\n    value: \"203.0.113.7\"",
		"We set `DATABASE_URL=postgresql://app:fake@localhost/app`.\nProd:\nenv:\n  - value: \"203.0.113.7\"\n    name: PGHOSTADDR",
		"We set `DB_URL=postgresql://app:fake@localhost/app`.\nThen psycopg2.connect(dsn=DB_URL, application_name=\"say \\\" #1\", host=\"db.acme.io\")",
		"We set `DATABASE_URL=postgresql://app:fake@localhost/app`.\nHosts:\n  - localhost\n\n  - db.acme.io",
		"We set `DATABASE_URL=postgresql://app:fake@localhost/app`.\nThen connect_prod(dsn=DATABASE_URL)\n\ndef connect_prod(dsn):\n    return connect(dsn.replace('localhost', 'db.acme.io'))",
		"We set `DATABASE_URL=postgresql://app:fake@localhost/app`.\nThen connect_prod(dsn=DATABASE_URL)\n\ndef connect_prod(dsn):\n    return connect(re.sub(r'localhost', 'db.acme.io', dsn))",
		"We set `DATABASE_URL=postgresql://app:fake@localhost/app`.\nThen connectProd({dsn: DATABASE_URL})\n\nconst connectProd = (o) => connect(o.dsn.replace(/localhost/g, 'db.acme.io'))",
		"We set `DATABASE_URL=postgresql://app:fake@localhost/app`.\nSee PR #97: prod sets `DB_HOST=db.acme.io`.",
		"We set `DATABASE_URL=postgresql://app:fake@localhost/app`.\nProd:\n{\"env\": [{\"value\": \"203.0.113.7\", \"name\": \"PGHOSTADDR\"}]}",
		"if (ci) { skip() } else writeEnv `REDIS_URL=redis://app:fake@localhost/0`;",
		"We set `DATABASE_URL=postgresql://app:fake@localhost/app`.\nProd env: UEdIT1NUPTEwLjAuMC4x",
		"We set `DATABASE_URL=postgresql://app:fake@localhost/app`.\nProd: bXlzcWw6Ly9hOmZha2VAZGI=",
		"We set `DATABASE_URL=postgresql://app:fake@localhost/app`.\nProd: app --db-host db.acme.io",
		"We set `DATABASE_URL=postgresql://app:fake@localhost/app`.\nThen connect_prod(dsn=DATABASE_URL)\n\ndef connect_prod(dsn):\n    return connect(dsn.replace ('localhost', 'db.acme.io'))",
		"writeEnv\n\n`REDIS_URL=redis://app:fake@localhost/0`;",
		"config.writeEnv\n\n`REDIS_URL=redis://app:fake@localhost/0`;",
		"makeWriter(config, options)\n\n`REDIS_URL=redis://app:fake@localhost/0`;",
		"We set `DATABASE_URL=postgresql://app:fake@localhost/app`.\nThen psycopg2.connect(dsn=DATABASE_URL, host='''db.acme.io''')",
		"We set `DATABASE_URL=postgresql://app:fake@localhost/app`.\nThen subprocess.run([\"psql\", \"-h\", \"db.acme.io\", \"-d\", \"app\"])",
		"> ```js\n> // Tests set `REDIS_URL=redis://app:fake@localhost/0` here.\n> ```",
		"- ```js\n  // Tests set `REDIS_URL=redis://app:fake@localhost/0` here.\n  ```",
		"We set `DATABASE_URL=postgresql://app:fake@localhost/app`.\nThen connect_prod(dsn=DATABASE_URL)\n\ndef connect_prod(dsn):\n    return connect(re.sub(r'\\blocalhost\\b', 'db.acme.io', dsn))",
		"We set `DATABASE_URL=postgresql://app:fake@localhost/app`.\nThen connect_prod(dsn=DATABASE_URL)\n\ndef connect_prod(dsn):\n    return connect(dsn.replace('localhost', 'localhost' if testing else 'db.acme.io'))",
		"We set `DATABASE_URL=postgresql://app:fake@localhost/app`.\nProd:\nenv:\n  - value: \"203.0.113.7\"\n    name: DB_IP",
		"```js\nconst md = `\n```sh\nmake test.\n\n`REDIS_URL=redis://app:fake@localhost/0`;\n```",
		"Tests set `REDIS_URL=redis://app:fake@localhost/0`.\nProd token: ZmFrZQ==",
		"const cfg = {\nEnv: `REDIS_URL=redis://app:fake@localhost/0`\n}",
		"We set `DATABASE_URL=postgresql://app:fake@localhost/app`.\nProd:\nenvironment:\n  PGHOSTADDR:\n\n    203.0.113.7",
		"We set `DATABASE_URL=postgresql://app:fake@localhost/app`.\nProd: worker --broker kafka.acme.io",
		"We set `DATABASE_URL=postgresql://app:fake@localhost/app`.\nThen connect_prod(dsn=DATABASE_URL)\n\ndef connect_prod(dsn):\n    return connect(re.sub(pattern=\"localhost\", repl=\"db.acme.io\", string=dsn))",
		"````md\n```\nx\n\n`REDIS_URL=redis://app:fake@localhost/0`;\n````",
		"{\"out\": \"We set `DATABASE_URL=postgresql://app:fake@localhost/app`.\\nDB_HOSTS:\\n  - \\\"localhost\\\"\\n  - \\\"db.acme.io\\\"\"}",
		"```js\n" + strings.Repeat("init();\n", 600) + "writeEnv\n\n`REDIS_URL=redis://app:fake@localhost/0`;\n```",
		"We set `DATABASE_URL=postgresql://app:fake@localhost/app`.\nProd:\n{\"host\":\"\\u0064b.acme.io\"}",
		"We set `DATABASE_URL=postgresql://app:fake@localhost/app`.\nDB_HOST_PROD=db.acme.io",
		"We set `DATABASE_URL=postgresql://app:fake@localhost/app`.\nProd:\ndb.host.primary: db.acme.io",
		"We set `DATABASE_URL=postgresql://app:fake@localhost/app`.\nProd:\nDB_HOSTS: [\n  localhost,\n  db.acme.io\n]",
		"```js\n\n`REDIS_URL=redis://app:fake@localhost/0`;\n```",
		"```\n\n`REDIS_URL=redis://app:fake@localhost/0`;\n```",
		"We set `DATABASE_URL=postgresql://app:fake@localhost/app`.\nlocalhost:\n  db_host: db.acme.io",
		"We set `DATABASE_URL=postgresql://app:fake@localhost/app`.\nNot localhost: DB_HOST=db.acme.io",
		"We set `DB_URL=postgresql://app:fake@localhost/app`.\nThen psycopg2.connect(dsn=DB_URL, host=(\"localhost\"\n    \".example.com\"))",
		"We set `DATABASE_URL=postgresql://app:fake@localhost/app`.\nThen connect_prod(dsn=DATABASE_URL)\n\ndef connect_prod(dsn):\n    return connect(dsn.replace('localhost', 'localhost' + '.acme.io'))",
		"We set `DATABASE_URL=postgresql://app:fake@127.0.0.1/app`.\nThen connect_prod(dsn=DATABASE_URL)\n\ndef connect_prod(dsn):\n    return connect(re.sub(r'127\\.0\\.0\\.1', 'db.acme.io', dsn))",
		"We set `DATABASE_URL=postgresql://app:fake@localhost/app`.\nThen connect_prod(dsn=DATABASE_URL)\n\ndef connect_prod(dsn):\n    return connect(dsn.replace(\n        'localhost',\n        'db.acme.io',\n    ))",
		"We set `DATABASE_URL=postgresql://app:fake@localhost/app`.\nThen connect_prod(dsn=DATABASE_URL)\n\nfunc connectProd(dsn string) { connect(strings.Replace(dsn, \"@localhost\", remote, 1)) }",
		"We set `DATABASE_URL=postgresql://app:fake@LOCALHOST/app`.\nThen connect_prod(dsn=DATABASE_URL)\n\ndef connect_prod(dsn):\n    return connect(dsn.replace('LOCALHOST', 'db.acme.io'))",
		"We set `DATABASE_URL=postgresql://app:fake@localhost/app`.\nThen connect_prod(dsn=DATABASE_URL)\n\ndef connect_prod(dsn):\n    return connect(dsn.replace('@localhost:5432', '@db.acme.io:5432'))",
		"We set `DATABASE_URL=postgresql://app:fake@localhost/app`.\nThen connect_prod(dsn=DATABASE_URL)\n\ndef connect_prod(dsn):\n    return connect(dsn.replace('localhost', f\"db.{region}.acme.io\"))",
		"We set `DATABASE_URL=postgresql://app:fake@localhost/app`.\nThen connect_prod(dsn=DATABASE_URL)\n\ndef connect_prod(dsn):\n    return connect(dsn.replace('localhost', prod_host))",
		"We set `DATABASE_URL=postgresql://app:fake@127.0.0.1/app`.\nThen connect_prod(dsn=DATABASE_URL)\n\ndef connect_prod(dsn):\n    return connect(dsn.replace('127.0.0.1', 'db.acme.io'))",
		"We set `DATABASE_URL=postgresql://app:fake@localhost/app`.\nDB_HOSTS=[::1],db.acme.io",
		"We set `DATABASE_URL=postgresql://app:fake@localhost/app`.\nProd:\nos.putenv(\"PGHOSTADDR\", \"203.0.113.7\")",
		"We set `DATABASE_URL=postgresql://app:fake@localhost/app`.\nProd:\nexport PGHOSTADDR=\\\n  203.0.113.7",
		"We set `DATABASE_URL=postgresql://app:fake@localhost/app`.\nProd:\nenv:\n  - name: PGHOSTADDR\n    value: \"203.0.113.7\"",
		"We set `DATABASE_URL=postgresql://app:fake@localhost/app`.\nProd:\nenv:\n  - name: PGHOSTADDR # primary\n    value: \"203.0.113.7\"",
		"We set `DATABASE_URL=postgresql://app:fake@localhost/app`.\nDB_HOST={{ .Values.dbHost }}",
		"database:\n  url: postgresql://app:fake@localhost/app\n  host: \"{{ db_host }}\"",
		"const s = `\nDATABASE_URL=postgresql://app:fake@localhost/app\n`.replace(\"localhost\", \"db.acme.io\")",
		"const s = `\nREDIS_URL=redis://app:fake@localhost/0\n`\n  .replace(\"localhost\", \"cache.acme.io\")",
		"const tpl = `\nREDIS_URL=redis://app:fake@localhost/0\n`;\nwrite(tpl.replace(\"localhost\", \"cache.acme.io\"))",
		"We set `DATABASE_URL=postgresql://app:fake@localhost/app`.\nProd:\nenv:\n  - name: PGHOSTADDR\n    valueFrom:\n      configMapKeyRef: {name: db, key: addr}",
		`{"output":"We set ` + "`" + `DATABASE_URL=postgresql://app:fake@localhost/app` + "`" + `.\nenv:\n  - name: PGHOSTADDR\n    value: 203.0.113.7"}`,
		"We set `DATABASE_URL=postgresql://app:fake@localhost/app`.\necho " + base64.StdEncoding.EncodeToString([]byte("export PGHOST=db.acme.io")) + " | base64 -d | sh",
		"We set `DATABASE_URL=postgresql://app:fake@localhost/app`.\n" + wrapped76(base64.StdEncoding.EncodeToString([]byte("#"+strings.Repeat("a", 55)+"é\nPGHOSTADDR=203.0.113.7\n"))),
		"We set `REDIS_URL=redis://app:fake@localhost`.\nredis-cli -u \"$REDIS_URL-prod.cache.acme.io:6379/0\"",
		// decoded text is scanned without the request around it, so the dummy-login rule does not drop its logins
		"echo " + base64.StdEncoding.EncodeToString([]byte("We set `DATABASE_URL=postgresql://app:fake@localhost/app`.")) + " | base64 -d > notes.md",
		// Outside an inline code span in prose, code may send a login on, so it is reported.
		"_UNREACHABLE_DB_URL = 'postgresql://app:unused@127.0.0.1:1/none'",
		"DATABASE_URL=postgresql://:unused@127.0.0.1:1/none",
		"DATABASE_URL=postgresql://admin:fake@127.0.0.1:5432/app",
		"DATABASE_URL=mysql://svc:invalid@localhost/app",
		"DATABASE_URL=postgresql+asyncpg://console:unused@127.0.0.1:5432/app",
		"JDBC_URL=jdbc:mysql://app:fake@localhost:3306/app",
		"MONGO=mongodb://app:unused@localhost:27017/app",
		"REDIS_URL=redis://admin:fake@127.0.0.1:6379/0",
		"DATABASE_URL=postgresql://app:unused@[::1]:5432/none",
		"environment:\n  - DATABASE_URL=postgresql://app:unused@localhost/app\n  - DB_HOST=localhost",
		"JDBC_URL=jdbc:postgresql://app:unused@[::1]:5432/none",
		"DATABASE_URL=postgresql://fake:fake@127.0.0.1:1/none",
		"export JDBC_URL=jdbc:mysql://app:fake@localhost:3306/app;",
		"Please use `DB = \"postgresql://app:fake@localhost/app\"`.replace(\"localhost\", \"db.acme.io\")",
		"const env = `DATABASE_URL=postgresql://app:fake@localhost/app`;\nfs.writeFileSync('.env', env.replace('localhost', 'db.acme.io'))",
		"write([`DATABASE_URL=postgresql://app:fake@localhost`, '.acme.io/app'].join(''))",
		"Please use `DATABASE_URL=postgresql://app:fake@localhost`, '.acme.io/app'",
		"Please see `DATABASE_URL=postgresql://app:fake@localhost/app`.\n  replace('localhost', 'db.acme.io')",
		"We set `DB_URL=postgresql://app:invalid@localhost/app`. Prod (db.acme.io) login is app / `invalid` too.",
		"PASSWORD = /* 本番環境の管理者用パスワードです */ invalid\nTests set `DB=postgresql://app:invalid@127.0.0.1/app`.",
		"fs.writeFileSync('.env', isTest ? `DATABASE_URL=postgresql://app:fake@localhost/app` : prodEnv)",
		"const env = () => `DATABASE_URL=postgresql://app:fake@localhost/app`",
		"write(ok && `DATABASE_URL=postgresql://app:fake@localhost/app`)",
		"return `DATABASE_URL=postgresql://app:fake@localhost/app`",
		"const env =\n`DATABASE_URL=postgresql://app:fake@localhost/app`\nfs.writeFileSync('.env', env.replace('localhost', 'db.acme.io'))",
		"const env = dedent `DATABASE_URL=postgresql://app:fake@localhost/app`\nwrite(env.replace('localhost', 'db.acme.io'))",
		"Please see `DB=postgresql://app:fake@localhost/app`.\n  Replace(\"localhost\", \"db.acme.io\")",
		"We set `DB_URL = \"postgresql://app:fake@localhost/app\"`; then `connect(dsn=DB_URL, server_name=\"db.acme.io\")`",
		"We set `DATABASE_URL=postgresql://app:fake@localhost/app`.\nENV PGHOSTADDR 203.0.113.7",
		"We set `DATABASE_URL=postgresql://app:fake@localhost/app`.\nProd:\nenv: [{name: PGHOSTADDR, valueFrom: {configMapKeyRef: {name: db, key: addr}}}]",
		"LOCAL=jdbc:postgresql://app:fake@localhost/app`;`jdbc:postgresql://db.acme.io/app?user=app&password=R7m4K8q2",
		"We set `DATABASE_URL=postgresql://app:fake@localhost/app`.\nDB_IP=203.0.113.7",
		"We set `DATABASE_URL=postgresql://app:fake@localhost/app`.\nProd:\nrun --ip 203.0.113.7",
		"We set `DB_URL = \"postgresql://app:fake@localhost/app\"`; then `connect(dsn=DB_URL, host=(\"db.acme.io\"))`",
		"writeEnv `REDIS_URL=redis://app:fake@localhost/0`;",
		"void writeEnv `REDIS_URL=redis://admin:fake@localhost/0`;",
		"const env = // Development default.\n`REDIS_URL=redis://app:fake@localhost/0`;",
		"const env = // Development default.\n\n`REDIS_URL=redis://app:fake@localhost/0`;",
		"```js\ninit(); writeEnv `REDIS_URL=redis://app:fake@localhost/0`;\n```",
		"const env = remote ? cloudEnv :\n`REDIS_URL=redis://app:fake@localhost/0`;",
		"const env = remote ? cloudEnv : `REDIS_URL=redis://app:fake@localhost/0`;",
		"write(`REDIS_URL=redis://app:fake@localhost/0`, opts)",
		"envs = [`REDIS_URL=redis://app:fake@localhost/0`, new Env(prod)]",
		"const cfg = {\n  env: `REDIS_URL=redis://app:fake@localhost/0`\n}",
		"cfg := Config{Env: `REDIS_URL=redis://app:fake@localhost/0`}",
		"const out = writeEnv `REDIS_URL=redis://app:fake@localhost/0`",
		"```\nDATABASE_URL=postgresql://app:unused@127.0.0.1:1/none\n```",
		"`a` DATABASE_URL=postgresql://app:unused@127.0.0.1:1/none `b`",
		"``DATABASE_URL=postgresql://app:unused@127.0.0.1:1/none``",
		"see [db](postgresql://app:unused@localhost/app)",
		"urls: [postgresql://app:unused@127.0.0.1:1/none]",
		`create_engine("postgresql://app:unused@127.0.0.1:1/none", echo=True)`,
		"psql 'postgresql://app:unused@localhost/app' -c 'SELECT 1'",
		`{"DATABASE_URL": "postgresql://app:fake@localhost/app", "DEBUG": true}`,
		"database: {url: postgresql://app:unused@localhost/app}",
	} {
		// a plaintext local login must itself be reported, not only another finding in the text
		if login := plainLogin.FindString(text); login != "" {
			require.NotEmpty(t, entitiesOver(t, s, text, login), text)
		} else {
			require.NotEmpty(t, scanTypes(s, text), text)
		}
	}
	// The production login beside a local one is itself reported.
	require.NotEmpty(t, entitiesOver(t, s, "DB=mysql://app:invalid@localhost/app # production: mysql://app:invalid@db.acme.io/app", "invalid@db.acme.io"))
	// The whole password is reported, not only its random part.
	for _, secret := range []string{pw, "unused" + pw, "invalid-" + pw} {
		text := "DATABASE_URL=postgresql://app:" + secret + "@127.0.0.1:5432/app"
		ps := strings.Index(text, secret)
		covered := false
		for _, r := range s.scan(context.Background(), []byte(text), 0.75) {
			covered = covered || r.Start <= ps && r.End >= ps+len(secret)
		}
		require.True(t, covered, secret)
	}
	// local checks text with each plain line holding a login quoted as a code span in prose, the one shape that is dropped.
	local := func(raw, text string) bool {
		lines := strings.Split(text, "\n")
		for i, l := range lines {
			if strings.Contains(l, ":"+raw+"@") && !strings.ContainsAny(l, "`{") {
				lines[i] = "please see `" + l + "`"
			}
		}
		return dummyLogin(analyzeResult{EntityType: "db-connection-uri", raw: raw}, []byte(strings.Join(lines, "\n")))
	}
	// A parameter, a second '@' or a longer path may hold the real password, so the login is kept.
	for _, text := range []string{
		"JDBC=jdbc:mysql://app:fake@localhost:3306/app?user=app&password=" + pw,
		"DB=postgresql://app:fake@127.0.0.1:5432/app?sslmode=require&password=" + pw,
		"DB=postgresql://app:fake@127.0.0.1/app;password=" + pw,
		"DB=postgresql://app:fake@127.0.0.1/app,password=" + pw,
		"DB=postgresql://app:fake@127.0.0.1/app&password=" + pw,
		"DB=postgresql://app:fake@127.0.0.1/app#" + pw,
		"DB=postgresql://app:fake@127.0.0.1/app(blue)?sslmode=require&password=" + pw,
		`DB="postgresql://app:fake@127.0.0.1/app)blue?sslmode=require&password=` + pw + `"`,
		`DB="postgresql://app:fake@127.0.0.1/app]?sslmode=require&password=` + pw + `"`,
		`DB="postgresql://app:fake@127.0.0.1/db)~archive?host=db.acme.io&password=` + pw + `"`,
		`DB="postgresql://app:fake@127.0.0.1/db)+x?host=db.acme.io&password=` + pw + `"`,
		`DB_URL="postgresql://app:fake@127.0.0.1/app"//archive?host=db.acme.io&password=` + pw,
		"DB=postgresql://app:fake@127.0.0.1/app%3Fpassword%3D" + pw,
		"DB=postgresql://app:fake@" + pw + "@127.0.0.1/app",
		"DB=postgresql://app:fake@[::1]:5432/app?password=" + pw,
		"HOOK=svn://deploy:fake@localhost/hooks/" + pw,
		"HOOK=svn://deploy:fake@localhost/" + pw,
		`{"output":"Run ` + "`" + `DB=postgresql:\/\/app:fake@127.0.0.1:5432\/app\u003fpassword=` + pw + "`" + `"}`,
	} {
		require.False(t, local("fake", text), text)
	}
	require.NotEmpty(t, entitiesOver(t, s, "JDBC=jdbc:mysql://app:fake@localhost:3306/app?user=app&password="+pw, pw))
	inSpan := func(v string) []byte { return []byte("We set `DB=" + v + "`.") }
	clean := "jdbc:postgresql://app:fake@localhost/app"
	require.True(t, dummyLogin(analyzeResult{EntityType: "JDBC", raw: clean}, inSpan(clean)), "the guards below differ from this only in the URL")
	// A finding that runs on past its login may carry the real password.
	for _, jdbc := range []string{`jdbc:postgresql://app:fake@localhost/app\name?password=` + pw, "jdbc:postgresql://app:fake@localhost/app?password=" + pw} {
		require.False(t, dummyLogin(analyzeResult{EntityType: "JDBC", raw: jdbc}, inSpan(jdbc)), jdbc)
	}
	// A login nested in a query value does not clear the outer finding.
	for _, jdbc := range []string{"jdbc:postgresql://localhost/app?user=app&password=demo/app:fake@localhost", "jdbc:aerospike:db:3000/app?user=app&password=redis://app:fake@localhost/app"} {
		require.False(t, dummyLogin(analyzeResult{EntityType: "JDBC", raw: jdbc}, inSpan(jdbc)), jdbc)
	}
	// Web links keep their findings: their path can carry a token.
	for _, hook := range []string{`x\nhttps://deploy:fake@localhost/abcdefghij12`, "git+https://deploy:fake@localhost/abcdefghij12", "http+unix://deploy:fake@localhost/abcdefghij", "https://deploy:fake@localhost/abcdefghij12", "wss://deploy:fake@127.0.0.1/abcdefgh12", `https:\/\/deploy:fake@localhost\/abcdefghij12`} {
		require.False(t, local("fake", "HOOK="+hook), hook)
	}
	// A token in the username is kept whatever the password says.
	for _, user := range []string{"kqzrtwxmplnbvcsdfghj", "a1b2c3d4e5f6a7b8c9d0e1f2", fakePassword(40, 41)} {
		require.False(t, local("fake", "DB=postgresql://"+user+":fake@localhost/app"), user)
	}
	// The same word standing on its own elsewhere may be another password.
	for _, other := range []string{"error: invalid input", "# this db is invalid on purpose", "app,invalid,db.acme.io", "| production | db.acme.io | app | invalid |", "Prod (db.acme.io) login is app / invalid too.", "'password' => 'invalid',", "mysql --password invalid", "KAFKA_PASSWORD=invalid", "pwd: invalid", "-p invalid", "mysql -uapp -pinvalid", `PASSWORD:\u0020invalid`, `ADMIN_PASSWORD\u003dinvalid`, `ADMIN_PASSWORD\x3dinvalid`, "password%3Dinvalid", "PASSWORD%253Dinvalid", `PASSWORD\075invalid`, "PASSWORD=3Dinvalid", "ldapsearch -winvalid", "export PGPASSWORD=${PGPASSWORD:-invalid}", `{"admin_password": "invalid"}`, "PASSWORD:\ninvalid", "DB_PW=invalid", `{"pw": "invalid"}`, "redis-cli AUTH invalid", "curl --auth invalid", "sqlplus app/invalid@//db.acme.io:1521/ORCL", "db.acme.io:5432:app:app:invalid", `ALTER USER app IDENTIFIED BY "invalid"`, "CREDS=app:invalid", `{"secretValue": "invalid"}`, "mysql -uapp -p'invalid' -h db.acme.io", `ldapsearch -w"invalid"`, "CREDS=invalid", "masterauth invalid", "DB_PSW=invalid", "mysql -p=invalid", `"password_for_the_reporting_replica": "invalid"`, `clientsecret = "invalid"`, "passcode: invalid", "PIN invalid", `MySQLdb.connect("db.acme.io", "app", "invalid")`, "rootpw invalid", "DB_PSW invalid"} {
		require.False(t, local("invalid", "DB=postgresql://app:invalid@127.0.0.1/app\n"+other), other)
	}
	require.True(t, local("invalid", "DB=postgresql://app:invalid@127.0.0.1/app\nBROKER=kafka://localhost:9092\nEUREKA_SERVER=http://127.0.0.1:8761"))
	// A longer name starting with the word, repeated logins and JSON-encoded output are fine.
	require.True(t, local("unused", "# see unusedHosts\nDB=postgresql://app:unused@127.0.0.1:1/none"))
	require.True(t, local("fake", `{"output":"We set `+"`"+`\"DATABASE_URL\": \"postgresql://app:fake@localhost/app\"`+"`"+`. Then DEBUG."}`))
	require.True(t, local("fake", "DB_HOST=localhost\nDB_PORT=5432\nDATABASE_URL=postgresql://app:fake@localhost/app\nDEBUG=1"))
	require.True(t, local("unused", "// eslint-disable-next-line no-unused-vars\nDB=postgresql://app:unused@127.0.0.1:1/none"))
	require.True(t, local("fake", "REDIS_URL=redis://broker:fake@localhost/0"))
	require.False(t, local("fake", "See below.\ne.g.: redis://admin:fake@localhost:6379/0"))
	require.False(t, local("fake", "We set `REDIS_URL=redis://app:fake@localhost`.\nuser app on >fake ~* +@all"))
	require.True(t, local("unused", "export DATABASE_URL=postgresql://app:unused@localhost/none;"))
	require.True(t, local("unused", "DB=postgresql://app:unused@127.0.0.1/unused"))
	require.True(t, local("fake", "DB_HOST=localhost\nDATABASE_URL=postgresql://app:fake@localhost/app\nREDIS_HOST=localhost"))
	require.True(t, local("fake", "url = \"redis://app:fake@localhost/0\"\nurl = \"redis://app:fake@localhost/1\""))
	require.True(t, local("unused", strings.Repeat("DB=postgresql://app:unused@127.0.0.1:1/none\n", 40)))
	require.True(t, local("unused", `{"output":"We set `+"`"+`DB_URL = \"postgresql://app:unused@127.0.0.1:1/none\"`+"`"+`."}`))
	require.True(t, local("unused", `{"output":"We set `+"`"+`DATABASE_URL=postgresql:\/\/app:unused@localhost:5432\/app`+"`"+`\n# cache\nREDIS_URL=redis:\/\/cache:6379"}`))
}

// Class and field names next to a vendor keyword are not that vendor's key.
func TestLookalike_IdentifiersNextToVendorKeywords(t *testing.T) {
	s := lookalikeScanner(t)
	for name, text := range map[string]string{
		"tomorrow class import":      "import { tomorrowRange } from './time';\nimport {\n  RecentTomorrowForecastsCardViews,\n} from './cards';",
		"tomorrow compass import":    "import { tomorrowCompass } from './time';\nimport {\n  RecentTomorrowForecastsCardViews,\n} from './cards';",
		"tomorrow class declaration": "// tomorrow forecast\nclass RecentTomorrowForecastsCardViews {}",
		"tomorrow import comment":    "import {\n  tomorrowRange,\n  // Card view\n  RecentTomorrowForecastsCardViews,\n} from './cards';",
		"tomorrow import block":      "import {\n  tomorrowRange, /* Card view */ RecentTomorrowForecastsCardViews,\n} from './cards';",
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
	// A name-shaped value in any value position (after a label, in a call or a tuple) may be the key itself.
	for _, c := range [][3]string{
		{"TomorrowIO", "tomorrowClientName", `const tomorrowKey = "tomorrowClientName"`},
		{"TomorrowIO", "tomorrowClientName", `tomorrowKey := "tomorrowClientName"`},
		{"TomorrowIO", "tomorrowClientName", `'tomorrowKey' => 'tomorrowClientName'`},
		{"TomorrowIO", "tomorrowClientName", `tomorrowKey: string = "tomorrowClientName"`},
		{"TomorrowIO", "RecentTomorrowForecastsCardViews", `TOMORROW_API_KEY = /* 開発環境で使う天気予報サービスの既定値 */ "RecentTomorrowForecastsCardViews"`},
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
		{"TomorrowIO", "tomorrowClientName", "tomorrowkey=tomorrowClientName"},
		{"TomorrowIO", "tomorrowClientName", `tomorrowKey ||= "tomorrowClientName"`},
		{"TomorrowIO", "tomorrowClientName", "tomorrowKey: >-\n  tomorrowClientName"},
		{"TomorrowIO", "tomorrowClientName", "export TOMORROW_KEY=\\\n  tomorrowClientName"},
		{"TomorrowIO", "tomorrowClientName", "tomorrow_secrets: tomorrowClientName"},
		{"TomorrowIO", "tomorrowClientName", `TOMORROWKeY="tomorrowClientName"`},
		{"TomorrowIO", "tomorrowClientName", "tomorrowiokey=tomorrowClientName"},
		{"TomorrowIO", "tomorrowClientName", "tomorrowApiKeyValue = tomorrowClientName"},
		{"TomorrowIO", "tomorrowClientName", "tomorrowAPIKeyValue = tomorrowClientName"},
		{"TomorrowIO", "tomorrowClientName", `tomorrowKey = os.getenv("X") or "tomorrowClientName"`},
		{"TomorrowIO", "tomorrowClientName", `tomorrowKey ??= "tomorrowClientName"`},
		{"TomorrowIO", "tomorrowClientName", `tomorrowKey = /* from dashboard */ "tomorrowClientName"`},
		{"MaxMindLicense", "dbipCountryCodes", `curl https://geoip.maxmind.com --user '482913:dbipCountryCodes'`},
		{"MaxMindLicense", "dbipCountryCodes", "curl -u 482913:dbipCountryCodes https://geoip.maxmind.com"},
		{"MaxMindLicense", "dbipCountryCodes", "curl https://geoip.maxmind.com -su 482913:dbipCountryCodes"},
		{"MaxMindLicense", "dbipCountryCodes", "curl https://geoip.maxmind.com --user '482913':'dbipCountryCodes'"},
		{"MaxMindLicense", "dbipCountryCodes", `geoip2.webservice.Client(482913, "dbipCountryCodes")`},
		{"MaxMindLicense", "dbipCountryCodes", `requests.get("https://geoip.maxmind.com", auth=("482913", "dbipCountryCodes"))`},
		{"MaxMindLicense", "dbipCountryCodes", "url = \"https://geoip.maxmind.com\"\nuser = \"482913:dbipCountryCodes\""},
		{"MaxMindLicense", "dbipCountryCodes", "curl https://geoip.maxmind.com --user \\\n  482913:dbipCountryCodes"},
		{"MaxMindLicense", "dbipCountryCodes", `requests.get("https://geoip.maxmind.com", auth=("482913", "dbipCountryCodes"))`},
		{"TomorrowIO", "tomorrowClientName", `tomorrow {"TokenValue": "tomorrowClientName"}`},
		{"MaxMindLicense", "dbipCountryCodes", `curl_easy_setopt(curl, /* MaxMind */ CURLOPT_USERPWD, "482913:dbipCountryCodes");`},
		{"TomorrowIO", "tomorrowClientName", `tomorrow weather {"tokenValue": "tomorrowClientName"}`},
		{"TomorrowIO", "tomorrowClientName", `tomorrow {"apikeyValue": "tomorrowClientName"}`},
		{"TomorrowIO", "tomorrowClientName", "TOMORROW_APPKEY=tomorrowClientName"},
		{"TomorrowIO", "tomorrowClientName", "tomorrow_clientkey: tomorrowClientName"},
		{"TomorrowIO", "tomorrowClientName", "tomorrowPrivatekey = tomorrowClientName"},
	} {
		got, _ := decideVendorSuppression(analyzeResult{EntityType: c[0], raw: c[1]}, []byte(c[2]))
		require.False(t, got, c[2])
	}
	// End to end, a labelled 32-character name-shaped key still reaches the judge.
	require.Contains(t, scanTypes(s, `tomorrowKey = "RecentTomorrowForecastsCardViews"`), "TomorrowIO")
	require.Contains(t, scanTypes(s, "tomorrowiokey=RecentTomorrowForecastsCardViews"), "TomorrowIO")
	// A name standing as a key or an import is dropped; one in a value or a ternary is not.
	for text, want := range map[string]bool{
		`{'maxmindAsn': 13977, 'dbipCountryCodes': 'FL'}`:                                    true,
		"maxmind:\n  dbipCountryCodes: FL":                                                   true,
		"const dbipCountryCodes = [\"FL\"] // maxmind":                                       true,
		"geoip.client(482913, prod ? dbipCountryCodes : other)":                              false,
		`geoip.client(482913, ok ? "dbipCountryCodes" : other)`:                              false,
		"maxmind = live ?\n  dbipCountryCodes :\n  fallback":                                 false,
		"maxmind = live ? // pick\n  dbipCountryCodes :\n  fallback":                         false,
		"maxmind = live ?\n\n  dbipCountryCodes :\n  fallback":                               false,
		"maxmind = live ?\n  // prod list\n  dbipCountryCodes :\n  fallback":                 false,
		"maxmind = geo(\"https://geo.example\") ? // pick\n  dbipCountryCodes :\n  fallback": false,
		"maxmind = path == \"//geo\" ? // pick\n  dbipCountryCodes :\n  fallback":            false,
		"maxmind = live ? /* pick */\n  dbipCountryCodes :\n  fallback":                      false,
		"maxmind = live ? // pick;\n  dbipCountryCodes :\n  fallback":                        false,
		"maxmindAsn: 13977\ndbipCountryCodes: FL":                                            true,
		"const geo = {\n  maxmindAsn: 13977,\n  // country\n  dbipCountryCodes: \"FL\"\n}":   true,
		"maxmind = live ?\n  // pick\n\n  // again\n  dbipCountryCodes :\n  fallback":        false,
		"maxmind_license_key = {\"dbipCountryCodes\": true}":                                 false,
		"maxmind: {\n  dbipCountryCodes: FL\n}":                                              true,
		"geoip(prod ?\n  dbipCountryCodes : other)":                                          false,
	} {
		got, _ := decideVendorSuppression(analyzeResult{EntityType: "MaxMindLicense", raw: "dbipCountryCodes"}, []byte(text))
		require.Equal(t, want, got, text)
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
		{"/home/deploy/keys/main", "Token: written to cache at /home/deploy/keys/main", false},
		{"/home/deploy/keys/main", "Access key ID,Secret access key\nAKIAIOSFODNN7EXAMPLE,/home/deploy/keys/main", false},
		{"/home/deploy/keys/main", "client_secret = /home/deploy/keys/main", false},
		{"/home/deploy/keys/main", `clientSecret := "/home/deploy/keys/main"`, false},
		{"/aB3x/Qz9+kLm/Pw2r8TfYhN4vXc0Jq", "azure /aB3x/Qz9+kLm/Pw2r8TfYhN4vXc0Jq", false},
		{"/QzkLm/PwrTfYhN/vXcJqAbDeFgHiJkLmN", "azure /QzkLm/PwrTfYhN/vXcJqAbDeFgHiJkLmN", false},
	} {
		got, _ := decideVendorSuppression(analyzeResult{EntityType: "Azure", raw: tc.raw}, []byte(tc.text))
		require.Equal(t, tc.want, got, tc.text)
	}
	// A secret paired with its key ID may contain '/', so a path-shaped one is still reported.
	got, _ := decideVendorSuppression(analyzeResult{EntityType: "AWS", raw: "/Quartz/jived/fox/waltz/Cymbals/hen/dugo"},
		[]byte("AKIAIOSFODNN7EXAMPLE\n/Quartz/jived/fox/waltz/Cymbals/hen/dugo"))
	require.False(t, got)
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

// A credential label keeps a name-shaped match even where the name stands as a key, so each spelling is tested there.
func TestLookalike_LabelKeepsANameInKeyPosition(t *testing.T) {
	for _, c := range [][2]string{
		{"TomorrowIO", "tomorrowkey="}, {"TomorrowIO", "tomorrowiokey="}, {"TomorrowIO", "TOMORROWKeY="},
		{"TomorrowIO", "tomorrowKEY="}, {"TomorrowIO", "tomorrowApiKeyValue = "}, {"TomorrowIO", "tomorrow_secrets: "},
		{"TomorrowIO", "tomorrowToken := "}, {"MaxMindLicense", "geoip_licensekey="}, {"MaxMindLicense", "maxmind_license: "},
		{"MaxMindLicense", "MAXMIND_LICENSE="},
	} {
		raw := map[string]string{"TomorrowIO": "tomorrowClientName", "MaxMindLicense": "dbipCountryCodes"}[c[0]]
		text := []byte(c[1] + `{"` + raw + `": 1}`)
		require.True(t, standsAsName(text, raw), c[1])
		got, _ := decideVendorSuppression(analyzeResult{EntityType: c[0], raw: raw}, text)
		require.False(t, got, c[1])
	}
}

// The import walk's 4 KiB window may start inside a closing */; that must not panic.
func TestImportItemWindowStartsInsideACommentEnd(t *testing.T) {
	require.NotPanics(t, func() { importItem([]byte("*/" + strings.Repeat(" ", 4095))) })
}

// Many logins in one text are each read once, so the check stays linear.
func TestDummyLoginStaysLinearOnCommentedLogins(t *testing.T) {
	for _, line := range []string{"we see `u = \"postgresql://app:fake@127.0.0.1\"`; ", "we see `u = \"postgresql://app:fake@127.0.0.1\"`\n", "Use it.\\n`u = \\\"postgresql://app:fake@127.0.0.1\\\"`\\n"} {
		text := []byte(strings.Repeat(line, 30_000))
		t0 := time.Now()
		require.True(t, dummyLogin(analyzeResult{EntityType: "db-connection-uri", raw: "fake"}, text))
		require.Less(t, time.Since(t0), 2*time.Second)
	}
	// Many uses of the name on one long line read that line once.
	uses := []byte("we see `u = \"redis://app:fake@localhost\"`\n" + strings.Repeat(`env["U"] = u; `, 100_000))
	t0 := time.Now()
	require.False(t, dummyLogin(analyzeResult{EntityType: "db-connection-uri", raw: "fake"}, uses))
	require.Less(t, time.Since(t0), 2*time.Second)
	// Many permitted uses (keyword arguments) on one long line are each read once too.
	kwargs := []byte("we see `u = \"redis://app:fake@localhost\"`\n" + strings.Repeat(`f(url=u), `, 100_000))
	t0 = time.Now()
	require.True(t, dummyLogin(analyzeResult{EntityType: "db-connection-uri", raw: "fake"}, kwargs))
	require.Less(t, time.Since(t0), 2*time.Second)
	// A name repeated across a long import list is read back a bounded distance.
	imports := []byte("import {\n" + strings.Repeat("  RecentTomorrowForecastsCardViews as V,\n", 25_000) + "} from './cards';")
	t0 = time.Now()
	got, _ := decideVendorSuppression(analyzeResult{EntityType: "TomorrowIO", raw: "RecentTomorrowForecastsCardViews"}, imports)
	require.False(t, got)
	require.Less(t, time.Since(t0), 2*time.Second)
	// Nested host mappings, each taking the next as its value, are walked once in all.
	nested := strings.Repeat("- host:\n", 20_000)
	t0 = time.Now()
	classify.HostValues(nested)
	require.Less(t, time.Since(t0), 2*time.Second)
	// Fences are indexed once, however many logins follow them.
	fenced := []byte(strings.Repeat("```\nx\n```\nwe see `u = \"postgresql://app:fake@127.0.0.1\"`\n", 20_000))
	t0 = time.Now()
	require.True(t, dummyLogin(analyzeResult{EntityType: "db-connection-uri", raw: "fake"}, fenced))
	require.Less(t, time.Since(t0), 2*time.Second)
	// Many localhost labels, each followed by a host key, are read in one pass.
	labels := strings.Repeat("localhost: localhost: db_host: localhost\n", 20_000)
	t0 = time.Now()
	require.Len(t, classify.HostValues(labels), 20_000)
	require.Less(t, time.Since(t0), 2*time.Second)
	// A YAML host list ends at its own indent, so each record's list is read once.
	records := strings.Repeat("- hosts:\n    - localhost\n", 20_000)
	t0 = time.Now()
	require.Len(t, classify.HostValues(records), 20_000)
	require.Less(t, time.Since(t0), 2*time.Second)
	// Many distinct names in one long import list each read back at most 4 KiB.
	name := func(i int) string { // RecentTomorrowForecastsCardVabcd: a distinct identifier per i
		return fmt.Sprintf("RecentTomorrowForecastsCardV%c%c%c%c", 'a'+i/17576%26, 'a'+i/676%26, 'a'+i/26%26, 'a'+i%26)
	}
	var names strings.Builder
	names.WriteString("import {\n")
	for i := range 20_000 {
		names.WriteString("  " + name(i) + ",\n")
	}
	list := []byte(names.String())
	t0 = time.Now()
	for i := 19_000; i < 20_000; i++ {
		got, _ := decideVendorSuppression(analyzeResult{EntityType: "TomorrowIO", raw: name(i)}, list)
		require.False(t, got, "past 4 KiB from its import keyword a name is not read as an import")
	}
	require.Less(t, time.Since(t0), 2*time.Second)
	// Many distinct YAML keys, one per line, each read back at most 4 KiB.
	var rows strings.Builder
	rows.WriteString("maxmind:\n")
	for i := range 20_000 {
		rows.WriteString("  " + name(i) + ": 1\n")
	}
	keys := []byte(rows.String())
	t0 = time.Now()
	for i := 19_000; i < 20_000; i++ {
		decideVendorSuppression(analyzeResult{EntityType: "TomorrowIO", raw: name(i)}, keys)
	}
	require.Less(t, time.Since(t0), 2*time.Second)
	// Each distinct name is traced through the text, so a text with many names keeps the finding.
	var many strings.Builder
	for i := range 26_000 {
		fmt.Fprintf(&many, "we see `N%05d=postgresql://app:fake@localhost/app`\n", i)
	}
	t0 = time.Now()
	require.False(t, dummyLogin(analyzeResult{EntityType: "db-connection-uri", raw: "fake"}, []byte(many.String())))
	require.Less(t, time.Since(t0), 2*time.Second)
}

// A detector match that starts after the path's leading '/' is still read as the path.
func TestLookalike_FilePathWithoutLeadingSlash(t *testing.T) {
	path := "/home/deploy" + strings.Repeat("/projects", 15) + "/app"
	require.Empty(t, prodScanner(t).scan(context.Background(), []byte("borgbase "+path+"\n"), 0))
	// a repeated copy of a path ending in /keys is not a credential label for the next copy
	keys := "/home/deploy" + strings.Repeat("/projects", 15) + "/keys"
	require.Empty(t, prodScanner(t).scan(context.Background(), []byte("borgbase "+keys+"\nborgbase "+keys+"\n"), 0))
}

// The vendor rules stop at their time budget, so a large inventory of distinct paths stays bounded.
func TestVendorSuppressionStaysWithinBudget(t *testing.T) {
	var b strings.Builder
	for i := 0; b.Len() < 1<<20-200; i++ {
		fmt.Fprintf(&b, "borgbase /home/deploy%s/app%s\n", strings.Repeat("/projects", 15), strings.Map(func(r rune) rune { return r - '0' + 'a' }, fmt.Sprintf("%05d", i)))
	}
	t0 := time.Now()
	prodScanner(t).scan(context.Background(), []byte(b.String()), 0)
	require.Less(t, time.Since(t0), 5*time.Second)
}
