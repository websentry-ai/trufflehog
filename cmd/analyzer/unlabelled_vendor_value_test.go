package main

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/trufflesecurity/trufflehog/v3/cmd/analyzer/customdetectors"
)

const (
	hex32     = "9c1f04be72d35a68e0b47f19c62da385"
	hex40     = "4fd1b7a09c3e5286d1f0a7b3c49e6825d07fb13a"
	letters34 = "RkTmQzXvBnLpWsYcHdJfGauEoKiRtYpLkM"
	mix32     = "aB3xKp9Qm2Lr7TzWqDvNcEd1Ff5Gg6Hh"
)

// vendorScanner leaves the entropy detector off, as production does, so that it cannot
// stand in for a vendor detector whose finding was dropped.
func vendorScanner(t *testing.T, genericSecrets bool) *scanner {
	t.Helper()
	cfg := defaultScannerConfig()
	cfg.genericSecretsEnabled = genericSecrets
	cfg.entropyProximityEnabled = false
	cfg.vendorMode = suppressionEnforce
	s, err := buildScanner(cfg)
	require.NoError(t, err)
	return s
}

func scanVendors(t *testing.T, doc string) []analyzeResult {
	t.Helper()
	return vendorScanner(t, false).scan(context.Background(), []byte(doc), 0.75)
}

// A vendor's name near a hash, commit or id is not a credential: many detectors ask
// for nothing more than the name and a run of the right length.
func TestVendorNameNearAnIDIsNotReported(t *testing.T) {
	for _, doc := range []string{
		"honeycomb trace " + hex32 + " took 41 ms",
		"virustotal report for sample.dll " + hex32 + hex32,
		"honeycomb dashboard cache_key=" + hex32,
		`{"service":"honeycomb","trace_id":"` + hex32 + `"}`,
		"parseur\n\ncommit " + hex40 + "\nAuthor: Jo",
		"dropbox file id " + mix32,
		"pkg/detectors/mockaroo/mockaroo.go | 4 +-",
		"honeycomb team=" + hex32,
		"zipbooks: jo.doe@acme.io sent the invoice, staging db password: Harbor42Lamp",
		"HONEYCOMB_TOKEN=abc DEPLOY_REF=" + hex32 + " honeycomb",
		"HONEYCOMB_API_KEY=$KEY\nGIT_SHA=" + hex32,
		`{"svc":"honeycomb","token":"***","team":"` + hex32 + `"}`,
		"the honeycomb token expired in trace " + hex32,
		"honeycomb token rotated. Deploy " + hex32 + " is live",
		"honeycomb session_key=" + hex32,
		"honeycomb s3_key=" + hex32,
		"honeycomb trace " + hex32 + "\nAPI_KEY=" + hex32 + "f07a",
		"honeycomb trace " + hex32 + "\nAPI_KEY=f07a" + hex32,
		"INSTAMOJO_CLIENT_ID=" + mix32 + "Jk4Ls8Mn",
		"INSTAMOJO_CLIENT_ID=" + mix32 + "Jk4Ls8Mn\nOTHER_CLIENT_SECRET=" + strings.Repeat(mix32, 4),
		`{"Code": {"S3Bucket": "honeycomb-lambda", "S3Key": "` + hex32 + `.zip"}}`,
		"GET honeycomb /api/keys/" + hex32 + " 200",
		`{"honeycomb": [], "nextPageToken": "` + hex32 + `"}`,
		"honeycomb X-XSRF-TOKEN: " + hex32,
		"honeycomb auth " + hex32,
		`{"service": "honeycomb", "token": "***", "name": "` + hex32 + `"}`,
		"GITHUB_CLIENT_ID=" + hex40[:20] + "\nGITHUB_WEBHOOK_SECRET=" + hex40,
		"honeycomb token.issuer=" + hex32 + " x",
		`CACHE_KEYS["honeycomb"] = "` + hex32 + `"`,
		`api_keys["honeycomb"].id = "` + hex32 + `"`,
		"docker pull https://registry.acme.io/honeycomb/" + hex32 + "@sha256:" + hex32 + hex32,
		"honeycomb trace " + hex32[:22] + ", full id " + hex32,
		"honeycomb cachekey=" + hex32,
		"honeycomb token_hash: " + hex32,
		"secrets/honeycomb/" + hex32,
		"honeycomb primary key " + hex32,
		"honeycomb primary: " + hex32,
		"honeycomb_trace_ids: [none, " + hex32 + "]",
		"- " + hex40 + " rotate circleci token\n- " + strings.Repeat("a1", 20) + " bump node",
		"Cache not found for input keys: linux-virustotal-" + hex32 + hex32,
		"circleci\nSuccessfully tagged auth-service:" + hex40,
		"# honeycomb api keys\nTRACE_ID=" + hex32,
		"fixed the honeycomb auth\nhoneycomb: " + hex32,
		"why is this honeycomb run the key " + hex32,
		"mkdir -p honeycomb/" + hex32,
		"honeycomb dedup key " + hex32,
		"honeycomb idempotency-key: " + hex32,
		"zipbooks: password rotation notes\nCo-authored-by: Jo Doe <jo.doe@acme.io>",
		"MAPBOX_STYLE=streets\nCLOUDFLARE_ZONE_ID=" + hex32 + "\nSESSION_SECRET=" + hex40[:32],
		"honeycomb: hashed_token=" + hex32,
		"honeycomb token_bucket=" + hex32,
		"honeycomb secret_name=" + hex32,
		"honeycomb tests pass " + hex32,
		"honeycomb_token_bucket=" + hex32,
		"honeycomb_auth_tenant=" + hex32,
		"honeycomb_api_key_owner=" + hex32,
		"HONEYCOMB_KEY_ALIAS=" + hex32,
		"honeycomb auth:\n  dataset: " + hex32,
		"honeycomb docker run -u " + hex32,
		hex32 + " honeycomb: rotate auth token (#41)\n" + strings.Repeat("a1", 16) + " bump node (#40)",
		"honeycomb cache miss, key=" + hex32,
		"Cache restored from key: honeycomb-" + hex32,
		"uses: honeycomb/auth@" + hex40[:32],
		"image: ghcr.io/acme/honeycomb-auth:" + hex32,
		"if token:\n    honeycomb = \"" + hex32 + "\"",
		"fastly surrogate-key: " + mix32,
		"MonkeyLearn: " + hex40,
		"auth:\n  enabled: true\nhoneycomb_team: " + hex32,
		"secrets:\n  - db\nlabels:\n  honeycomb: " + hex32,
		"auth:\n  issuer: honeycomb\n  audience: " + hex32,
		"credentials:\n  - vendor: honeycomb\n    created_by: " + hex32,
		"honeycomb: fix token refresh (" + hex32 + ")",
		"[honeycomb] token expired for " + hex32,
		"honeycomb storage_key: " + hex32,
		"# honeycomb\n- restore_cache:\n    key: " + hex32,
		"annotations:\n  app: honeycomb\n  checksum/secret: " + hex32,
		"honeycomb login; mkdir -p " + hex32,
		"GITHUB_CLIENT_ID=" + hex40[:20] + "\nGITHUB_CLIENT_SECRET_HASH=" + hex40,
		"{\"api_keys\": {\n    \"grafana\": \"from-env\"\n  },\n  \"honeycomb\": \"" + hex32 + "\"",
		"bugsnag 0b9f6e1c-5a47-4d3e-9c21-7f8a6b5d4e3f",
		"blazemeter deploy-prod-west-apps-kubernetes12",
		"{\n  \"api_keys\": {\n    \"grafana\": \"from-env\"\n  },\n  \"honeycomb\": \"" + hex32 + "\"",
	} {
		assert.Empty(t, scanVendors(t, doc), doc)
	}
}

// The same values are reported once something names them a credential.
func TestLabelledVendorValueIsReported(t *testing.T) {
	for _, doc := range []string{
		"HONEYCOMB_API_KEY=" + hex32,
		`{"honeycombApiKey": "` + hex32 + `"}`,
		"my honeycomb api key is " + hex32,
		"here is the token to use with honeycomb: " + hex32,
		"honeycomb token\n" + hex32,
		"env:\n- name: HONEYCOMB_KEY\n  value: " + hex32,
		"honeycomb_token1 = '" + hex32 + "'",
		"box_token=" + mix32,
		"Honeycomb API key:\n" + hex32 + " (prod)",
		"honeycomb --api-key \\\n  " + hex32 + " --dataset prod",
		"honeycomb: the key is " + hex32,
		"honeycomb: use my new key " + hex32,
		"hey, for the honeycomb call the api key is " + hex32,
		"HONEYCOMB_KEY: str | None = \"" + hex32 + "\"",
		"pusher.Pusher(\n  app_id='1234567',\n  key='" + hex40[:20] + "',\n  secret='" + hex40[20:] + "',\n)",
		"api_keys: {honeycomb: " + hex32 + "}",
		`{"honeycomb_api_keys": ["env", "vault", "` + hex32 + `"]}`,
		"HONEYCOMB_API_KEY_PRIMARY=" + hex32,
		"HONEYCOMB_API_KEY_BUILD=" + hex32,
		`honeycombAPIKeys := []string{"` + hex32 + `"}`,
		`http.Header{"X-Honeycomb-Team": {"` + hex32 + `"}}`,
		`String[] honeycombApiKeys = {"` + hex32 + `"};`,
		"api_keys:\n  grafana: from-env\n# added in May\n  honeycomb: " + hex32,
		"api_keys:\n  grafana: from-env\n# Production:\n  honeycomb: " + hex32,
		"honeycomb run --key " + hex32,
		"TOMTOM_MAP_KEY=" + hex32,
		"[api_keys.honeycomb]\nproduction = \"" + hex32 + `"`,
		"class Honeycomb {\n    public $token = '" + hex32 + "';",
		"class Honeycomb {\n    public token: string = '" + hex32 + "';",
		"OPENWEATHER_APPID=" + hex32,
		`openweather_params = {"appid": "` + hex32 + `"}`,
		"openweather /weather?q=Oslo&appid=" + hex32,
		"{\n\"api_keys\": {\n\"honeycomb\": \"" + hex32 + `"`,
		`public string HoneycombApiKey { get; set; } = "` + hex32 + `";`,
		`{"api_keys": {"grafana": {"from_env": true}, "honeycomb": "` + hex32 + `"}}`,
		`{"api_keys": {"grafana": {"source": {"env": "X"}}, "honeycomb": "` + hex32 + `"}}`,
		`API_KEYS["honeycomb"] = "` + hex32 + `"`,
		`config.apiKeys.honeycomb = "` + hex32 + `"`,
		"honeycomb.apiKey.prod=" + hex32,
		"honeycomb deploy --prod --auth " + hex32,
		"honeycomb deploy --pass " + hex32,
		"INSTAMOJO_CLIENT_ID_QA=" + mix32 + "Jk4Ls8Mn\nINSTAMOJO_CLIENT_SECRET_QA=" + strings.Repeat(mix32, 4),
		"INSTAMOJO_CLIENT_ID_PROD=" + mix32 + "Jk4Ls8Mn\nINSTAMOJO_CLIENT_SECRET_PROD=" + strings.Repeat(mix32, 4),
		"# freshdesk tickets\ncurl https://" + mix32[:20] + ":X@acme.freshdesk.com/api/v2/tickets",
		"api_keys: {grafana: from-env, honeycomb: " + hex32 + "}",
		"INSTAMOJO_CLIENT_ID=" + mix32 + "Jk4Ls8Mn\nINSTAMOJO_CLIENT_SECRET=" + strings.Repeat(mix32, 4),
		"INSTAMOJO_CLIENT_ID=" + mix32 + "Jk4Ls8Mn\ninstamojo_client_secret=" + strings.Repeat(mix32, 4),
		"curl https://api.box.com -H 'Authorization: Bearer " + mix32 + "'",
		"curl https://api.honeycomb.io/1/auth -H 'X-Honeycomb-Team: " + hex32 + "'",
		"docker login acme.box.com -u ci -p " + mix32,
		"**Honeycomb API key:** `" + hex32 + "`",
		"Honeycomb API key (prod): " + hex32,
		"honeycomb API key → " + hex32,
		"honeycomb key - " + hex32,
		`const honeycombKey = process.env.HONEYCOMB_KEY || "` + hex32 + `"`,
		`OTEL_EXPORTER_OTLP_HEADERS="x-honeycomb-team=` + hex32 + `"`,
		`headers.set("X-Honeycomb-Team", "` + hex32 + `")`,
		"use this honeycomb key " + hex32,
		"HONEYCOMB_API_KEY_US1=" + hex32,
		"HONEYCOMB_APIKEY_BACKUP=" + hex32,
		`HONEYCOMB_API_KEY="${HONEYCOMB_API_KEY:-` + hex32 + `}"`,
		"honeycomb_api_key: str = \"" + hex32 + "\"",
		"HONEYCOMB_SESSION_TOKEN=" + hex32,
		"HONEYCOMB_PROJECT_API_KEY=" + hex32,
		"aws ssm put-parameter --name /prod/HONEYCOMB_API_KEY --type SecureString --value " + hex32,
		`{"name":"HONEYCOMB_API_KEY","type":"PLAINTEXT","value":"` + hex32 + `"}`,
		`<meta-data android:name="com.honeycomb.API_KEY" android:value="` + hex32 + `"/>`,
		"I set the honeycomb api key to " + hex32,
		"honeycomb api keys: " + hex32,
		"variable \"honeycomb_api_key\" {\n  default = \"" + hex32 + "\"\n}",
		"honeycomb_api_keys:\n  - " + hex32,
		"<key>HoneycombApiKey</key>\n<string>" + hex32 + "</string>",
		"| Honeycomb API key | `" + hex32 + "` |",
		"FASTLY_TOKEN_1=" + mix32,
		"HONEYCOMB_API_KEY_2=" + hex32,
		"HONEYCOMB_AUTHKEY=" + hex32,
		"HONEYCOMB_APPKEY=" + hex32,
		"curl https://acme.honeycomb.io/api -u " + hex32 + ":X",
		"FASTLY_API_TOKEN_READONLY=" + mix32,
		"HONEYCOMB_API_KEY_QA=" + hex32,
		"honeycomb\nTOKEN_PROD=" + hex32,
		"api_keys:\n  honeycomb: " + hex32,
		"fastly api key:\n- prod: " + mix32,
		"FASTLY_PASS=" + mix32,
		"HONEYCOMB_WRITEKEY=" + hex32,
		"process.env.HONEYCOMB_API_KEY_PROD = \"" + hex32 + "\"",
		"config.honeycombApiKeyStaging = \"" + hex32 + "\"",
		"honeycomb:\n  token_value: " + hex32,
		"apikey_honeycomb = \"" + hex32 + "\"",
		"api_keys:\n  grafana: from-env\n  honeycomb: " + hex32,
		"honeycomb:\n  project:\n    key: " + hex32,
		"here is the honeycomb api key for our project: " + hex32,
		"honeycomb api token for the build: " + hex32,
		`{"service":"honeycomb","name":"TOKEN","value":"` + hex32 + `"}`,
		"here's the key for honeycomb: " + hex32,
		"the key for honeycomb is " + hex32,
		`{"api_keys":{"grafana":"from-env","honeycomb":"` + hex32 + `"}}`,
		"{\n  \"api_keys\": {\n    \"grafana\": \"from-env\",\n    \"honeycomb\": \"" + hex32 + "\"",
		"API_KEYS = {\n    'grafana': None,\n    'honeycomb': '" + hex32 + "'",
		"[api_keys]\ngrafana = \"from-env\"\nhoneycomb = \"" + hex32 + "\"",
		"api_keys:\n" + strings.Repeat("  grafana: "+hex40+"\n", 6) + "  honeycomb: " + hex32,
		"honeycomb api keys:\nstaging: from-env\nprod: " + hex32,
		"curl https://api.box.com/2.0/users \\\n  -u jo.doe@acme.io:" + mix32,
		"HONEYCOMB_SERVICE_TOKEN=" + hex32,
		"HONEYCOMB_SERVICE_KEY=" + hex32,
		"For the cache service, honeycomb api key: " + hex32,
		`{"cache":{"ttl":60},"honeycomb":{"key":"` + hex32 + `"}}`,
		"honeycomb pw: " + hex32,
		"GITHUB_CLIENT_ID=" + hex40[:20] + "\nGITHUB_CLIENT_SECRET=" + hex40,
		"GITHUB_CLIENT_ID=" + hex40[:20] + "\nGITHUB_CLIENT_SECRET_PROD=" + hex40,
		"PUSHER_APP_ID=1234567\nPUSHER_APP_KEY=" + hex40[:20] + "\nPUSHER_APP_SECRET=" + hex40[20:],
		"cached honeycomb api key: " + hex32,
		"cache API key for honeycomb: " + hex32,
		"api_keys:\n  grafana: " + strings.Repeat("x", 600) + "\n  honeycomb: " + hex32,
		"pusher:\n  app_id: 1234567\n  key: " + hex40[:20] + "\n  secret: " + hex40[20:],
		"HONEYCOMB_PURGE_TOKEN=" + hex32,
		"api_keys:\n  honeycomb:\n    production: " + hex32,
		"api_keys:\n  honeycomb:\n    primary: " + hex32,
		"honeycomb_api_keys: [vault, retired, " + hex32 + "]",
		"Our honeycomb api keys:\n- " + hex40[:32] + " (honeycomb prod)\n- " + hex32 + " (honeycomb staging)",
		"honeycomb_api_keys: # active\n  - " + hex32 + " # prod",
		"curl https://hub-cloud.browserstack.com -u buildrunner:\"" + mix32[:20] + "\"",
		"fastly.purge(key=\"" + mix32 + "\")",
		"## API keys\n\n- Honeycomb: " + hex32,
		"here are the api keys\nhoneycomb: " + hex32,
		"# API keys\nHONEYCOMB=" + hex32,
		"// Honeycomb API key\nconst HONEYCOMB = \"" + hex32 + "\";",
		"var apiKeys = map[string]string{\n\t\"honeycomb\": \"" + hex32 + "\",\n}",
		"'api_keys' => [\n  'honeycomb' => '" + hex32 + "',\n],",
		"API_KEYS = dict(\n    honeycomb=\"" + hex32 + "\",\n)",
		"API key for honeycomb = " + hex32,
		"honeycomb.request(token=\"" + hex32 + "\")",
		"variable \"honeycomb_key\" {\n  type    = string\n  default = \"" + hex32 + "\"\n}",
		"- name: HONEYCOMB_KEY\n  required: true\n  default: " + hex32,
		"the honeycomb api key (" + hex32 + ") works",
		"GITHUB_CLIENT_ID=" + hex40[:20] + "\nSECRET=" + hex40 + "\nGITHUB_CLIENT_SECRET=" + hex40,
		"HONEYCOMB_TENANT_SECRET=" + hex32,
		"api_keys:  # production\n  grafana: from-env\n  honeycomb: " + hex32,
		"# box\ncurl -s -u jo.doe@acme.io:" + mix32 + " https://api.box.com",
		"# box\nrequests.get(url, auth=(EMAIL, \"" + mix32 + "\"))",
		"# box\nauth = HTTPBasicAuth(user, '" + mix32 + "'))",
	} {
		assert.NotEmpty(t, scanVendors(t, doc), doc)
	}
}

// A key whose detector asks for its own format needs no label.
func TestVendorKeyWithItsOwnFormatIsReported(t *testing.T) {
	for _, doc := range []string{
		"nightfall NF-" + mix32,
		"besttime pri_" + hex32,
		"clickup: pk_1234567_9QX4M7K2T8Z5W3R6Y1B0N4V7C2D8F5G3",
		"photoroom sandbox_sk_pr_acme_" + hex40,
		"s.4kQ9xZr7Lm2Vt8Wn3Bp6Yc1D https://vault-acme.hashicorp.cloud:8200",
		"scrapfly scp-live-" + hex32,
		"use mine for the download: hf_" + letters34,
		"acme.fibery.io fibery " + hex32[:8] + "." + hex40[:35],
		"everhour 4fd1-b7a0-9c3e52-86d1f0-a7b3c49e",
		"everhour 4011-7700-903052-861010-17334948",
		"ayrshare WUQE768P-OQPR9EKP-YKE9V9D6-LQDJD7KQ",
		"ayrshare WUQE768P-OQPRXEKP-YKEWVMDG-LQDJD7KQ",
		"mailmodo WUQE768-OQPRXEK-YKEWVMD-LQDJD7K",
		"ubidots BBFF-" + letters34[:30],
		"ngrok " + mix32[:27] + "_" + hex40[:20],
		"ngrok " + mix32[:27] + "_" + hex40[:21],
		"Endpoint=https://acme.azconfig.io;Id=" + mix32[:20] + ";Secret=" + mix32 + letters34[:10] + "=",
		"endorlabs endr+" + letters34[:16] + " endr+" + letters34[16:32],
	} {
		assert.NotEmpty(t, scanVendors(t, doc), doc)
	}
}

// The detector pairs the client id with every value of the right length, in no fixed
// order, and only one of them is its secret.
func TestClientIDIsReportedWithItsSecret(t *testing.T) {
	doc := "GITHUB_CLIENT_ID=" + hex40[:20] + "\nGITHUB_SHA=" + strings.Repeat("a1", 20) + "\nGITHUB_APP_CLIENT_SECRET=" + hex40
	for range 20 {
		require.NotEmpty(t, scanVendors(t, doc))
	}
}

// A repository id is not the client id of the API token beside it.
func TestATokenOfItsOwnIsNoClientSecret(t *testing.T) {
	doc := "GITHUB_REPO_SLUG=" + hex40[:20] + "\nGITHUB_API_TOKEN=" + hex32 + hex32[:8]
	found := scanVendors(t, doc)
	require.Len(t, found, 1)
	require.Equal(t, "Github", found[0].EntityType)
}

// A commit beside an OAuth client's secret is not that client's id.
func TestACommitBesideAClientSecretIsNoClientID(t *testing.T) {
	sha := hex40[:20]
	doc := "GITHUB_HEAD_SHA=" + sha + "\nGITHUB_CLIENT_SECRET=" + hex32 + hex32[:8]
	for _, r := range scanVendors(t, doc) {
		require.NotEqual(t, sha, doc[r.Start:r.End])
	}
	doc = "GITHUB_DEPLOYMENT_REF=" + sha + "\nGITHUB_CLIENT_SECRET=" + hex32 + hex32[:8]
	for _, r := range scanVendors(t, doc) {
		require.NotEqual(t, sha, doc[r.Start:r.End])
	}
	doc = "GITHUB_CLIENT_ID=" + sha + "\nGITHUB_CLIENT_SECRET=" + hex32 + hex32[:8]
	require.NotEmpty(t, scanVendors(t, doc))
}

// About 1 in 25 AWS ids holds no digit.
func TestAWSIDWithNoDigitIsReported(t *testing.T) {
	id := "AKIA" + "QWERTZUIOPASDFGH"
	found := map[string]bool{}
	doc := "AWS_ACCESS_KEY_ID=" + id + "\nAWS_SECRET_ACCESS_KEY=" + testAWSSecret
	for _, r := range scanVendors(t, doc) {
		found[doc[r.Start:r.End]] = true
	}
	require.True(t, found[id], found)
}

// A vendor's name beside another key must not take that key down with it. Detectors
// run in no fixed order, so the scan repeats.
func TestVendorWordMatchDoesNotHideARealKey(t *testing.T) {
	doc := "BROWSERSTACK_USERNAME=jodoe\nAWS_ACCESS_KEY_ID=" + testAWSID + "\nAWS_SECRET_ACCESS_KEY=" + testAWSSecret
	for range 30 {
		found := map[string]bool{}
		for _, r := range scanVendors(t, doc) {
			found[doc[r.Start:r.End]] = true
		}
		require.True(t, found[testAWSID], found)
	}
}

// An unlabelled vendor match on part of a password is dropped, and must not take the
// login that holds the whole password down with it.
func TestUnlabelledMatchDoesNotHideALogin(t *testing.T) {
	doc := "honeycomb\nmysql://app:" + hex32 + ",Qx7rT2@prod-db.acme.io:3306/app"
	found := vendorScanner(t, true).scan(context.Background(), []byte(doc), 0.45)
	require.Len(t, found, 1)
	require.Equal(t, customdetectors.DBConnectionURIName, found[0].EntityType)

	// OneDesk reads the end of a login ("Qx7rT2@prod-db.acme.io") as an email address.
	found = vendorScanner(t, true).scan(context.Background(), []byte("onedesk Wq82xLp4Tz\nmysql://app:"+hex32+",Qx7rT2@prod-db.acme.io:3306/app"), 0.45)
	require.Len(t, found, 1)
	require.Equal(t, customdetectors.DBConnectionURIName, found[0].EntityType)

	// A dummy login does not take a token in the rest of its URL down with it.
	found = scanVendors(t, "mongodb://user:password@localhost/x?token="+testGitHub)
	require.Len(t, found, 1)
	require.Equal(t, "Github", found[0].EntityType)

	// Shadow mode returns what off returns.
	modes := map[suppressionMode][]analyzeResult{}
	for _, mode := range []suppressionMode{suppressionOff, suppressionShadow} {
		s := vendorScanner(t, true)
		s.vendorMode = mode
		modes[mode] = s.scan(context.Background(), []byte(doc), 0.45)
	}
	require.Len(t, modes[suppressionShadow], len(modes[suppressionOff]))
	for i, off := range modes[suppressionOff] {
		shadow := modes[suppressionShadow][i]
		require.Equal(t, []any{off.EntityType, off.Start, off.End, off.Score}, []any{shadow.EntityType, shadow.Start, shadow.End, shadow.Score})
	}
}

// "secret" is a placeholder in a URL, but on a live database host it is a weak password.
func TestWeakDatabasePasswordOnARemoteHostIsReported(t *testing.T) {
	doc := []byte("mysql://app:secret@prod-db.acme.io/app")
	require.NotEmpty(t, vendorScanner(t, true).scan(context.Background(), doc, 0.45))
}

// Dummy database passwords, in the words the false-positive reviews held.
func TestDummyLoginPasswordsAreNotReported(t *testing.T) {
	withGeneric := vendorScanner(t, true)
	for _, pw := range []string{"unused", "not-a-real-password", "not-real", "fake-pw", "insecure-dev", "localdev", "test1234", "none", "app", "app_password", "my-secret-pw", "app123"} {
		for _, host := range []string{"localhost", "127.0.0.1", "[::1]", "[0:0:0:0:0:0:0:1]", "db", "host.docker.internal", "db.example.com"} {
			for _, scheme := range []string{"postgres", "mongodb"} {
				doc := scheme + "://app:" + pw + "@" + host + ":5432/app"
				assert.Empty(t, scanVendors(t, doc), doc)
				require.Empty(t, withGeneric.scan(context.Background(), []byte(doc), 0.45), doc)
			}
		}
	}
}

// A weak password is still a real one on a real server, also when a local login in
// the same text uses it.
func TestWeakPasswordOnARemoteHostIsReported(t *testing.T) {
	for _, doc := range []string{
		"postgres://app:app@prod-db.acme.io:5432/app",
		"postgres://postgres:postgres@prod-db.acme.io:5432/app",
		"postgres://app:test1234@prod-db.acme.io:5432/app",
		"postgres://app:app@prod-db:5432/app",
		"postgres://svc:harbor-mock-lime-42@db.acme.io:5432/app",
		"mysql://app:not-really-Harbor42@prod-db.acme.io:3306/app",
		"mysql://app:blueknot-real42@prod-db.acme.io:3306/app",
		"REDIS_URL=redis://:839104726519@redis:6379/0",
		"postgres://app:test1234@localhost/app?sslmode=disable;postgres://app:test1234@prod-db.acme.io/app",
		"postgres://app:test1234@localhost/app;postgres://app:test1234@prod-db.acme.io/app",
		"postgres://app:test1234@localhost,postgres://app:test1234@prod-db.acme.io/app",
		"postgres://app:test1234@localhost/app?%68ostaddr=10.2.0.7",
		"postgres://app:test1234@localhost/app?application_name=api,worker&hostaddr=10.2.0.7",
		"DATABASE_URLS=postgres://app:test1234@localhost/app?sslmode=disable,postgres://app:test1234@prod-db.acme.io/app",
		"postgres://app:test1234@localhost:5432/app?sslmode=require&hostaddr=10.2.0.7",
		"postgres://app:app@db.corp.local:5432/app",
		"mongodb://app:test1234@[::1]:27017," + strings.Repeat("db.example.com,", 20) + "prod-db.acme.io:27017/app",
		"DATABASE_URLS=postgres://app:test1234@localhost:5432,postgres://app:test1234@prod-db.acme.io:5432",
		`{"api":"http://svc:8080","db":"postgres://app:test1234@prod-db.acme.io/x","local":"postgres://app:test1234@localhost/x"}`,
		"mongodb://app:test1234@localhost:27017,prod-db.acme.io:27017/app",
		`["postgres://app:test1234@localhost/x","postgres://app:test1234@db.acme.io/x"]`,
		"mongodb://app:localdev@prod-db.acme.io:27017/app",
		"postgres://harbor:harbor@localhost/app and ssh://deploy:harbor@git.acme.io/app",
		"postgres://app:Xunused9Kq2Lm@localhost:5432/app",
		"postgres://app:testK7qRvZ2p@localhost:5432/app",
		"mysql://app:none@prod-db.acme.io:3306/app",
		"mysql://app:test1234@127.db.acme.io:3306/app",
		"postgres://admin:admin@prod-db.acme.io:5432/app",
		"jdbc:postgresql://user:pass@prod-db.acme.io:5432/app?password=R7mQ-K9vT2z",
		"mysql://app:R7mQ-mock-K9vT2z@127.0.0.1:3306/app",
		"mysql://app:Qv!mZ~nR-mock-Tx!wB~fD@127.0.0.1:3306/app",
	} {
		assert.NotEmpty(t, scanVendors(t, doc), doc)
	}
}

// Auth0 accepts a hex run of any length from 64 on, so a log can hold values of
// hundreds of lengths. The label check must not read the whole text once for each.
func TestManyValueLengthsStayFast(t *testing.T) {
	var doc strings.Builder
	doc.WriteString("auth0 log\n")
	for n := range 500 {
		doc.WriteString("payload " + strings.Repeat(hex40, 20)[:64+n] + "\n")
	}
	doc.WriteString(strings.Repeat("request took 41 ms\n", 35000))
	findings := make([]analyzeResult, 500)
	for n := range findings {
		findings[n] = analyzeResult{raw: strings.Repeat(hex40, 20)[:64+n], vendorWordOnly: true}
	}
	start := time.Now()
	markLabelled([]byte(doc.String()), findings)
	require.Less(t, time.Since(start), 5*time.Second)
	require.False(t, slices.ContainsFunc(findings, func(f analyzeResult) bool { return f.labelled }))
}
