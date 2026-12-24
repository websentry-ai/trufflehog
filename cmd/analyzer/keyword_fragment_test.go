package main

import (
	"context"
	"encoding/base64"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestVendorKeyword_InsideAnotherWordIsNotReported(t *testing.T) {
	s := prodScanner(t)
	token := fakePassword(32, 11)
	for _, text := range []string{
		"**Trace:** `/loom/sandbox/.run/traces/" + token + ".json`",
		"the toolbox wrote " + token + " to disk",
		"sandbox/.run/traces/" + token + ".json\n" + strings.Repeat("padding line\n", 8) + "see the following trace : " + token,
	} {
		require.Empty(t, entitiesOver(t, s, text, token), text)
	}
}

func TestVendorKeyword_AsAWordOrWithACredentialLabelIsReported(t *testing.T) {
	s := prodScanner(t)
	token := fakePassword(32, 11)
	for _, text := range []string{
		"box_token = " + token,
		"BOX_ACCESS_TOKEN=" + token,
		"boxToken: " + token,
		"boxsdk.Client('" + token + "')",
		"the box api key is " + token,
		"İ box: " + token,
		"日本語のメモ box " + token,
		"sandbox_token = " + token,
		"dropbox secret: " + token,
		"wrote inbox item " + token + " to disk",
		"sandbox/traces/" + token + ".json\nlater on: box token " + token,
		"We use Box for files.\n" + strings.Repeat("padding line\n", 40) + "sandbox/traces/" + token + ".json",
	} {
		require.NotEmpty(t, entitiesOver(t, s, text, token), text)
	}
}

func fragmentOnly(doc, raw string, keywords ...string) bool {
	return (&documentFacts{data: []byte(doc)}).keywordOnlyInsideWords(raw, keywords)
}

func TestVendorKeyword_SelfIdentifyingTokenIsNeverAFragment(t *testing.T) {
	token := "SG." + fakePassword(22, 3) + "." + fakePassword(43, 4)
	require.False(t, fragmentOnly("message.Metadata = "+token, token, "SG.", "sage"))
	require.True(t, fragmentOnly("message metadata plainvalue", "plainvalue", "sage"))
}

func TestVendorKeyword_OnlyADictionaryWordHidesTheKeyword(t *testing.T) {
	token := fakePassword(32, 11)
	for doc, want := range map[string]bool{
		"sandbox/traces/" + token:                            true,
		"Sandbox/traces/" + token:                            true,
		"the toolbox has " + token:                           true,
		strings.Repeat("sandbox/traces/"+token+".json\n", 3): true,
		"MYBOX " + token:                                     false,
		"mybox_prod = \"" + token + "\"":                     false,
		"client = Client(mybox, \"" + token + "\")":          false,
		"corpbox.internal access " + token:                   false,
		"HTTPBox " + token:                                   false,
		"inbox item " + token:                                false,
		"dropbox upload " + token:                            false,
		"sandbox: " + token:                                  false,
		"box " + token:                                       false,
		"sandbox/traces/" + token + " and Box":               false,
		"no keyword near " + token:                           false,
	} {
		require.Equal(t, want, fragmentOnly(doc, token, "box"), doc)
	}
	sheet := "MVE7zmdxouvunYkowLzaudyX7tvMpkqJ3q52C"
	require.False(t, fragmentOnly("sheets := getsmartsheet(\""+sheet+"\")", sheet, "sheet"))
}

func TestVendorKeyword_GluedToAnIdentifierIsNotAFragment(t *testing.T) {
	sid := "AC" + strings.Repeat("0a1b", 8)
	tok := strings.Repeat("9f8e", 8)
	for _, doc := range []string{
		"ACCOUNTSID=" + sid + "\nAUTHTOKEN=" + tok,
		"accountsid: \"" + sid + "\"",
		"accountsid => '" + sid + "'",
		"define('ACCOUNTSID', '" + sid + "');",
		"send-sms --accountsid " + sid + " --authtoken " + tok,
		"| accountsid | " + sid + " |",
		"accountsid\t" + sid,
		"accountsid_prod=" + sid,
		"os.environ[\"ACCOUNTSID\"] = \"" + sid + "\"",
		"setAccountsid(\"" + sid + "\");",
	} {
		require.False(t, fragmentOnly(doc, sid, "sid", "twilio"), doc)
	}
	require.True(t, fragmentOnly("considering "+sid, sid, "sid", "twilio"))
}

func TestVendorKeyword_RepeatedValueIsDecidedOnce(t *testing.T) {
	token := fakePassword(32, 11)
	doc := []byte(strings.Repeat("sandbox/traces/"+token+".json ok ok ok ok ok ok ok ok\n", 10000))
	findings := make([]analyzeResult, 10000)
	for i := range findings {
		findings[i] = analyzeResult{EntityType: "Box", raw: token, keywords: []string{"box"}}
	}
	s := &scanner{vendorMode: suppressionEnforce}
	started := time.Now()
	require.Empty(t, s.applySuppression(context.Background(), findings, doc, nil))
	require.Less(t, time.Since(started), 2*time.Second)
}

func TestApplySuppression_StopsAtTheDeadline(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	findings := []analyzeResult{{EntityType: "Box", raw: "v", keywords: []string{"box"}}}
	s := &scanner{vendorMode: suppressionEnforce}
	require.Len(t, s.applySuppression(ctx, findings, []byte("sandbox/v"), nil), 1)
}

func TestVendorKeyword_SecretLabelIsNeverAFragment(t *testing.T) {
	token := fakePassword(32, 77)
	for _, doc := range []string{
		`{\"sandbox_token\": \"` + token + `\"}`,
		`{\"env\":\"sandbox\",\"access_token\":\"` + token + `\"}`,
		`SANDBOX_TOKEN=\"` + token + `\"`,
		`sandbox_token := "` + token + `"`,
		`sandbox_token: str = "` + token + `"`,
		`sandbox_token = b"` + token + `"`,
		`'sandbox_token' => '` + token + `'`,
		`sandbox_token = os.getenv("X", "` + token + `")`,
		"sandbox_token=${SANDBOX_TOKEN:-" + token + "}",
		"- name: SANDBOX_TOKEN\n  value: " + token,
		"sandbox:\n  token: |\n    " + token,
		"acme-cli --env sandbox --token " + token,
		`curl https://sandbox.acme.io/api -H "Authorization: Token ` + token + `"`,
		"<sandbox><token>" + token + "</token></sandbox>",
		`sandbox.setToken("` + token + `")`,
		"the sandbox token is " + token,
		"sandbox pwd " + token,
		"SANDBOX_PASS=" + token,
		"SANDBOX_AUTH=" + token,
		"sandbox_auth: " + token,
		"SANDBOX_TOKEN1=" + token,
		`sandbox tokenString := "` + token + `"`,
		"sandbox_key1=" + token,
		"SANDBOX_CREDS=" + token,
		"SANDBOX_PSK=" + token,
		"sandbox pass: " + token,
		`{"sandbox": {"auth": "` + token + `"}}`,
		`curl https://sandbox.acme.io -H "X-Auth: ` + token + `"`,
		"paraphrase token1 = '" + token + "'",
		`{\"sandbox\": \"` + token + `\"}`,
		`sandbox = b"` + token + `"`,
		"sandbox: |\n  " + token,
		"sandbox token2 " + token,
		"env,region,api_token\nsandbox,us-east-1," + token,
		"| sandbox | us-east-1 | " + token + " |",
		"sandbox\tus-east-1\t" + token,
		"env;region;value\nsandbox;us-east-1;" + token,
		"# sandbox mirror\ngit clone https://" + token + "@git.acme.io/team/repo.git",
		"curl https://sandbox.acme.io/v1/charges -u " + token + ":",
		"sandbox = <<EOF\n" + token + "\nEOF",
		"sandbox = \"\" +\n  \"" + token + "\"",
		"sandbox: # prod\n  " + token,
		"| sandbox | " + token + " |",
		"sandbox," + token,
		"sandbox\t" + token,
		"sandbox：" + token,
		"{\n  \"sandbox\" : \"" + token + "\"\n}",
		"<sandbox>" + token + "</sandbox>",
		"define('SANDBOX', '" + token + "');",
		`sandbox = os.getenv("SANDBOX", "` + token + `")`,
		`const sandbox = process.env.SANDBOX || "` + token + `";`,
		`sandbox = cond ? "` + token + `" : "x"`,
		"sandbox: !!str " + token,
		`sandbox = ["dev", "` + token + `"]`,
	} {
		require.False(t, fragmentOnly(doc, token, "box"), doc)
	}
}

func TestVendorKeyword_ScanBudgetLeavesLateValuesReported(t *testing.T) {
	facts := &documentFacts{data: []byte("sandbox/traces/value"), scannedBytes: fragmentScanBudgetBytes}
	require.False(t, facts.keywordOnlyInsideWords("value", []string{"box"}))
}

func TestDocumentFacts_HasWholeKeyword(t *testing.T) {
	facts := &documentFacts{data: []byte("the inbox and sandbox are empty, Twilio is not")}
	require.False(t, facts.hasWholeKeyword([]string{"box"}))
	require.True(t, facts.hasWholeKeyword([]string{"box", "twilio"}))
	require.False(t, facts.hasWholeKeyword(nil))
}

func TestVendorKeyword_WholeUseBeyondTheLookbehindIsReported(t *testing.T) {
	s := prodScanner(t)
	text := "Box 連携に使う開発環境の認証情報は次の通りです sandbox " + fakePassword(32, 11)
	require.NotEmpty(t, s.scan(context.Background(), []byte(text), 0.75))
}

func TestVendorKeyword_OuterRequestDecidesForBase64(t *testing.T) {
	s := prodScanner(t)
	token := fakePassword(32, 11)
	encoded := base64.StdEncoding.EncodeToString([]byte("sandbox/" + token + "\n"))
	alone := s.scan(context.Background(), []byte("blob "+encoded), 0.75)
	require.Empty(t, alone)
	for _, text := range []string{
		"box_token_b64: " + encoded,
		"We use Box here.\nblob " + encoded,
	} {
		require.NotEmpty(t, s.scan(context.Background(), []byte(text), 0.75), text)
	}
}

func TestIsInsideDictionaryWord_LongRunIsBounded(t *testing.T) {
	text := []byte(strings.Repeat("a", 1<<20) + "box")
	started := time.Now()
	for range 1000 {
		require.False(t, isInsideDictionaryWord(text, text, len(text)-3, 3))
	}
	require.Less(t, time.Since(started), time.Second)
}

func TestVendorKeyword_GenericFindingOnTheSameValueKeepsIt(t *testing.T) {
	s := prodScanner(t)
	token := fakePassword(32, 11)
	for _, text := range []string{
		"sandbox " + token + " is the token",
		"the sandbox value " + token + " is our signing secret",
		"sandbox " + token + " # api key",
	} {
		require.NotEmpty(t, entitiesOver(t, s, text, token), text)
	}
}

func TestVendorKeyword_AnotherVendorOnTheSameValueKeepsIt(t *testing.T) {
	s := prodScanner(t)
	text := "Our sandbox uses polygon.io with 3a9f8e7d6c5b4a39281706f5e4d3c2b1 for market data"
	for range 20 {
		require.NotEmpty(t, s.scan(context.Background(), []byte(text), 0.75))
	}
}

func TestVendorKeyword_WholeKeywordVendorTakesTheSharedValue(t *testing.T) {
	token := "3a9f8e7d6c5b4a39281706f5e4d3c2b1"
	text := "Our sandbox uses polygon.io with " + token + " for market data"
	at := strings.Index(text, token)
	box := analyzeResult{EntityType: "Box", Start: at, End: at + len(token), raw: token, keywords: []string{"box"}}
	polygon := analyzeResult{EntityType: "Polygon", Start: at, End: at + len(token), raw: token, keywords: []string{"polygon"}}
	for _, findings := range [][]analyzeResult{{box, polygon}, {polygon, box}} {
		kept := (&documentFacts{data: []byte(text)}).withoutOutrankedFragments(findings)
		require.Len(t, kept, 1)
		require.Equal(t, "Polygon", kept[0].EntityType)
	}
}

func TestVendorKeyword_LabelAfterTheValueKeepsIt(t *testing.T) {
	token := fakePassword(32, 11)
	for text, fragment := range map[string]bool{
		"sandbox " + token + " is the token":                    false,
		"the sandbox value " + token + " is our signing secret": false,
		"sandbox `" + token + "` was the old api key":           false,
		"sandbox/traces/" + token + " is the trace file":        true,
		"sandbox/traces/" + token + ".json has the token count": true,
	} {
		facts := &documentFacts{data: []byte(text)}
		require.Equal(t, fragment, facts.keywordOnlyInsideWords(token, []string{"box"}), text)
	}
}

func TestSecretLabel_OrdinaryWordsAreNotLabels(t *testing.T) {
	for _, before := range []string{"/sandbox/.run/paths/", "the sandbox keyboard ", "sandbox author ", "sandbox monkeys ", "sandbox/patches/"} {
		require.False(t, hasSecretLabel([]byte(before)), before)
	}
	for _, before := range []string{"sandbox apiKey ", "tokenString ", "X-Auth ", "sandbox_key1 ", "the token "} {
		require.True(t, hasSecretLabel([]byte(before)), before)
	}
}

func TestIsAssigned_ListItemsAndHeadingRulesAreNotAssignments(t *testing.T) {
	for _, before := range []string{"for f in ['a1b2c3.json','", "===== ", "open('x.json'), '"} {
		require.False(t, isAssigned([]byte(before)), before)
	}
	for _, before := range []string{"define('SANDBOX', '", "x == \"", "key = "} {
		require.True(t, isAssigned([]byte(before)), before)
	}
}
