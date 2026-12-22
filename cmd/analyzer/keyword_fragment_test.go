package main

import (
	"context"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestVendorKeyword_InsideAnotherWordIsNotReported(t *testing.T) {
	s := prodScanner(t)
	token := fakePassword(32, 11)
	for _, text := range []string{
		"**Trace:** `/loom/sandbox/.run/traces/" + token + ".json`",
		"wrote inbox item " + token + " to disk",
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
		"sandbox/traces/" + token + ".json\nlater on: box token " + token,
		"We use Box for files.\n" + strings.Repeat("padding line\n", 40) + "sandbox/traces/" + token + ".json",
	} {
		require.NotEmpty(t, entitiesOver(t, s, text, token), text)
	}
}

func TestVendorKeyword_SelfIdentifyingTokenIsNeverAFragment(t *testing.T) {
	token := "SG." + fakePassword(22, 3) + "." + fakePassword(43, 4)
	doc := []byte("msg.Metadata = " + token)
	require.False(t, keywordOnlyInsideWords(doc, token, []string{"SG."}))
	require.True(t, keywordOnlyInsideWords([]byte("msg.Metadata = plainvalue"), "plainvalue", []string{"SG."}))
}

func TestKeywordUses(t *testing.T) {
	for text, want := range map[string][2]int{
		"sandbox/traces/":        {1, 0},
		"box token ":             {0, 1},
		"BOX_TOKEN=":             {0, 1},
		"boxToken: ":             {0, 1},
		"myBoxToken: ":           {0, 1},
		"boxsdk.Client(":         {0, 1},
		"sandbox and box ":       {1, 1},
		"İİİİ box ":              {0, 1},
		"\xe6\x97\xa5本 sandbox ": {1, 0},
		"nothing here ":          {0, 0},
	} {
		fragments, whole := keywordUses([]byte(text), []string{"box"})
		require.Equal(t, want, [2]int{fragments, whole}, text)
	}
	fragments, whole := keywordUses([]byte("client = algoliasearch("), []string{"algolia"})
	require.Equal(t, [2]int{0, 1}, [2]int{fragments, whole})
}

func TestVendorKeyword_EndingTheOwningKeyIsNotAFragment(t *testing.T) {
	sid := "AC" + strings.Repeat("0a1b", 8)
	for _, doc := range []string{
		"ACCOUNTSID=" + sid + "\nAUTHTOKEN=" + strings.Repeat("9f8e", 8),
		"accountsid: \"" + sid + "\"",
		"accountsid => '" + sid + "'",
	} {
		require.False(t, keywordOnlyInsideWords([]byte(doc), sid, []string{"sid", "twilio"}), doc)
	}
	require.True(t, keywordOnlyInsideWords([]byte("considering "+sid), sid, []string{"sid", "twilio"}))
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
