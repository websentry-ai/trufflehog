package main

import (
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
