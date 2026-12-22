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
		"the box api key is " + token,
		"sandbox_token = " + token,
		"dropbox secret: " + token,
		"sandbox/traces/" + token + ".json\nlater on: box token " + token,
	} {
		require.NotEmpty(t, entitiesOver(t, s, text, token), text)
	}
}

func TestKeywordUses(t *testing.T) {
	for text, want := range map[string][2]int{
		"sandbox/traces/":  {1, 0},
		"box token ":       {0, 1},
		"BOX_TOKEN=":       {0, 1},
		"boxToken: ":       {0, 1},
		"sandbox and box ": {1, 1},
		"nothing here ":    {0, 0},
	} {
		fragments, whole := keywordUses([]byte(text), []string{"box"})
		require.Equal(t, want, [2]int{fragments, whole}, text)
	}
}
