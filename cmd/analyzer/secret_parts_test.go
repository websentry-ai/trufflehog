package main

import (
	"context"
	"strings"
	"testing"
)

const (
	fakeAWSKeyID     = "AKIA" + "WB3WKH5DNSIPZZ5F"
	fakeAWSSecretKey = "2O76UMFxFkM/R5Kjp1vRt+1fjORS/6ilI8ihN5KX"
)

func flaggedValues(text string) map[string]string {
	flagged := map[string]string{}
	for _, r := range newScanner().scan(context.Background(), []byte(text), 0.75) {
		flagged[string([]rune(text)[r.Start:r.End])] = r.EntityType
	}
	return flagged
}

func TestAWSSecretFlaggedWithKeyIDAndNoLabel(t *testing.T) {
	flagged := flaggedValues("Are these formatted right? " + fakeAWSKeyID + "\n" + fakeAWSSecretKey)
	if flagged[fakeAWSKeyID] != "AWS" {
		t.Errorf("key id not flagged as AWS: %v", flagged)
	}
	if flagged[fakeAWSSecretKey] != "AWS" {
		t.Errorf("secret key not flagged as AWS: %v", flagged)
	}
}

func TestAWSSecretFlaggedWithLabels(t *testing.T) {
	text := "[default]\naws_access_key_id = " + fakeAWSKeyID + "\naws_secret_access_key = " + fakeAWSSecretKey + "\n"
	flagged := flaggedValues(text)
	if flagged[fakeAWSKeyID] != "AWS" || flagged[fakeAWSSecretKey] != "AWS" {
		t.Errorf("labelled pair not fully flagged: %v", flagged)
	}
}

func TestAWSSecretAloneNotFlagged(t *testing.T) {
	if flagged := flaggedValues("Is this right? " + fakeAWSSecretKey); len(flagged) != 0 {
		t.Errorf("secret without a key id must not be flagged: %v", flagged)
	}
}

func TestAWSDocsExamplePairNotFlagged(t *testing.T) {
	text := "AKIAIOSFODNN7EXAMPLE\nwJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
	if flagged := flaggedValues(text); len(flagged) != 0 {
		t.Errorf("docs example pair must stay suppressed: %v", flagged)
	}
}

const (
	fakeSessionKeyID = "ASIA" + "02PDCLSX7IFXI2V7"
	fakeSessionToken = "575yx8xm5MslfY5ubiheyEd7P4zDL/ak6J0kGODKYXdzdinZnLXicaBAg8WY1jzIRlNQb0prFmbh7+wy5yq1XoY1BaIMcAxYmfsB4HbQLXjjlAFbVV6q9rXxtNDFyuzX9k1gnneGEYG1+LwiqD9jJBAciI"
)

func TestAWSSessionKeyCredentialsAllFlagged(t *testing.T) {
	flagged := flaggedValues(fakeSessionKeyID + "\n" + fakeAWSSecretKey + "\n" + fakeSessionToken)
	for _, value := range []string{fakeSessionKeyID, fakeAWSSecretKey, fakeSessionToken} {
		if flagged[value] != "AWSSessionKey" {
			t.Errorf("%d-char value not flagged as AWSSessionKey: %v", len(value), flagged)
		}
	}
}

func TestAWSURLEncodedSecretFlagged(t *testing.T) {
	for _, encoded := range []string{"%2F", "%2f"} {
		secret := strings.NewReplacer("/", encoded, "+", "%2B").Replace(fakeAWSSecretKey)
		flagged := flaggedValues("key " + fakeAWSKeyID + " secret " + secret)
		if flagged[secret] != "AWS" {
			t.Errorf("url-encoded secret with %s not flagged: %v", encoded, flagged)
		}
	}
}

func TestAWSSecretBeforeKeyIDFlagged(t *testing.T) {
	flagged := flaggedValues("secret " + fakeAWSSecretKey + "\nkey " + fakeAWSKeyID)
	if flagged[fakeAWSKeyID] != "AWS" || flagged[fakeAWSSecretKey] != "AWS" {
		t.Errorf("secret before key id not fully flagged: %v", flagged)
	}
}

func TestAWSSessionCredentialsBeforeKeyIDFlagged(t *testing.T) {
	flagged := flaggedValues(fakeSessionToken + "\n" + fakeAWSSecretKey + "\n" + fakeSessionKeyID)
	for _, value := range []string{fakeSessionKeyID, fakeAWSSecretKey, fakeSessionToken} {
		if flagged[value] != "AWSSessionKey" {
			t.Errorf("%d-char value before key id not flagged: %v", len(value), flagged)
		}
	}
}

func TestAWSSecretSpanUsesRuneOffsets(t *testing.T) {
	flagged := flaggedValues("ключ доступа " + fakeAWSKeyID + " секрет " + fakeAWSSecretKey)
	if flagged[fakeAWSSecretKey] != "AWS" {
		t.Errorf("secret span wrong after multibyte text: %v", flagged)
	}
}

func TestAWSSecretRepeatedAfterMultibyteTextKeepsRuneSpans(t *testing.T) {
	text := "ключ " + fakeAWSKeyID + " секрет " + fakeAWSSecretKey + " снова " + fakeAWSSecretKey
	runes := []rune(text)
	var spans int
	for _, r := range newScanner().scan(context.Background(), []byte(text), 0.75) {
		if string(runes[r.Start:r.End]) == fakeAWSSecretKey {
			spans++
		}
	}
	if spans != 2 {
		t.Errorf("secret key flagged %d times after multibyte text, want 2", spans)
	}
}

func TestAWSSecretMaskedAtEveryOccurrence(t *testing.T) {
	text := "id " + fakeAWSKeyID + " secret " + fakeAWSSecretKey + "\nagain " + fakeAWSSecretKey + " and " + fakeAWSSecretKey
	runes := []rune(text)
	var spans int
	for _, r := range newScanner().scan(context.Background(), []byte(text), 0.75) {
		if string(runes[r.Start:r.End]) == fakeAWSSecretKey {
			spans++
		}
	}
	if spans != 3 {
		t.Errorf("secret key flagged %d times, want 3", spans)
	}
}

func TestAWSSecretRepeatedBeyondTheScanWindowIsFlagged(t *testing.T) {
	filler := strings.Repeat("x ", scanWindowSize+scanWindowPeek)
	text := "id " + fakeAWSKeyID + " secret " + fakeAWSSecretKey + "\n" + filler + "\nlater " + fakeAWSSecretKey
	runes := []rune(text)
	var spans int
	for _, r := range newScanner().scan(context.Background(), []byte(text), 0.75) {
		if string(runes[r.Start:r.End]) == fakeAWSSecretKey {
			spans++
		}
	}
	if spans != 2 {
		t.Errorf("secret key flagged %d times across windows, want 2", spans)
	}
}

func TestAWSSecretRepeatedBeyondTheScanWindowInOtherEncoding(t *testing.T) {
	encoded := strings.NewReplacer("/", "%2F", "+", "%2B", "=", "%3D").Replace(fakeAWSSecretKey)
	if encoded == fakeAWSSecretKey {
		t.Skip("fixture secret has no URL-encodable character")
	}
	filler := strings.Repeat("x ", scanWindowSize+scanWindowPeek)
	text := "id " + fakeAWSKeyID + " secret " + encoded + "\n" + filler + "\nlater " + fakeAWSSecretKey
	runes := []rune(text)
	var found bool
	for _, r := range newScanner().scan(context.Background(), []byte(text), 0.75) {
		if string(runes[r.Start:r.End]) == fakeAWSSecretKey {
			found = true
		}
	}
	if !found {
		t.Errorf("plain copy beyond the first window was not flagged after an encoded first copy")
	}
}
