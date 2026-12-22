package classify

import (
	_ "embed"
	"strings"
	"sync"
	"unicode"

	"github.com/blevesearch/vellum"
)

//go:generate go run ./internal/genwords /usr/share/dict/words english_words.fst

//go:embed english_words.fst
var englishWordsFST []byte

const minAnchorWordLen = 4

var loadEnglishWords = sync.OnceValue(func() *vellum.FST {
	fst, err := vellum.Load(englishWordsFST)
	if err != nil {
		panic("classify: english_words.fst is corrupt: " + err.Error())
	}
	return fst
})

const minStemLen = 3

var inflections = []struct{ suffix, restore string }{
	{"s", ""}, {"es", ""}, {"ed", ""}, {"ed", "e"}, {"ing", ""}, {"ing", "e"},
}

func IsDictionaryWord(w string) bool {
	w = strings.ToLower(w)
	if inWordList(w) {
		return true
	}
	for _, inf := range inflections {
		stem, ok := strings.CutSuffix(w, inf.suffix)
		if ok && len(stem) >= minStemLen && inWordList(stem+inf.restore) {
			return true
		}
	}
	return false
}

func inWordList(w string) bool {
	found, err := loadEnglishWords().Contains([]byte(w))
	return err == nil && found
}

func IsNaturalWords(v string) bool { return IsNaturalWordsOr(v, nil) }

func IsNaturalWordsOr(v string, known map[string]bool) bool {
	anchored := false
	for _, seg := range strings.FieldsFunc(v, IsWordSeparator) {
		if known[strings.ToLower(seg)] {
			anchored = true
			continue
		}
		if !IsDictionaryWord(seg) {
			return false
		}
		anchored = anchored || len(seg) >= minAnchorWordLen
	}
	return anchored
}

func IsWordSegments(v string) bool {
	segments := strings.FieldsFunc(v, func(r rune) bool { return !unicode.IsLetter(r) })
	for _, seg := range segments {
		if !IsDictionaryWord(seg) {
			return false
		}
	}
	return len(segments) > 0
}

func IsWordSeparator(r rune) bool { return r == '-' || r == '_' || r == '.' }
