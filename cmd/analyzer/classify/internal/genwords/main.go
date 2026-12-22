package main

import (
	"bufio"
	"bytes"
	"log"
	"os"
	"sort"
	"strings"

	"github.com/blevesearch/vellum"
)

func main() {
	if len(os.Args) != 3 {
		log.Fatal("usage: genwords <wordlist> <out.fst>")
	}
	words, err := readWords(os.Args[1])
	if err != nil {
		log.Fatalf("genwords read wordlist path=%s err=%v", os.Args[1], err)
	}
	if err := writeFST(words, os.Args[2]); err != nil {
		log.Fatalf("genwords write fst path=%s err=%v", os.Args[2], err)
	}
}

func readWords(path string) ([]string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	scanner := bufio.NewScanner(bytes.NewReader(data))
	for scanner.Scan() {
		if w := strings.ToLower(strings.TrimSpace(scanner.Text())); isLowerLetters(w) {
			seen[w] = true
		}
	}
	words := make([]string, 0, len(seen))
	for w := range seen {
		words = append(words, w)
	}
	sort.Strings(words)
	return words, scanner.Err()
}

func isLowerLetters(w string) bool {
	if w == "" {
		return false
	}
	for i := 0; i < len(w); i++ {
		if w[i] < 'a' || w[i] > 'z' {
			return false
		}
	}
	return true
}

func writeFST(words []string, path string) error {
	var out bytes.Buffer
	builder, err := vellum.New(&out, nil)
	if err != nil {
		return err
	}
	for _, w := range words {
		if err := builder.Insert([]byte(w), 0); err != nil {
			return err
		}
	}
	if err := builder.Close(); err != nil {
		return err
	}
	return os.WriteFile(path, out.Bytes(), 0o644)
}
