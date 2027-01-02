package main

import (
	"bytes"
	"context"
	"fmt"
	"log"
	"sort"
	"strings"
	"time"

	"github.com/trufflesecurity/trufflehog/v3/cmd/analyzer/classify"
	"github.com/trufflesecurity/trufflehog/v3/cmd/analyzer/customdetectors"
)

type suppressionMode int

const (
	suppressionOff suppressionMode = iota
	suppressionShadow
	suppressionEnforce
)

const (
	bulkListMinCount = 20
	bulkShapeMinLen  = 8
)

const (
	reasonBulkList           = "bulk_list"
	reasonStripeObjID        = "structural_stripe_object_id"
	reasonSvixEndpointID     = "structural_svix_endpoint_id"
	reasonHexHash            = "structural_hex_hash"
	reasonHexTraceID         = "structural_hex_trace_id"
	reasonStructural         = "structural_nonsecret"
	reasonPemPublicBlock     = "structural_pem_public_block"
	reasonStructuralVetoable = "structural_vetoable_id"
	reasonBenignIDContext    = "structural_benign_id_context"
	reasonGPGKeyID           = "structural_gpg_key_id"
)

const gpgKeyLabelWindow = 16

const benignIDContextWindow = 24

const hexIDContextWindow = 24

func parseSuppressionMode(raw string) suppressionMode {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "enforce":
		return suppressionEnforce
	case "off":
		return suppressionOff
	case "shadow":
		return suppressionShadow
	default:
		log.Printf("FP_SUPPRESSION_MODE=%q unrecognized; defaulting to enforce (valid: off, shadow, enforce)", raw)
		return suppressionEnforce
	}
}

func parseVendorSuppressionMode(raw string) suppressionMode {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "off":
		return suppressionOff
	case "shadow":
		return suppressionShadow
	case "enforce":
		return suppressionEnforce
	default:
		log.Printf("VENDOR_STRUCTURAL_SUPPRESSION=%q unrecognized; defaulting to off (valid: off, shadow, enforce)", raw)
		return suppressionOff
	}
}

func (m suppressionMode) String() string {
	switch m {
	case suppressionShadow:
		return "shadow"
	case suppressionEnforce:
		return "enforce"
	default:
		return "off"
	}
}

func lenBand(n int) byte {
	switch {
	case n < 12:
		return '0'
	case n <= 24:
		return '1'
	case n <= 48:
		return '2'
	default:
		return '3'
	}
}

func shapeKeyBytes(tok []byte) string {
	var word, dash, under, dot, other bool
	for _, b := range tok {
		switch {
		case (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9'):
			word = true
		case b == '-':
			dash = true
		case b == '_':
			under = true
		case b == '.':
			dot = true
		default:
			other = true
		}
	}
	key := make([]byte, 0, 6)
	key = append(key, lenBand(len(tok)))
	for _, f := range []struct {
		set bool
		c   byte
	}{
		{word, 'w'}, {dash, '-'}, {under, '_'}, {dot, '.'}, {other, 'o'},
	} {
		if f.set {
			key = append(key, f.c)
		}
	}
	return string(key)
}

func shapeKey(tok string) string {
	return shapeKeyBytes([]byte(tok))
}

func isTokenByte(b byte) bool {
	switch {
	case b >= 'a' && b <= 'z', b >= 'A' && b <= 'Z', b >= '0' && b <= '9':
		return true
	case b == '.' || b == '_' || b == '-' || b == '+' || b == '/' || b == '~' || b == '@':
		return true
	}
	return false
}

func documentShapes(data []byte) map[string]int {
	shapes := make(map[string]int)
	start := -1
	flush := func(end int) {
		if start >= 0 {
			if end-start >= bulkShapeMinLen {
				shapes[shapeKeyBytes(data[start:end])]++
			}
			start = -1
		}
	}
	for i := 0; i < len(data); i++ {
		if isTokenByte(data[i]) {
			if start < 0 {
				start = i
			}
			continue
		}
		flush(i)
	}
	flush(len(data))
	return shapes
}

func decideSuppression(f analyzeResult, shapes map[string]int, data []byte) (bool, string) {
	if !isGenericDetectorName(f.EntityType) {
		return false, ""
	}
	if classify.IsStripeObjectID(f.raw) {
		return true, reasonStripeObjID
	}
	if classify.IsSvixEndpointID(f.raw) {
		return true, reasonSvixEndpointID
	}
	if len(f.raw) >= bulkShapeMinLen && shapes[shapeKey(f.raw)] >= bulkListMinCount {
		return true, reasonBulkList
	}
	if classify.IsHex32(f.raw) && contextSuppressed(data, f.raw, func(d []byte, s int) bool {
		return isChecksumRowAt(d, s, len(f.raw))
	}) {
		return true, reasonHexHash
	}
	if classify.IsAllHex(f.raw) && len(f.raw) >= 16 && traceContextSuppressed(data, f.raw, func(d []byte, s int) bool {
		return hexInTraceContextAt(d, s, f.raw)
	}) {
		return true, reasonHexTraceID
	}
	if f.EntityType == customdetectors.GenericSecretName && classify.IsStructuralNonSecret(f.raw) {
		return true, reasonStructural
	}
	if f.EntityType == customdetectors.EntropyName {
		if insidePublicPEMBlock(data, f.raw) {
			return true, reasonPemPublicBlock
		}
		if gpgKeyIDSuppressed(data, f.raw) {
			return true, reasonGPGKeyID
		}
		if classify.IsVetoableStructural(f.raw) && contextSuppressed(data, f.raw, alwaysBenignAt) &&
			!credentialSuffixLabeled(data, f.raw) &&
			(!classify.IsComposeResourceName(f.raw) || !credentialWordFollows(data, f.raw)) {
			return true, reasonStructuralVetoable
		}
		if contextSuppressed(data, f.raw, benignIDContextAt) {
			return true, reasonBenignIDContext
		}
	}
	return false, ""
}

// gpgKeyIDSuppressed reports whether EVERY occurrence of raw sits directly after
// gpg's "gpg: key " log label. It does not go through suppressByContext because
// that label contains the word "key", which the credential-context veto there
// would read as a credential assignment; instead every occurrence must carry the
// label, so a key id that also appears under a real credential label elsewhere
// in the document is kept.
func gpgKeyIDSuppressed(data []byte, raw string) bool {
	rb := []byte(raw)
	if len(rb) == 0 {
		return false
	}
	found := false
	for off := 0; off+len(rb) <= len(data); {
		i := bytes.Index(data[off:], rb)
		if i < 0 {
			break
		}
		pos := off + i
		end := pos + len(rb)
		if (pos > 0 && isHexByte(data[pos-1])) || (end < len(data) && isHexByte(data[end])) {
			// Part of a longer hex run; not this value.
			off = pos + 1
			continue
		}
		lo := pos - gpgKeyLabelWindow
		if lo < 0 {
			lo = 0
		}
		if !classify.IsGPGKeyIDInContext(raw, string(data[lo:pos])) {
			return false
		}
		found = true
		off = pos + 1
	}
	return found
}

func benignIDContextAt(data []byte, start int) bool {
	lo := start - benignIDContextWindow
	if lo < 0 {
		lo = 0
	}
	return classify.IsBenignIDContext(string(data[lo:start]))
}

func alwaysBenignAt(_ []byte, _ int) bool { return true }

// credentialWordFollows reports whether a credential keyword follows any occurrence of raw on its line.
func credentialWordFollows(data []byte, raw string) bool {
	rb := []byte(raw)
	if len(rb) == 0 {
		return false
	}
	for off := 0; off+len(rb) <= len(data); {
		i := bytes.Index(data[off:], rb)
		if i < 0 {
			break
		}
		end := off + i + len(rb)
		hi := end + credentialContextWindow
		if hi > len(data) {
			hi = len(data)
		}
		after := data[end:hi]
		if nl := bytes.IndexByte(after, '\n'); nl >= 0 {
			after = after[:nl]
		}
		if classify.IsTrailingCredentialWord(string(after)) {
			return true
		}
		off += i + 1
	}
	return false
}

// insidePublicPEMBlock reports whether raw is a base64 body line of a public PEM
// armor (CERTIFICATE / PUBLIC KEY) and never a PRIVATE KEY. To avoid a stray or
// truncated "-----BEGIN CERTIFICATE-----" header suppressing an unrelated secret
// that happens to follow it, the token itself must be pure base64 and everything
// between the header and the token must be PEM body (base64 + line separators).
func insidePublicPEMBlock(data []byte, raw string) bool {
	rb := []byte(raw)
	if len(rb) == 0 || !isBase64Body(rb) {
		return false
	}
	// Require EVERY occurrence to sit inside a public PEM body. If the same
	// base64 string also appears elsewhere (e.g. as a real secret, or before the
	// armor), we do not suppress — the identical value at a non-PEM position keeps
	// recall intact.
	found := false
	for off := 0; off+len(rb) <= len(data); {
		i := bytes.Index(data[off:], rb)
		if i < 0 {
			break
		}
		pos := off + i
		if !publicPEMAt(data, pos) {
			return false
		}
		found = true
		off = pos + 1
	}
	return found
}

func publicPEMAt(data []byte, pos int) bool {
	beginMarker := []byte("-----BEGIN ")
	b := bytes.LastIndex(data[:pos], beginMarker)
	if b < 0 {
		return false
	}
	if bytes.Contains(data[b:pos], []byte("-----END ")) {
		return false
	}
	labelStart := b + len(beginMarker)
	dash := bytes.Index(data[labelStart:], []byte("-----"))
	if dash < 0 {
		return false
	}
	label := strings.ToUpper(string(data[labelStart : labelStart+dash]))
	if strings.Contains(label, "PRIVATE") {
		return false
	}
	if !strings.Contains(label, "CERTIFICATE") && !strings.Contains(label, "PUBLIC KEY") {
		return false
	}
	bodyStart := labelStart + dash + len("-----")
	if bodyStart > pos {
		return false
	}
	if !isPEMBodySpan(data[bodyStart:pos]) {
		return false
	}
	return pemBodyStartsWithDERSequence(data, bodyStart)
}

// pemBodyStartsWithDERSequence checks that the armor body begins with 'M', the
// base64 encoding of an ASN.1 SEQUENCE tag (0x30). Every real X.509 certificate
// and SubjectPublicKeyInfo public key is a DER SEQUENCE, so this rejects a stray
// public header followed by a non-DER base64 secret.
func pemBodyStartsWithDERSequence(data []byte, bodyStart int) bool {
	for i := bodyStart; i < len(data); {
		c := data[i]
		if c == '\n' || c == '\r' {
			i++
			continue
		}
		if c == '\\' && i+1 < len(data) && (data[i+1] == 'n' || data[i+1] == 'r') {
			i += 2
			continue
		}
		return c == 'M'
	}
	return false
}

func isBase64Body(b []byte) bool {
	for _, c := range b {
		if !isBase64Byte(c) {
			return false
		}
	}
	return len(b) > 0
}

func isBase64Byte(c byte) bool {
	return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
		(c >= '0' && c <= '9') || c == '+' || c == '/' || c == '='
}

// isPEMBodySpan reports whether s is genuine PEM armor body between the header and
// the candidate: base64-only lines of at most 64 chars, delimited by newlines (real
// or the literal "\n"/"\r" escapes present in JSON-encoded prompts), with at least
// one separator so the header is newline-terminated. This rejects prose (spaces,
// punctuation) and un-wrapped runs, so a crafted PEM-like block cannot hide a secret.
func isPEMBodySpan(s []byte) bool {
	if len(s) == 0 {
		return false
	}
	lineLen := 0
	sawSeparator := false
	for i := 0; i < len(s); {
		c := s[i]
		if c == '\n' || c == '\r' {
			lineLen, sawSeparator = 0, true
			i++
			continue
		}
		if c == '\\' && i+1 < len(s) && (s[i+1] == 'n' || s[i+1] == 'r') {
			lineLen, sawSeparator = 0, true
			i += 2
			continue
		}
		if !isBase64Byte(c) {
			return false
		}
		lineLen++
		if lineLen > 64 {
			return false
		}
		i++
	}
	return sawSeparator
}

const (
	credentialContextWindow = 32
	credentialKeywordWindow = 16
)

func suppressByContext(data []byte, raw string, requireAll bool, benignAt func(data []byte, start int) bool) bool {
	rb := []byte(raw)
	if len(rb) == 0 {
		return false
	}
	anyBenign, prev := false, 0 // context stops at an earlier copy of raw, whose own context was already read
	for off := 0; off+len(rb) <= len(data); {
		i := bytes.Index(data[off:], rb)
		if i < 0 {
			break
		}
		pos := off + i
		end := pos + len(rb)
		if (isAlnumByte(rb[0]) && pos > 0 && isAlnumByte(data[pos-1])) ||
			(isAlnumByte(rb[len(rb)-1]) && end < len(data) && isAlnumByte(data[end])) {
			off = pos + 1
			continue
		}
		lo := max(pos-credentialContextWindow, min(prev, pos))
		if classify.IsCredentialAssignment(string(data[lo:pos])) {
			return false
		}
		klo := max(pos-credentialKeywordWindow, min(prev, pos))
		if classify.IsCredentialContext(string(data[klo:pos])) {
			return false
		}
		if benignAt(data, pos) {
			anyBenign = true
		} else if requireAll {
			return false
		}
		off, prev = pos+1, end
	}
	return anyBenign
}

func contextSuppressed(data []byte, raw string, benignAt func(data []byte, start int) bool) bool {
	return suppressByContext(data, raw, true, benignAt)
}

func traceContextSuppressed(data []byte, raw string, benignAt func(data []byte, start int) bool) bool {
	return suppressByContext(data, raw, false, benignAt)
}

func isChecksumRowAt(data []byte, start, n int) bool {
	off := start + n
	if off > len(data) {
		return false
	}
	rest := data[off:]
	spaces := 0
	for spaces < len(rest) && (rest[spaces] == ' ' || rest[spaces] == '\t') {
		spaces++
	}
	if spaces == 0 {
		return false
	}
	rest = rest[spaces:]
	if len(rest) > 0 && rest[0] == '*' {
		rest = rest[1:]
	}
	end := 0
	for end < len(rest) && rest[end] != ' ' && rest[end] != '\t' && rest[end] != '\n' && rest[end] != '\r' {
		end++
	}
	token := rest[:end]
	return len(token) > 0 && (bytes.IndexByte(token, '/') >= 0 || bytes.IndexByte(token, '.') >= 0)
}

func hexInTraceContextAt(data []byte, start int, raw string) bool {
	lo := start - hexIDContextWindow
	if lo < 0 {
		lo = 0
	}
	if classify.IsHexIDInContext(raw, string(data[lo:start])) {
		return true
	}
	end := start + len(raw)
	return start > 0 && end < len(data) && data[start-1] == '-' && data[end] == '-' &&
		hexChainNeighbor(data, start-1, -1) && hexChainNeighbor(data, end, +1)
}

func isAlnumByte(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
}

func isHexByte(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
}

func hexChainNeighbor(data []byte, dashPos, dir int) bool {
	i := dashPos + dir
	n := 0
	for i >= 0 && i < len(data) && isHexByte(data[i]) {
		n++
		i += dir
	}
	if n == 0 {
		return false
	}
	if i >= 0 && i < len(data) {
		c := data[i]
		if (c >= 'g' && c <= 'z') || (c >= 'G' && c <= 'Z') || c == '_' {
			return false
		}
	}
	return true
}

// vendorSuppressionBudget bounds the time one request spends on the vendor checks that read the whole request per value.
var vendorSuppressionBudget = time.Second

type vendorBudgetKey struct{}

// withVendorBudget gives the request one budget for those checks. Its clock starts at the first suppression pass,
// not before detection, and ends after the budget or a third of the time then left, so encoded scanning keeps its time.
func withVendorBudget(ctx context.Context) context.Context {
	return context.WithValue(ctx, vendorBudgetKey{}, new(time.Time))
}

func vendorBudgetEnd(ctx context.Context) time.Time {
	until, ok := ctx.Value(vendorBudgetKey{}).(*time.Time)
	if !ok {
		until = new(time.Time)
	}
	if until.IsZero() {
		*until = time.Now().Add(vendorSuppressionBudget)
		if d, ok := ctx.Deadline(); ok {
			if t := time.Now().Add(time.Until(d) / 3); t.Before(*until) {
				*until = t
			}
		}
	}
	return *until
}

// shapes counts token shapes across the WHOLE request, not the window being
// scanned: bulk-list suppression asks whether a value is one of many alike in
// the document, and a window cannot answer that.
func (s *scanner) applySuppression(ctx context.Context, in []analyzeResult, data []byte, shapes map[string]int) []analyzeResult {
	if s.mode == suppressionOff && s.vendorMode == suppressionOff {
		return in
	}
	// A nil map means the caller has no wider view than the data it passed.
	if shapes == nil && s.mode != suppressionOff {
		shapes = documentShapes(data)
	}
	kept := make([]analyzeResult, 0, len(in))
	counts := map[string]int{}
	until := vendorBudgetEnd(ctx)
	for _, f := range in {
		// past the budget the whole-request checks are skipped and their findings kept
		suppress, reason, mode := s.decideAny(f, shapes, data, time.Now().Before(until))
		if !suppress {
			kept = append(kept, f)
			continue
		}
		findingsSuppressedTotal.WithLabelValues(reason, f.EntityType, mode.String()).Inc()
		counts[reason]++
		if mode == suppressionShadow {
			kept = append(kept, f)
		}
	}
	if len(counts) > 0 {
		total, summary := summarizeCounts(counts)
		log.Printf("scan suppressed req=%s fp_mode=%s vendor_mode=%s total=%d reasons=%s", reqIDFrom(ctx), s.mode, s.vendorMode, total, summary)
	}
	return kept
}

func (s *scanner) decideAny(f analyzeResult, shapes map[string]int, data []byte, inBudget bool) (bool, string, suppressionMode) {
	if s.mode != suppressionOff {
		if suppress, reason := decideSuppression(f, shapes, data); suppress {
			return true, reason, s.mode
		}
	}
	vendorMode := s.vendorMode
	if vendorMode == suppressionOff {
		return false, "", suppressionOff
	}
	// Every finding that reaches the vendor rules is counted, so each vendor suppression has a denominator.
	vendorFindingsEvaluatedTotal.WithLabelValues(f.EntityType, vendorMode.String()).Inc()
	if inBudget && dummyLogin(f, data) {
		return true, reasonVendorStructuralNoise, vendorMode
	}
	if isGenericDetectorName(f.EntityType) && f.EntityType != customdetectors.DBConnectionURIName {
		if suppress, reason := decideURLAndUUID(f, data); suppress {
			return true, reason, vendorMode
		}
	}
	if !isGenericDetectorName(f.EntityType) {
		if !inBudget {
			suppress, reason := decideVendorByValue(f)
			return suppress, reason, vendorMode
		}
		if wordOnlyPath(f, data) {
			return true, reasonVendorStructuralCode, vendorMode
		}
		if suppress, reason := decideVendorSuppression(f, data); suppress {
			return true, reason, vendorMode
		}
	}
	return false, "", suppressionOff
}

func summarizeCounts(counts map[string]int) (int, string) {
	keys := make([]string, 0, len(counts))
	total := 0
	for k, v := range counts {
		keys = append(keys, k)
		total += v
	}
	sort.Strings(keys)
	parts := make([]string, len(keys))
	for i, k := range keys {
		parts[i] = fmt.Sprintf("%s=%d", k, counts[k])
	}
	return total, strings.Join(parts, ",")
}
