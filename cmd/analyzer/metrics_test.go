package main

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"github.com/prometheus/client_golang/prometheus/testutil"
	dto "github.com/prometheus/client_model/go"
	"github.com/stretchr/testify/require"

	"github.com/trufflesecurity/trufflehog/v3/cmd/analyzer/customdetectors"
)

func histogramSampleCount(t *testing.T, h prometheus.Histogram) uint64 {
	t.Helper()
	var m dto.Metric
	if err := h.Write(&m); err != nil {
		t.Fatalf("write histogram: %v", err)
	}
	return m.GetHistogram().GetSampleCount()
}

func TestDetectionsTotalIncremented(t *testing.T) {
	const entityType = "Github"
	before := testutil.ToFloat64(detectionsTotal.WithLabelValues(entityType))

	text := []byte("export GITHUB_TOKEN=" + fakeGithubPAT)
	results := newScanner().scan(context.Background(), text, 0.75)
	if len(results) == 0 {
		t.Fatalf("expected at least one finding")
	}

	after := testutil.ToFloat64(detectionsTotal.WithLabelValues(entityType))
	if after <= before {
		t.Fatalf("detections_total{entity_type=%q} not incremented: before=%v after=%v", entityType, before, after)
	}
}

func TestMetricsEndpointExposesTruffleHogSeries(t *testing.T) {
	rec := httptest.NewRecorder()
	promhttp.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))

	if rec.Code != http.StatusOK {
		t.Fatalf("/metrics: want 200, got %d", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "trufflehog_") {
		t.Fatalf("/metrics body missing trufflehog_ series")
	}
}

func TestBuildInfoExposed(t *testing.T) {
	recordBuildInfo()

	rec := httptest.NewRecorder()
	promhttp.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))

	body := rec.Body.String()
	if !strings.Contains(body, "trufflehog_build_info") {
		t.Fatalf("/metrics body missing trufflehog_build_info series")
	}
	if !strings.Contains(body, `version="`+version+`"`) {
		t.Fatalf("trufflehog_build_info missing version=%q label", version)
	}
}

// TestMetricsNeverLeakSecretValue is a smoke test for the non-negotiable that
// metrics must never carry secret material. It scans a real finding, then
// asserts that none of the actual matched raw values from the scan results — nor
// the planted token — appear anywhere in the /metrics body. It does not prove
// the property for every detector or future metric (that's a code-review
// invariant); it catches the common regression of piping a raw value into a label.
func TestMetricsNeverLeakSecretValue(t *testing.T) {
	text := []byte("export GITHUB_TOKEN=" + fakeGithubPAT)
	results := newScanner().scan(context.Background(), text, 0.75)
	if len(results) == 0 {
		t.Fatalf("expected at least one finding to exercise the metric path")
	}

	rec := httptest.NewRecorder()
	promhttp.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	body := rec.Body.String()

	if strings.Contains(body, fakeGithubPAT) {
		t.Fatalf("/metrics body leaked the planted secret value into a metric series")
	}
	for _, r := range results {
		if r.raw != "" && strings.Contains(body, r.raw) {
			t.Fatalf("/metrics body leaked a matched raw secret value (entity=%s) into a metric series", r.EntityType)
		}
	}
}

func TestFindingsPerRequestObserved(t *testing.T) {
	before := histogramSampleCount(t, findingsPerRequest)

	text := []byte("export GITHUB_TOKEN=" + fakeGithubPAT)
	if len(newScanner().scan(context.Background(), text, 0.75)) == 0 {
		t.Fatalf("expected at least one finding to exercise the metric path")
	}

	if after := histogramSampleCount(t, findingsPerRequest); after != before+1 {
		t.Fatalf("findings_per_request sample count: want %d, got %d", before+1, after)
	}
}

func TestScanTimeoutCounted(t *testing.T) {
	before := testutil.ToFloat64(scanTimeoutsTotal)

	ctx, cancel := context.WithDeadline(context.Background(), time.Unix(0, 0))
	defer cancel()
	newScanner().scan(ctx, []byte("export GITHUB_TOKEN="+fakeGithubPAT), 0.75)

	if after := testutil.ToFloat64(scanTimeoutsTotal); after <= before {
		t.Fatalf("scan_timeouts_total not incremented on an expired-deadline scan: before=%v after=%v", before, after)
	}
}

func TestInflightGaugeNetsToZero(t *testing.T) {
	h := newScanner().analyzeHandler("test-key")

	req := httptest.NewRequest(http.MethodPost, "/analyze", strings.NewReader(`{"text":"export GITHUB_TOKEN=`+fakeGithubPAT+`","score_threshold":0.75}`))
	req.Header.Set("Authorization", "Bearer test-key")
	rec := httptest.NewRecorder()
	h(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("/analyze: want 200, got %d", rec.Code)
	}
	if v := testutil.ToFloat64(inflightRequests); v != 0 {
		t.Fatalf("inflight_requests should net to 0 after a completed request, got %v", v)
	}
}

// Decoding an encoded run does not count a suppression just before it again.
func TestSuppressionBeforeAnEncodedRunIsCountedOnce(t *testing.T) {
	s := prodScanner(t)
	placeholder := "ghp_" + strings.Repeat("x", 36)
	encoded := base64.StdEncoding.EncodeToString([]byte("This project uses Go modules. Run make build to compile it."))
	before := testutil.ToFloat64(placeholdersSuppressedTotal.WithLabelValues("Github"))
	s.scan(context.Background(), []byte("token "+placeholder+" "+encoded), 0)
	require.Equal(t, 1.0, testutil.ToFloat64(placeholdersSuppressedTotal.WithLabelValues("Github"))-before)
}

// Nor a vendor finding evaluated just before it.
func TestVendorEvaluationBeforeAnEncodedRunIsCountedOnce(t *testing.T) {
	s := prodScanner(t)
	encoded := base64.StdEncoding.EncodeToString([]byte("This project uses Go modules. Run make build to compile it."))
	label := vendorFindingsEvaluatedTotal.WithLabelValues("URI", s.vendorMode.String())
	before := testutil.ToFloat64(label)
	s.scan(context.Background(), []byte("https://svc:Kq7xP2mR9vTw4yZ8@h.co/x "+encoded), 0)
	require.Equal(t, 1.0, testutil.ToFloat64(label)-before)
}

// A repeated value is counted as evaluated once per finding, so the suppression rate stays a rate.
func TestRepeatedFindingIsCountedPerFinding(t *testing.T) {
	s := prodScanner(t)
	label := vendorFindingsEvaluatedTotal.WithLabelValues("URI", s.vendorMode.String())
	before := testutil.ToFloat64(label)
	login := "API=https://deploy:fake@api.acme.io/v1\n"
	s.scan(context.Background(), []byte(login+strings.Repeat("filler text\n", 700)+login), 0)
	require.Equal(t, 2.0, testutil.ToFloat64(label)-before, "a repeated value is counted per finding")
}

// A dummy login from a detector outside the curated set is counted as evaluated, so its suppressions have a denominator.
func TestDummyLoginIsCountedAsEvaluated(t *testing.T) {
	s := prodScanner(t)
	evaluated := vendorFindingsEvaluatedTotal.WithLabelValues("Redis", s.vendorMode.String())
	before := testutil.ToFloat64(evaluated)
	require.Empty(t, s.scan(context.Background(), []byte("Tests set `REDIS_URL=redis://admin:fake@127.0.0.1:6379/0`.\n"), 0))
	require.Equal(t, 1.0, testutil.ToFloat64(evaluated)-before)
}

// Every vendor finding is counted as evaluated, so a suppression of any vendor has a denominator.
func TestFilePathIsCountedAsEvaluated(t *testing.T) {
	s := prodScanner(t)
	evaluated := vendorFindingsEvaluatedTotal.WithLabelValues("Borgbase", s.vendorMode.String())
	suppressed := findingsSuppressedTotal.WithLabelValues(reasonVendorStructuralCode, "Borgbase", s.vendorMode.String())
	before, beforeSuppressed := testutil.ToFloat64(evaluated), testutil.ToFloat64(suppressed)
	path := "/home/deploy" + strings.Repeat("/projects", 15) + "/app" // the 148-152 characters Borgbase reads
	s.scan(context.Background(), []byte("/srv/borgbase"+path+"\n"), 0)
	require.Equal(t, testutil.ToFloat64(suppressed)-beforeSuppressed, testutil.ToFloat64(evaluated)-before)
	require.Equal(t, 1.0, testutil.ToFloat64(suppressed)-beforeSuppressed, "the path is dropped")
}

// Past the budget every whole-request check stops: a path and a generic finding in a link are kept, and both still
// count as evaluated.
func TestPastTheBudgetOnlyWholeRequestChecksStop(t *testing.T) {
	defer func(b time.Duration) { vendorSuppressionBudget = b }(vendorSuppressionBudget)
	vendorSuppressionBudget = 0
	s := prodScanner(t)
	evaluated := vendorFindingsEvaluatedTotal.WithLabelValues("Borgbase", s.vendorMode.String())
	before := testutil.ToFloat64(evaluated)
	path := "/home/deploy" + strings.Repeat("/projects", 15) + "/app"
	require.NotEmpty(t, s.scan(context.Background(), []byte("/srv/borgbase"+path+"\n"), 0), "the path is kept")
	require.Equal(t, before+1, testutil.ToFloat64(evaluated))
	generic := vendorFindingsEvaluatedTotal.WithLabelValues(customdetectors.EntropyName, s.vendorMode.String())
	before = testutil.ToFloat64(generic)
	in := []analyzeResult{{EntityType: customdetectors.EntropyName, raw: "9xKq2vRt8mNpQrLwZbNhT4yUc6"}}
	require.Len(t, s.applySuppression(context.Background(), in, []byte("see https://example.com/x?t=9xKq2vRt8mNpQrLwZbNhT4yUc6"), nil), 1)
	require.Equal(t, before+1, testutil.ToFloat64(generic))
}

// Past the budget a vendor finding is judged by its value alone: one that only its surroundings would clear is kept,
// and one whose shape is never a secret is still dropped.
func TestPastTheBudgetVendorRulesReadOnlyTheValue(t *testing.T) {
	s := &scanner{vendorMode: suppressionEnforce}
	hexID := "3f2a9c1b7d4e8f60a5b2c3d4e5f60718"
	uuid := "3f2a9c1b-7d4e-4f60-a5b2-c3d4e5f60718"
	for _, c := range []struct {
		name, entity, raw, doc string
		past                   int
	}{
		{"digest label", "FastlyPersonalToken", hexID, "md5: " + hexID, 1},
		{"inside a link", "FastlyPersonalToken", hexID, "https://example.com/x?t=" + hexID, 1},
		{"inside an identifier", "FastlyPersonalToken", hexID, "fastly-" + hexID + "-exporter", 1},
		{"shape a label could overrule", "Atlassian", hexID, "actor " + hexID, 1},
		{"generic finding inside a link", customdetectors.EntropyName, hexID, "https://example.com/x?t=" + hexID, 1},
		{"UUID", "Privacy", uuid, "Jira Cloud ID: " + uuid, 0},
		{"generic UUID", customdetectors.EntropyName, uuid, "id " + uuid, 0},
		{"placeholder login password", customdetectors.URLLoginCredentialName, "password", "https://app:password@api.acme.io", 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			in := []analyzeResult{{EntityType: c.entity, raw: c.raw}}
			require.Empty(t, s.applySuppression(context.Background(), in, []byte(c.doc), nil), "within the budget")
			defer func(b time.Duration) { vendorSuppressionBudget = b }(vendorSuppressionBudget)
			vendorSuppressionBudget = 0
			require.Len(t, s.applySuppression(context.Background(), in, []byte(c.doc), nil), c.past, "past the budget")
		})
	}
}

// A connection string's password is kept even when it is a UUID, within the budget and past it.
func TestConnectionPasswordUUIDIsKept(t *testing.T) {
	s := &scanner{vendorMode: suppressionEnforce}
	pw := "3f2a9c1b-7d4e-4f60-a5b2-c3d4e5f60718"
	in := []analyzeResult{{EntityType: customdetectors.DBConnectionURIName, raw: pw}}
	doc := []byte("postgresql://app:" + pw + "@db.acme.io/main")
	require.Len(t, s.applySuppression(context.Background(), in, doc, nil), 1)
	defer func(b time.Duration) { vendorSuppressionBudget = b }(vendorSuppressionBudget)
	vendorSuppressionBudget = 0
	require.Len(t, s.applySuppression(context.Background(), in, doc, nil), 1)
}

// Many distinct findings in a request of the largest size take about the budget, not a search of the request each.
func TestVendorRulesStayWithinBudgetForManyFindings(t *testing.T) {
	for _, entity := range []string{"FastlyPersonalToken", customdetectors.EntropyName} {
		t.Run(entity, func(t *testing.T) { requireWithinBudget(t, entity) })
	}
}

func requireWithinBudget(t *testing.T, entity string) {
	t.Helper()
	s := &scanner{vendorMode: suppressionEnforce}
	var doc strings.Builder
	var in []analyzeResult
	for i := 0; doc.Len() < maxBodyBytes-64; i++ {
		sum := sha256.Sum256([]byte(strconv.Itoa(i)))
		raw := hex.EncodeToString(sum[:16])
		in = append(in, analyzeResult{EntityType: entity, raw: raw})
		doc.WriteString("token " + raw + "\n")
	}
	t0 := time.Now()
	s.applySuppression(context.Background(), in, []byte(doc.String()), nil)
	took := time.Since(t0)
	t.Logf("%d findings in %s", len(in), took)
	require.Less(t, took, vendorSuppressionBudget+time.Second)
}

// The budget's clock starts at the first suppression pass, so slow detection before it does not use it up.
func TestVendorBudgetStartsAtSuppression(t *testing.T) {
	defer func(b time.Duration) { vendorSuppressionBudget = b }(vendorSuppressionBudget)
	vendorSuppressionBudget = 50 * time.Millisecond
	s := prodScanner(t)
	ctx := withVendorBudget(context.Background())
	time.Sleep(100 * time.Millisecond) // detection
	path := "/home/deploy" + strings.Repeat("/projects", 15) + "/app"
	in := []analyzeResult{{EntityType: "Borgbase", raw: path[1:]}}
	require.Empty(t, s.applySuppression(ctx, in, []byte("/srv/borgbase"+path+"\n"), nil))
}

// The vendor rules take at most a third of the time left to the request, so an expiring request keeps its findings.
func TestVendorRulesLeaveTheRequestItsTime(t *testing.T) {
	s := prodScanner(t)
	path := "/home/deploy" + strings.Repeat("/projects", 15) + "/app"
	ctx, cancel := context.WithDeadline(context.Background(), time.Now())
	defer cancel()
	in := []analyzeResult{{EntityType: "Borgbase", raw: path[1:]}}
	require.Len(t, s.applySuppression(ctx, in, []byte("/srv/borgbase"+path+"\n"), nil), 1)
	require.Empty(t, s.applySuppression(context.Background(), in, []byte("/srv/borgbase"+path+"\n"), nil))
}

// A generic finding the URL rule drops is counted as evaluated too, so its suppression has a denominator.
func TestGenericURLSuppressionIsCountedAsEvaluated(t *testing.T) {
	s := &scanner{vendorMode: suppressionEnforce}
	secret := "9xKq2vRt8mNpQrLwZbNhT4yUc6"
	evaluated := vendorFindingsEvaluatedTotal.WithLabelValues(customdetectors.EntropyName, s.vendorMode.String())
	suppressed := findingsSuppressedTotal.WithLabelValues(reasonVendorStructuralInURL, customdetectors.EntropyName, s.vendorMode.String())
	before, beforeSuppressed := testutil.ToFloat64(evaluated), testutil.ToFloat64(suppressed)
	kept := s.applySuppression(context.Background(), []analyzeResult{{EntityType: customdetectors.EntropyName, raw: secret}}, []byte("https://example.com/x?t="+secret), nil)
	require.Empty(t, kept)
	require.Equal(t, 1.0, testutil.ToFloat64(suppressed)-beforeSuppressed)
	require.Equal(t, 1.0, testutil.ToFloat64(evaluated)-before)
}

// A finding the false-positive gate drops never reaches the vendor rules, so it is not counted as vendor-evaluated.
func TestFindingDroppedBeforeTheVendorGateIsNotCounted(t *testing.T) {
	s := &scanner{mode: suppressionEnforce, vendorMode: suppressionEnforce}
	raw := "du_1TIUcBBrSQGfJTjiR3r4WQh4"
	evaluated := vendorFindingsEvaluatedTotal.WithLabelValues(customdetectors.GenericSecretName, s.vendorMode.String())
	before := testutil.ToFloat64(evaluated)
	kept := s.applySuppression(context.Background(), []analyzeResult{{EntityType: customdetectors.GenericSecretName, raw: raw}}, []byte("the dispute token is "+raw+" ok"), nil)
	require.Empty(t, kept)
	require.Equal(t, 0.0, testutil.ToFloat64(evaluated)-before)
}
