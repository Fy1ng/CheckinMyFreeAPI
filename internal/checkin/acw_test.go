package checkin

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"
)

func TestPublicStatusNegotiatesACWWithoutAccountCredentials(t *testing.T) {
	attempts := 0
	r, store, requests := testRuntime(func(req *http.Request) (*http.Response, error) {
		attempts++
		if req.Method != http.MethodGet || req.URL.String() != "https://anyrouter.top/api/status" ||
			req.Header.Get("Authorization") != "" || req.Header.Get("New-API-User") != "" {
			t.Fatal("unexpected status request")
		}
		if attempts == 1 {
			if req.Header.Get("Cookie") != "" {
				t.Fatal("public status inherited cookies")
			}
			return response(200, acwFixture(t), "Content-Type", "text/html", "Set-Cookie", "cdn_sec_tc=synthetic-seed; Path=/; Secure; HttpOnly"), nil
		}
		cookie := req.Header.Get("Cookie")
		if !strings.Contains(cookie, "cdn_sec_tc=synthetic-seed") ||
			!strings.Contains(cookie, "acw_sc__v2=699dbedad126579b6bc0ebb91eaae8d7af3548b5") {
			t.Fatal("status retry lost ACW cookies")
		}
		return response(200, `{"success":true,"data":{"turnstile_check":false}}`), nil
	})
	c, err := r.client(testAccount())
	if err != nil {
		t.Fatal(err)
	}
	defer c.client.CloseIdleConnections()
	r.stage("read_status")
	payload, err := r.request(context.Background(), c, http.MethodGet, "/api/status", nil, "")
	if err != nil || payload["success"] != true || len(*requests) != 2 || store.loads != 0 || store.saves != 0 {
		t.Fatalf("status negotiation failed: %v", err)
	}
	if len(r.steps) != 3 || r.steps[0]["state"] != "verification_required" ||
		r.steps[1]["stage"] != "acw_verification" || r.steps[1]["state"] != "completed" ||
		r.current["stage"] != "read_status" || r.current["request_attempt"] != 2 {
		t.Fatal("status progress was not restored")
	}
	encoded, _ := json.Marshal(r.steps)
	if strings.Contains(string(encoded), "synthetic-seed") || strings.Contains(string(encoded), "699dbedad126579b6bc0ebb91eaae8d7af3548b5") {
		t.Fatal("ACW cookie leaked into progress")
	}
}

func TestPublicStatusPreservesACWLimitsAndRequestBoundaries(t *testing.T) {
	for _, scenario := range []struct {
		mode, reason, outcome string
		attempts              int
	}{
		{"limit", "acw_challenge_limit", "blocked", 3},
		{"no-cookie-context", "acw_cookie_context_missing", "blocked", 1},
		{"unknown-template", "acw_challenge_unsupported", "blocked", 1},
		{"cloudflare", "interactive_verification_required", "blocked", 1},
		{"rate-limit", "rate_limited", "rate_limited", 1},
		{"other-provider", "acw_challenge_unsupported", "blocked", 1},
		{"post", "acw_challenge_requires_confirmation", "uncertain", 1},
	} {
		t.Run(scenario.mode, func(t *testing.T) {
			r, store, requests := testRuntime(func(*http.Request) (*http.Response, error) {
				html := acwFixture(t)
				if scenario.mode == "unknown-template" {
					html = strings.Replace(html, "function a0i()", "function unknown()", 1)
				}
				if scenario.mode == "cloudflare" {
					return response(200, html, "Content-Type", "text/html", "cf-mitigated", "challenge"), nil
				}
				if scenario.mode == "rate-limit" {
					return response(429, html, "Content-Type", "text/html"), nil
				}
				cookie := "seed=synthetic; Path=/; Secure"
				if scenario.mode == "no-cookie-context" {
					cookie = ""
				}
				return response(200, html, "Content-Type", "text/html", "Set-Cookie", cookie), nil
			})
			account := testAccount()
			if scenario.mode == "other-provider" {
				account = testAgent()
			}
			c, err := r.client(account)
			if err != nil {
				t.Fatal(err)
			}
			defer c.client.CloseIdleConnections()
			method := http.MethodGet
			if scenario.mode == "post" {
				method = http.MethodPost
			}
			r.stage("read_status")
			_, err = r.request(context.Background(), c, method, "/api/status", nil, "")
			var rejected *failure
			if !errors.As(err, &rejected) || rejected.reason != scenario.reason || rejected.outcome != scenario.outcome {
				t.Fatalf("unexpected rejection: %v", err)
			}
			if len(*requests) != scenario.attempts || store.loads != 0 || store.saves != 0 {
				t.Fatal("status request exceeded its permitted attempts")
			}
		})
	}
}

func TestACWKnownVectorAndClosedTemplate(t *testing.T) {
	html := acwFixture(t)
	value, ok := SolveACW(html)
	if !ok || value != "699dbedad126579b6bc0ebb91eaae8d7af3548b5" {
		t.Fatalf("known vector %q/%v", value, ok)
	}
	arg := "B8B78DDA1D5CD2598AAEE9DD6975913AA490BAE3"
	zero := strings.ReplaceAll(html, arg, strings.Repeat("0", 40))
	if value, ok := SolveACW(zero); !ok || value != "3000176000856006061501533003690027800375" {
		t.Fatalf("variable arg failed %q/%v", value, ok)
	}
	for _, bad := range []string{html + "<script>evil()</script>", strings.Replace(html, "function a0i()", "function unknown()", 1), strings.ReplaceAll(html, arg, strings.Repeat("F", 39)), strings.Replace(html, "acw_sc__v2", "other_cookie", 1), strings.Repeat("x", 20000) + html, `<html><script>var arg1='` + arg + `';document.cookie='acw_sc__v2=x';</script></html>`, strings.Replace(html, "</script>", ";fetch('/api/user/sign_in',{method:'POST'});</script>", 1)} {
		if _, ok := SolveACW(bad); ok {
			t.Fatal("accepted modified challenge")
		}
	}
}
