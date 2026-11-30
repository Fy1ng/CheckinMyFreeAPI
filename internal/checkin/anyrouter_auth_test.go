package checkin

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
)

func bearerSessionFixture(token, sid, refresh string, userID int) *http.Response {
	body := fmt.Sprintf(`{"success":true,"data":{"access_token":%q,"token_type":"Bearer","user":{"id":%d,"username":"alice"},"session":{"sid":%q}}}`, token, userID, sid)
	if refresh == "" {
		return response(200, body)
	}
	return response(200, body, "Set-Cookie", "new_api_refresh="+refresh+"; Path=/api/user/auth; Secure; HttpOnly")
}

func assertBearerRequest(t *testing.T, req *http.Request, token string) {
	t.Helper()
	if req.URL.Host != "anyrouter.top" || req.Header.Get("Authorization") != "Bearer "+token ||
		req.Header.Get("New-API-User") != "" || strings.Contains(req.Header.Get("Cookie"), anyRefreshCookie) {
		t.Fatalf("unexpected authentication for %s %s", req.Method, req.URL.Path)
	}
}

func TestAnyBearerLoginCheckinAndRotateForBalance(t *testing.T) {
	token := "fixture.access.token"
	r, sessions, requests := testRuntime(func(req *http.Request) (*http.Response, error) {
		switch req.Method + " " + req.URL.Path {
		case "POST /api/user/login":
			if req.Header.Get("Authorization") != "" || req.Header.Get("Cookie") != "" {
				t.Fatal("login inherited a credential")
			}
			return bearerSessionFixture(token, "fixture-session", "fixture-original", 42), nil
		case "POST /api/user/auth/refresh":
			if req.Header.Get("Cookie") != "new_api_refresh=fixture-original" ||
				req.Header.Get("Origin") != "https://anyrouter.top" ||
				req.Header.Get("X-Auth-Session") != "fixture-session" ||
				req.Header.Get("Authorization") != "" {
				t.Fatal("wrong authentication for refresh")
			}
			token = "fixture.next.token"
			return bearerSessionFixture(token, "fixture-session", "fixture-rotated", 42), nil
		case "GET /api/user/self":
			assertBearerRequest(t, req, token)
			return user(""), nil
		case "GET /api/user/checkin":
			assertBearerRequest(t, req, token)
			return response(200, `{"success":true,"data":{"enabled":true,"stats":{"checked_in_today":false}}}`), nil
		case "POST /api/user/checkin":
			assertBearerRequest(t, req, token)
			if req.Body != nil && req.Body != http.NoBody {
				b, err := io.ReadAll(req.Body)
				if err != nil || len(b) != 0 {
					t.Fatal("current check-in should send an empty body")
				}
			}
			return response(200, `{"success":true,"data":{"quota_awarded":750000}}`), nil
		default:
			t.Fatalf("unexpected request: %s %s", req.Method, req.URL.Path)
			return nil, nil
		}
	})

	account := testPassword()
	account["api_user"] = ""
	result := runTest(r, account)
	assertReason(t, result, "success", "checkin_verified")
	if result["reward"] != float64(1.5) || sessions.saves != 1 {
		t.Fatal("unexpected reward or missing encrypted session save")
	}
	balance := r.Balance(context.Background(), account, nil)
	assertReason(t, balance, "success", "balance_refreshed")
	var calls []string
	for _, req := range *requests {
		calls = append(calls, req.Method+" "+req.URL.Path)
	}
	wantCalls := []string{"POST /api/user/login", "GET /api/user/self", "GET /api/user/checkin", "POST /api/user/checkin", "GET /api/user/self", "POST /api/user/auth/refresh", "GET /api/user/self"}
	if !reflect.DeepEqual(calls, wantCalls) || sessions.saves != 2 {
		t.Fatalf("unexpected requests or saves: %v (%d)", calls, sessions.saves)
	}
	state := sessions.data["a"+AccountBinding(account, r.Config)]
	if state["auth_session_id"] != "fixture-session" || state["api_user"] != "42" || state["access_token"] != nil {
		t.Fatal("incorrect saved session metadata")
	}
	cookies := state["cookies"].([]map[string]any)
	if len(cookies) != 1 || cookies[0]["value"] != "fixture-rotated" || cookies[0]["path"] != anyCookiePath {
		t.Fatal("refresh cookie did not rotate in storage")
	}
	output, _ := json.Marshal([]Document{result, balance})
	for _, fixture := range []string{"fixture.access.token", "fixture.next.token", "fixture-rotated", "fixture-session"} {
		if strings.Contains(string(output), fixture) {
			t.Fatal("private auth data leaked into run results")
		}
	}
}

func TestAnyImportedRefreshCookieUsesHistoryWithoutPostingAgain(t *testing.T) {
	r, sessions, requests := testRuntime(func(req *http.Request) (*http.Response, error) {
		if req.URL.Path == anyRefreshPath {
			if req.Method != "POST" || req.Header.Get("Cookie") != "new_api_refresh=fixture-import" || req.Header.Get("X-Auth-Session") != "" {
				t.Fatal("invalid first refresh")
			}
			return bearerSessionFixture("fixture.access.token", "fixture-session", "fixture-new", 42), nil
		}
		if req.Method != "GET" {
			t.Fatal("already checked-in account attempted a second check-in")
		}
		assertBearerRequest(t, req, "fixture.access.token")
		if req.URL.Path == anySelfPath {
			return user(""), nil
		}
		if req.URL.Path != anyCheckinPath {
			t.Fatal("unexpected read")
		}
		return response(200, `{"success":true,"data":{"enabled":true,"stats":{"checked_in_today":true}}}`), nil
	})
	account := testAccount()
	account["cookies"] = "new_api_refresh=fixture-import"
	result := runTest(r, account)
	assertReason(t, result, "already_checked_in", "already_checked_in")
	if sessions.saves != 1 || len(*requests) != 3 || result["reward"] != nil {
		t.Fatal("unexpected writes for already checked-in account")
	}
}

func TestAnyBearerRejectsPartialLoginAndUnexpectedIdentity(t *testing.T) {
	tests := []struct {
		name string
		resp func() *http.Response
		want string
	}{
		{"mismatch", func() *http.Response { return bearerSessionFixture("fixture.token", "fixture-session", "", 43) }, "account_identity_mismatch"},
		{"invalid token", func() *http.Response { return bearerSessionFixture("invalid fixture token", "fixture-session", "", 42) }, "invalid_login_session"},
		{"manual verification", func() *http.Response {
			return response(200, `{"success":true,"data":{"flow_token":"fixture-verification-flow"}}`)
		}, "login_verification_required"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r, sessions, requests := testRuntime(func(req *http.Request) (*http.Response, error) { return tt.resp(), nil })
			assertReason(t, runTest(r, testPassword()), "needs_credentials", tt.want)
			if sessions.saves != 0 || len(*requests) != 1 || (*requests)[0].URL.Path != "/api/user/login" {
				t.Fatal("continued without a verified login")
			}
		})
	}
}

func TestAnyBearerUnknownStatusNeverSubmitsCheckin(t *testing.T) {
	r, sessions, requests := testRuntime(func(req *http.Request) (*http.Response, error) {
		switch req.URL.Path {
		case "/api/user/login":
			return bearerSessionFixture("fixture.token", "fixture-session", "", 42), nil
		case anySelfPath:
			assertBearerRequest(t, req, "fixture.token")
			return user(""), nil
		default:
			if req.Method != "GET" || req.URL.Path != anyCheckinPath {
				t.Fatal("sent a check-in with unconfirmed state")
			}
			return response(200, `{"success":true,"data":{"enabled":true,"stats":{"checked_in_today":"false"}}}`), nil
		}
	})
	assertReason(t, runTest(r, testPassword()), "failed", "checkin_status_unavailable")
	if sessions.saves != 0 || len(*requests) != 3 {
		t.Fatal("unexpected session or check-in mutation")
	}
}

func TestAnyBearerPreservesRotatedCookieIfAccountReadFails(t *testing.T) {
	r, sessions, requests := testRuntime(func(req *http.Request) (*http.Response, error) {
		if req.URL.Path == anyRefreshPath {
			return bearerSessionFixture("fixture.token", "fixture-session", "fixture-rotated", 42), nil
		}
		return nil, io.ErrUnexpectedEOF
	})
	account := testAccount()
	account["cookies"] = "new_api_refresh=fixture-import"
	result := r.Balance(context.Background(), account, nil)
	assertReason(t, result, "failed", "network_error")
	if sessions.saves != 1 || len(*requests) != 2 {
		t.Fatal("failed read must not discard the replacement refresh cookie")
	}
}

func TestAccountClientNegotiatesHTTP11WithHTTP2CapableServer(t *testing.T) {
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, r.Proto)
	}))
	server.EnableHTTP2 = true
	server.StartTLS()
	defer server.Close()

	c, err := New(Document{}, nil).client(testAccount())
	if err != nil {
		t.Fatal(err)
	}
	transport := c.client.Transport.(*http.Transport)
	if transport.TLSClientConfig == nil {
		transport.TLSClientConfig = &tls.Config{}
	}
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	transport.TLSClientConfig.RootCAs = roots

	response, err := c.client.Get(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	if err != nil || string(body) != "HTTP/1.1" {
		t.Fatalf("unexpected HTTP protocol %q (%v)", body, err)
	}
}
