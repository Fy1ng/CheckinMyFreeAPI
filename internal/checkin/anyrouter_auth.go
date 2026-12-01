package checkin

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"regexp"
	"strings"
)

const (
	anySelfPath      = "/api/user/self"
	anyCheckinPath   = "/api/user/checkin"
	anyCookiePath    = "/api/user/auth"
	anyRefreshPath   = anyCookiePath + "/refresh"
	anyRefreshCookie = "new_api_refresh"
)

var bearerPattern = regexp.MustCompile(`^[A-Za-z0-9._~+/-]+=*$`)
var authSessionPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{1,128}$`)

func (c *accountClient) hasAnyRefresh() bool {
	target := c.origin.ResolveReference(&url.URL{Path: anyRefreshPath})
	for _, cookie := range c.jar.Cookies(target) {
		if cookie.Name == anyRefreshCookie && cookie.Value != "" {
			return true
		}
	}
	return false
}

func (c *accountClient) acceptBearer(data Document, expectedID string) (string, error) {
	token := text(data["access_token"])
	userID := uid(object(data["user"])["id"])
	sessionID := text(object(data["session"])["sid"])
	if len(token) == 0 || len(token) > 8192 || !bearerPattern.MatchString(token) ||
		!strings.EqualFold(text(data["token_type"]), "Bearer") || userID == "" || !authSessionPattern.MatchString(sessionID) {
		return "", fail("needs_credentials", "invalid_login_session")
	}
	if expectedID != "" && userID != expectedID || c.authSessionID != "" && sessionID != c.authSessionID {
		return "", fail("needs_credentials", "account_identity_mismatch")
	}
	c.bearer, c.authSessionID = token, sessionID
	return userID, nil
}

func (r *Runtime) refreshAnySession(ctx context.Context, c *accountClient, account Document, expectedID string) (string, error) {
	r.stage("refresh_session")
	payload, err := r.request(ctx, c, http.MethodPost, anyRefreshPath, nil, "")
	if err != nil {
		return "", err
	}
	if payload["success"] != true {
		return "", fail("needs_credentials", "invalid_login_session")
	}
	data := object(payload["data"])
	userID, err := c.acceptBearer(data, expectedID)
	if err != nil {
		return "", err
	}
	// Persist the authenticated replacement before any additional network
	// request. The old cookie may no longer be valid after a refresh.
	if _, err = verify(Document{"success": true, "data": data["user"]}, account, userID); err != nil {
		return "", err
	}
	if err = r.saveAnyBearer(c, account, userID); err != nil {
		return "", err
	}
	return userID, nil
}

func (r *Runtime) loginAny(ctx context.Context, c *accountClient, account Document, expectedID string) (string, error) {
	username, password := text(account["username"]), text(account["password"])
	if username == "" || password == "" {
		return "", fail("needs_credentials", "username_and_password_required")
	}
	c.jar = newTrackedJar()
	c.client.Jar = c.jar
	c.authSessionID = ""
	r.stage("password_login")
	login, err := r.request(ctx, c, http.MethodPost, "/api/user/login", Document{"username": username, "password": password}, "")
	if err != nil {
		return "", err
	}
	if login["success"] != true {
		return "", fail("needs_credentials", "password_login_rejected")
	}
	data := object(login["data"])
	if text(data["flow_token"]) != "" || boolean(data["requires_2fa"]) {
		return "", fail("needs_credentials", "login_verification_required")
	}
	for _, field := range []string{"access_token", "token_type", "access_expires_at", "session"} {
		if _, present := data[field]; present {
			return c.acceptBearer(data, expectedID)
		}
	}
	loginID := uid(data["id"])
	if loginID != "" && expectedID != "" && loginID != expectedID {
		return "", fail("needs_credentials", "account_identity_mismatch")
	}
	if expectedID != "" {
		return expectedID, nil
	}
	if loginID == "" {
		return "", fail("needs_credentials", "login_identity_unverified")
	}
	return loginID, nil
}

func (r *Runtime) anyAuthenticatedUser(ctx context.Context, c *accountClient, account Document, readOnly bool) (Document, error) {
	r.stage("load_session")
	state, err := r.load(account)
	if err != nil {
		return nil, err
	}
	userID := uid(account["api_user"])
	usingCookie := account["auth_type"] == "cookie"
	if state != nil {
		savedID := uid(state["api_user"])
		if savedID == "" {
			return nil, fail("failed", "invalid_saved_session")
		}
		if userID != "" && savedID != userID {
			return nil, fail("needs_credentials", "account_identity_mismatch")
		}
		userID = savedID
		if err = c.cookies(state["cookies"], true); err != nil {
			return nil, err
		}
	} else if usingCookie {
		if userID == "" {
			return nil, fail("needs_credentials", "cookie_user_id_required")
		}
		if err = c.cookies(account["cookies"], false); err != nil {
			return nil, err
		}
	} else if readOnly {
		return nil, fail("needs_credentials", "balance_session_required")
	}

	if state != nil || usingCookie {
		var user Document
		existingID := userID
		if c.hasAnyRefresh() {
			if sid, present := state["auth_session_id"]; present {
				s, ok := sid.(string)
				if !ok || s != "" && !authSessionPattern.MatchString(s) {
					return nil, fail("failed", "invalid_saved_session")
				}
				c.authSessionID = s
			}
			r.stage("read_status")
			status, statusErr := r.request(ctx, c, http.MethodGet, "/api/status", nil, "")
			if statusErr != nil {
				return nil, statusErr
			}
			if status["success"] != true {
				return nil, fail("failed", "site_status_unavailable")
			}
			userID, err = r.refreshAnySession(ctx, c, account, existingID)
		} else if readOnly && len(c.jar.Cookies(c.origin.ResolveReference(&url.URL{Path: anySelfPath}))) == 0 {
			return nil, fail("needs_credentials", "balance_session_required")
		}
		if err == nil {
			user, err = r.verifyAnyUser(ctx, c, account, userID, readOnly)
		}
		if err == nil {
			return user, nil
		}
		r.update(Document{"state": "failed"})
		var rejection *failure
		if readOnly || usingCookie || c.bearer != "" || !errors.As(err, &rejection) || rejection.reason != "credentials_rejected" {
			return nil, err
		}
		userID = existingID
	}

	userID, err = r.loginAny(ctx, c, account, userID)
	if err != nil {
		return nil, err
	}
	user, err := r.verifyAnyUser(ctx, c, account, userID, readOnly)
	if err != nil {
		return nil, err
	}
	if err = r.saveAnyBearer(c, account, userID); err != nil {
		return nil, err
	}
	return user, nil
}

func (r *Runtime) verifyAnyUser(ctx context.Context, c *accountClient, account Document, userID string, readOnly bool) (Document, error) {
	stage := "verify_identity"
	if readOnly {
		stage = "read_balance"
	}
	r.stage(stage)
	payload, err := r.request(ctx, c, http.MethodGet, anySelfPath, nil, userID)
	if err != nil {
		return nil, err
	}
	return verify(payload, account, userID)
}

func (r *Runtime) saveAnyBearer(c *accountClient, account Document, userID string) error {
	if c.bearer != "" && c.hasAnyRefresh() {
		r.stage("save_session")
		return r.save(c, account, userID)
	}
	return nil
}

func (r *Runtime) anyCheckinStatus(ctx context.Context, c *accountClient) (bool, error) {
	r.stage("read_checkin_status")
	payload, err := r.request(ctx, c, http.MethodGet, anyCheckinPath, nil, "")
	if err != nil {
		return false, err
	}
	data := object(payload["data"])
	checked, valid := object(data["stats"])["checked_in_today"].(bool)
	if payload["success"] != true || data["enabled"] != true || !valid {
		return false, fail("failed", "checkin_status_unavailable")
	}
	return checked, nil
}
