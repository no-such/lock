package lock

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/caddyserver/caddy/v2/caddyconfig/httpcaddyfile"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp/caddyauth"
)

const (
	testPass = "correct-horse-battery-staple"
	testTOTP = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"
)

func newTestLock(t *testing.T, pw, totp string) (*Lock, *time.Time) {
	t.Helper()
	l := &Lock{Password: pw, TOTP: totp}
	if err := l.Provision(caddy.Context{}); err != nil {
		t.Fatalf("Provision: %v", err)
	}
	now := time.Unix(1_700_000_000, 0)
	l.st.now = func() time.Time { return now }
	return l, &now
}

func doReq(l *Lock, r *http.Request, next caddyhttp.Handler) *httptest.ResponseRecorder {
	if next == nil {
		next = caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("UPSTREAM:" + r.URL.RequestURI()))
			return nil
		})
	}
	rec := httptest.NewRecorder()
	if err := l.ServeHTTP(rec, r, next); err != nil {
		panic(err)
	}
	return rec
}

func httpsReq(method, target string, body string) *http.Request {
	req := httptest.NewRequest(method, target, strings.NewReader(body))
	req.Host = "portal.example.com"
	req.TLS = &tls.ConnectionState{}
	return req
}

func loginForm(pw, totp string) string {
	v := url.Values{"_lock": {"1"}, "password": {pw}}
	if totp != "" {
		v.Set("totp", totp)
	}
	return v.Encode()
}

func TestPasswordModesAndValidation(t *testing.T) {
	// Plaintext password
	l, _ := newTestLock(t, testPass, "")
	if !l.st.verifyPw(testPass) || l.st.verifyPw("wrong-password-12345") {
		t.Fatal("plaintext verification failed")
	}

	// Caddy native Argon2id hash (real output of `caddy hash-password --algorithm argon2id` for "antitiming")
	l, _ = newTestLock(t, string((caddyauth.Argon2idHash{}).FakeHash()), "")
	if !l.st.verifyPw("antitiming") || l.st.verifyPw("wrong-password-12345") {
		t.Fatal("argon2id verification failed")
	}

	// Caddy native Bcrypt hash
	bcryptHash, err := (caddyauth.BcryptHash{}).Hash([]byte(testPass))
	if err != nil {
		t.Fatalf("bcrypt hash: %v", err)
	}
	l, _ = newTestLock(t, string(bcryptHash), "")
	if !l.st.verifyPw(testPass) || l.st.verifyPw("wrong-password-12345") {
		t.Fatal("bcrypt verification failed")
	}

	// Validation failures
	for _, tc := range []struct {
		name, pw, totp string
	}{
		{"empty password", "", ""},
		{"short plaintext", "short", ""},
		{"bad argon2id", "$argon2id$broken", ""},
		{"bad bcrypt", "$2a$14$broken", ""},
		{"bad totp base32", testPass, "!!!not-base32!!!"},
		{"short totp", testPass, "JBSWY3DP"},
	} {
		l := &Lock{Password: tc.pw, TOTP: tc.totp}
		if err := l.Provision(caddy.Context{}); err == nil {
			t.Errorf("%s: expected Provision error", tc.name)
		}
	}
}

func TestFullLoginTOTPReplayAndLogoutFlow(t *testing.T) {
	l, now := newTestLock(t, testPass, testTOTP)

	// Unauthenticated API/non-nav -> 401
	apiReq := httpsReq(http.MethodGet, "/api/data", "")
	apiReq.Header.Set("Sec-Fetch-Mode", "cors")
	apiReq.Header.Set("Accept", "*/*")
	if rec := doReq(l, apiReq, nil); rec.Code != http.StatusUnauthorized {
		t.Fatalf("API unauth status = %d, want 401", rec.Code)
	}

	// Unauthenticated GET /__lock/logout -> zero-leak 200 login page (not 405!)
	navReq := httpsReq(http.MethodGet, "/__lock/logout", "")
	navReq.Header.Set("Sec-Fetch-Mode", "navigate")
	navReq.Header.Set("Sec-Fetch-Dest", "document")
	rec := doReq(l, navReq, nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `name="totp"`) {
		t.Fatalf("nav login status=%d, expected 200 with TOTP input", rec.Code)
	}
	if rec.Header().Get("Content-Security-Policy") != loginCSP {
		t.Fatalf("unexpected CSP: %q", rec.Header().Get("Content-Security-Policy"))
	}

	// Optional title is HTML-escaped in <title> and <h1>
	lt := &Lock{Password: testPass, Title: `Portal <"1">`}
	if err := lt.Provision(caddy.Context{}); err != nil {
		t.Fatalf("Provision with title: %v", err)
	}
	recTitle := doReq(lt, navReq, nil)
	if !strings.Contains(recTitle.Body.String(), `<title>Portal &lt;&#34;1&#34;&gt;</title>`) ||
		!strings.Contains(recTitle.Body.String(), `<h1>Portal &lt;&#34;1&#34;&gt;</h1>`) {
		t.Fatalf("expected escaped title in HTML: %s", recTitle.Body.String())
	}

	// Cross-site POST -> 403 before auth
	csrfReq := httpsReq(http.MethodPost, "/admin/d/1?tab=1", loginForm(testPass, totpAt(l.st.totpSecret, now.Unix()/30)))
	csrfReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	csrfReq.Header.Set("Sec-Fetch-Site", "cross-site")
	if rec := doReq(l, csrfReq, nil); rec.Code != http.StatusForbidden {
		t.Fatalf("cross-site POST = %d, want 403", rec.Code)
	}

	// Valid login directly on target URL -> 303 back to same URL + __Host-sid cookie
	code := totpAt(l.st.totpSecret, now.Unix()/30)
	postReq := httpsReq(http.MethodPost, "/admin/d/1?tab=1", loginForm(testPass, code))
	postReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	postReq.Header.Set("Sec-Fetch-Site", "same-origin")
	rec = doReq(l, postReq, nil)
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/admin/d/1?tab=1" {
		t.Fatalf("login redirect: code=%d loc=%q", rec.Code, rec.Header().Get("Location"))
	}
	cookies := rec.Result().Cookies()
	if len(cookies) != 1 || cookies[0].Name != sessionCookie || !cookies[0].Secure || !cookies[0].HttpOnly {
		t.Fatalf("unexpected cookies: %+v", cookies)
	}
	sid := cookies[0]

	// Replay same TOTP code in same window -> 401
	replayReq := httpsReq(http.MethodPost, "/", loginForm(testPass, code))
	replayReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	replayReq.Header.Set("Sec-Fetch-Site", "same-origin")
	if rec := doReq(l, replayReq, nil); rec.Code != http.StatusUnauthorized {
		t.Fatalf("TOTP replay = %d, want 401", rec.Code)
	}

	// Authenticated request reaches upstream
	authReq := httpsReq(http.MethodGet, "/admin/d/1?tab=1", "")
	authReq.AddCookie(sid)
	rec = doReq(l, authReq, nil)
	if rec.Code != http.StatusOK || rec.Body.String() != "UPSTREAM:/admin/d/1?tab=1" {
		t.Fatalf("authed upstream: code=%d body=%q", rec.Code, rec.Body.String())
	}

	// WebSocket same-origin allowed, cross-origin rejected
	wsOK := httpsReq(http.MethodGet, "/live/websocket", "")
	wsOK.AddCookie(sid)
	wsOK.Header.Set("Upgrade", "websocket")
	wsOK.Header.Set("Sec-Fetch-Site", "same-origin")
	wsOK.Header.Set("Origin", "https://portal.example.com")
	if rec := doReq(l, wsOK, nil); rec.Code != http.StatusOK {
		t.Fatalf("same-origin WS = %d, want 200", rec.Code)
	}
	wsBad := httpsReq(http.MethodGet, "/live/websocket", "")
	wsBad.AddCookie(sid)
	wsBad.Header.Set("Upgrade", "websocket")
	wsBad.Header.Set("Origin", "https://evil.example.com")
	if rec := doReq(l, wsBad, nil); rec.Code != http.StatusForbidden {
		t.Fatalf("cross-origin WS = %d, want 403", rec.Code)
	}

	// Stateless restart survival: new Lock instance with same secrets accepts the session
	l2, _ := newTestLock(t, testPass, testTOTP)
	if rec := doReq(l2, authReq, nil); rec.Code != http.StatusOK {
		t.Fatalf("session after restart = %d, want 200", rec.Code)
	}

	// Password change invalidates existing sessions
	l3, _ := newTestLock(t, "another-password-12345", testTOTP)
	if rec := doReq(l3, authReq, nil); rec.Code != http.StatusUnauthorized {
		t.Fatalf("session after password rotation = %d, want 401", rec.Code)
	}

	// Logout: cross-site rejected, same-origin fetch -> 204 + clear cookie
	badOut := httpsReq(http.MethodPost, logoutPath, "")
	badOut.Header.Set("Sec-Fetch-Site", "cross-site")
	if rec := doReq(l, badOut, nil); rec.Code != http.StatusForbidden {
		t.Fatalf("cross-site logout = %d, want 403", rec.Code)
	}

	fetchOut := httpsReq(http.MethodPost, logoutPath, "")
	fetchOut.AddCookie(sid)
	fetchOut.Header.Set("Sec-Fetch-Site", "same-origin")
	fetchOut.Header.Set("Sec-Fetch-Mode", "cors")
	rec = doReq(l, fetchOut, nil)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("fetch logout = %d, want 204", rec.Code)
	}
	if cs := rec.Result().Cookies(); len(cs) != 1 || cs[0].Name != sessionCookie || cs[0].MaxAge != -1 {
		t.Fatalf("logout clear cookie = %+v", cs)
	}

	// Logout via browser form nav -> 303 /
	navOut := httpsReq(http.MethodPost, logoutPath, "")
	navOut.Header.Set("Sec-Fetch-Site", "same-origin")
	navOut.Header.Set("Sec-Fetch-Mode", "navigate")
	navOut.Header.Set("Sec-Fetch-Dest", "document")
	rec = doReq(l, navOut, nil)
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/" {
		t.Fatalf("nav logout: code=%d loc=%q", rec.Code, rec.Header().Get("Location"))
	}
}

func TestBruteForceCooldownAndNonLockPost(t *testing.T) {
	l, now := newTestLock(t, testPass, "")

	// Expired SPA JSON POST must return 401 without counting as a brute-force failure
	jsonPost := httpsReq(http.MethodPost, "/api/search/start", `{"x":1}`)
	jsonPost.Header.Set("Content-Type", "application/json")
	if rec := doReq(l, jsonPost, nil); rec.Code != http.StatusUnauthorized {
		t.Fatalf("json POST = %d, want 401", rec.Code)
	}
	if l.st.fails != 0 {
		t.Fatalf("json POST incremented fails to %d", l.st.fails)
	}

	// 4 wrong attempts -> 401; 5th -> 429 with 5s cooldown
	for i := 1; i <= 5; i++ {
		req := httpsReq(http.MethodPost, "/", loginForm("wrong-password-12345", ""))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		rec := doReq(l, req, nil)
		want := http.StatusUnauthorized
		if i == 5 {
			want = http.StatusTooManyRequests
		}
		if rec.Code != want {
			t.Fatalf("attempt %d: code=%d, want %d", i, rec.Code, want)
		}
	}

	// Even valid password is blocked during cooldown
	okReq := httpsReq(http.MethodPost, "/", loginForm(testPass, ""))
	okReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	okReq.Header.Set("Sec-Fetch-Site", "same-origin")
	if rec := doReq(l, okReq, nil); rec.Code != http.StatusTooManyRequests {
		t.Fatalf("during cooldown: code=%d, want 429", rec.Code)
	}

	// After cooldown expires, valid password succeeds and resets counter
	*now = now.Add(6 * time.Second)
	okReq = httpsReq(http.MethodPost, "/", loginForm(testPass, ""))
	okReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	okReq.Header.Set("Sec-Fetch-Site", "same-origin")
	if rec := doReq(l, okReq, nil); rec.Code != http.StatusSeeOther || l.st.fails != 0 {
		t.Fatalf("after cooldown: code=%d fails=%d", rec.Code, l.st.fails)
	}
}

func TestHTTPSModesAndTrustedProxy(t *testing.T) {
	l, _ := newTestLock(t, testPass, "")

	// Plain HTTP GET -> 308 redirect to https
	httpReq := httptest.NewRequest(http.MethodGet, "/admin?a=1", nil)
	httpReq.Host = "app.example.com"
	rec := doReq(l, httpReq, nil)
	if rec.Code != http.StatusPermanentRedirect || rec.Header().Get("Location") != "https://app.example.com/admin?a=1" {
		t.Fatalf("http GET: code=%d loc=%q", rec.Code, rec.Header().Get("Location"))
	}

	// Plain HTTP POST -> 400
	httpPost := httptest.NewRequest(http.MethodPost, "/", nil)
	httpPost.Host = "app.example.com"
	if rec := doReq(l, httpPost, nil); rec.Code != http.StatusBadRequest {
		t.Fatalf("http POST = %d, want 400", rec.Code)
	}

	// Spoofed X-Forwarded-Proto without TrustedProxy -> rejected (308)
	spoof := httptest.NewRequest(http.MethodGet, "/", nil)
	spoof.Host = "app.example.com"
	spoof.Header.Set("X-Forwarded-Proto", "https")
	if rec := doReq(l, spoof, nil); rec.Code != http.StatusPermanentRedirect {
		t.Fatalf("untrusted XFP = %d, want 308", rec.Code)
	}

	// Trusted proxy (cloudflared) with X-Forwarded-Proto: https -> allowed
	ctx := context.WithValue(context.Background(), caddyhttp.VarsCtxKey, map[string]any{
		caddyhttp.TrustedProxyVarKey: true,
	})
	cf := httptest.NewRequest(http.MethodGet, "/", nil).WithContext(ctx)
	cf.Host = "app.example.com"
	cf.Header.Set("X-Forwarded-Proto", "https")
	cf.Header.Set("Accept", "text/html")
	if rec := doReq(l, cf, nil); rec.Code != http.StatusOK {
		t.Fatalf("trusted cloudflared HTTPS = %d, want 200", rec.Code)
	}
}

func TestCaddyfileAdaptAndOrderBeforeRedir(t *testing.T) {
	dir := t.TempDir()
	pwFile := filepath.Join(dir, "pw")
	totpFile := filepath.Join(dir, "totp")
	if err := os.WriteFile(pwFile, []byte("@SlashOrAtPassword123\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(totpFile, []byte(testTOTP+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Verify 1-line directive works with passwords starting with '@' or '/' (no matcher collision)
	// AND verify Caddy places `lock` before `redir`.
	cfgText := "http://app.example.com {\n" +
		"\tredir /admin /admin/ 308\n" +
		"\tlock {file." + pwFile + "} {file." + totpFile + "}\n" +
		"}\n"
	adapter := caddyfile.Adapter{ServerType: httpcaddyfile.ServerType{}}
	out, _, err := adapter.Adapt([]byte(cfgText), nil)
	if err != nil {
		t.Fatalf("Adapt failed: %v", err)
	}
	s := string(out)
	lockIdx := strings.Index(s, `"handler":"lock"`)
	redirIdx := strings.Index(s, `"Location":["/admin/"]`)
	if lockIdx < 0 || redirIdx < 0 || lockIdx > redirIdx {
		t.Fatalf("expected lock before redir in adapted JSON:\n%s", s)
	}

	// Also verify block syntax with optional title
	blockCfg := "http://portal.example.com {\n\tlock {\n\t\tpassword /password-starting-with-slash\n\t\ttitle Portal\n\t}\n}\n"
	out2, _, err := adapter.Adapt([]byte(blockCfg), nil)
	if err != nil {
		t.Fatalf("Adapt block config failed: %v", err)
	}
	var parsed map[string]any
	if err := json.Unmarshal(out2, &parsed); err != nil ||
		!strings.Contains(string(out2), `"/password-starting-with-slash"`) ||
		!strings.Contains(string(out2), `"title":"Portal"`) {
		t.Fatalf("unexpected adapted output: %s", out2)
	}
}
