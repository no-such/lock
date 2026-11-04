package lock

import (
	"crypto/hmac"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"html"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/caddyserver/caddy/v2/caddyconfig/httpcaddyfile"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp/caddyauth"
)

const (
	sessionCookie = "__Host-sid"
	logoutPath    = "/__lock/logout"
	sessionTTL    = 30 * 24 * time.Hour
	maxBodyBytes  = 4096
	minPassLen    = 12
	maxPassLen    = 512
	loginCSP      = "default-src 'none'; style-src 'unsafe-inline'; img-src data:; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"
)

func init() {
	caddy.RegisterModule(Lock{})
	httpcaddyfile.RegisterDirective("lock", parseCaddyfile)
	httpcaddyfile.RegisterDirectiveOrder("lock", httpcaddyfile.Before, "redir")
}

// Lock is a minimal, zero-leak Password + optional TOTP 2FA HTTP handler for Caddy.
type Lock struct {
	Password string `json:"password,omitempty"`
	TOTP     string `json:"totp,omitempty"`
	Title    string `json:"title,omitempty"`

	st *lockState
}

type lockState struct {
	verifyPw   func(string) bool
	totpSecret []byte
	title      string
	signKey    []byte
	cop        *http.CrossOriginProtection
	now        func() time.Time

	mu           sync.Mutex
	fails        int
	lockUntil    time.Time
	lastTOTPStep int64
}

func (Lock) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{
		ID:  "http.handlers.lock",
		New: func() caddy.Module { return new(Lock) },
	}
}

func parseCaddyfile(h httpcaddyfile.Helper) ([]httpcaddyfile.ConfigValue, error) {
	var l Lock
	if err := l.UnmarshalCaddyfile(h.Dispenser); err != nil {
		return nil, err
	}
	return h.NewRoute(nil, &l), nil
}

func (l *Lock) UnmarshalCaddyfile(d *caddyfile.Dispenser) error {
	d.Next() // consume directive name "lock"
	if d.NextArg() {
		l.Password = d.Val()
		if d.NextArg() {
			l.TOTP = d.Val()
		}
		if d.NextArg() {
			return d.ArgErr()
		}
	}
	for d.NextBlock(0) {
		switch d.Val() {
		case "password":
			if !d.Args(&l.Password) {
				return d.ArgErr()
			}
		case "totp":
			if !d.Args(&l.TOTP) {
				return d.ArgErr()
			}
		case "title":
			if !d.Args(&l.Title) {
				return d.ArgErr()
			}
		default:
			return d.Errf("unknown subdirective %q", d.Val())
		}
		if d.NextArg() {
			return d.ArgErr()
		}
	}
	return nil
}

func (l *Lock) Provision(_ caddy.Context) error {
	repl := caddy.NewReplacer()
	pw := strings.TrimRight(repl.ReplaceAll(l.Password, ""), "\r\n")
	if pw == "" {
		return errors.New("lock: password is required")
	}

	verifyPw, err := buildPasswordVerifier(pw)
	if err != nil {
		return err
	}

	var totpSecret []byte
	if rawTOTP := strings.TrimSpace(repl.ReplaceAll(l.TOTP, "")); rawTOTP != "" {
		totpSecret, err = decodeTOTPSecret(rawTOTP)
		if err != nil {
			return err
		}
	}

	title := strings.TrimSpace(repl.ReplaceAll(l.Title, ""))
	if len(title) > 64 {
		return errors.New("lock: title must be at most 64 bytes")
	}

	mac := hmac.New(sha256.New, []byte("lock-session-key-v1"))
	mac.Write([]byte(pw))
	mac.Write([]byte{0})
	mac.Write(totpSecret)

	l.st = &lockState{
		verifyPw:   verifyPw,
		totpSecret: totpSecret,
		title:      html.EscapeString(title),
		signKey:    mac.Sum(nil),
		cop:        http.NewCrossOriginProtection(),
		now:        time.Now,
	}
	return nil
}

func buildPasswordVerifier(pw string) (func(string) bool, error) {
	switch {
	case strings.HasPrefix(pw, "$argon2id$"):
		s := strings.TrimSpace(pw)
		stored := []byte(s)
		if _, key, err := caddyauth.DecodeHash(stored); err != nil || len(key) == 0 ||
			strings.Contains(s, "$m=0,") || strings.Contains(s, ",t=0,") || strings.Contains(s, ",p=0$") {
			return nil, errors.New("lock: invalid argon2id hash")
		}
		var h caddyauth.Argon2idHash
		return func(in string) bool {
			if len(in) == 0 || len(in) > maxPassLen {
				return false
			}
			ok, err := h.Compare(stored, []byte(in))
			return err == nil && ok
		}, nil

	case strings.HasPrefix(pw, "$2a$"), strings.HasPrefix(pw, "$2b$"), strings.HasPrefix(pw, "$2y$"):
		stored := []byte(strings.TrimSpace(pw))
		var h caddyauth.BcryptHash
		if _, err := h.Compare(stored, nil); err != nil {
			return nil, fmt.Errorf("lock: invalid bcrypt hash: %w", err)
		}
		return func(in string) bool {
			if len(in) == 0 || len(in) > maxPassLen {
				return false
			}
			ok, err := h.Compare(stored, []byte(in))
			return err == nil && ok
		}, nil

	default:
		if len(pw) < minPassLen || len(pw) > maxPassLen {
			return nil, fmt.Errorf("lock: plaintext password length must be %d..%d", minPassLen, maxPassLen)
		}
		digest := sha256.Sum256([]byte(pw))
		return func(in string) bool {
			if len(in) == 0 || len(in) > maxPassLen {
				return false
			}
			sum := sha256.Sum256([]byte(in))
			return subtle.ConstantTimeCompare(digest[:], sum[:]) == 1
		}, nil
	}
}

func decodeTOTPSecret(raw string) ([]byte, error) {
	cleaned := strings.NewReplacer(" ", "", "\t", "", "-", "").Replace(strings.ToUpper(raw))
	cleaned = strings.TrimRight(cleaned, "=")
	secret, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(cleaned)
	if err != nil {
		return nil, fmt.Errorf("lock: invalid base32 totp secret: %w", err)
	}
	if len(secret) < 16 {
		return nil, errors.New("lock: totp secret must be at least 128 bits")
	}
	return secret, nil
}

func (l *Lock) ServeHTTP(w http.ResponseWriter, r *http.Request, next caddyhttp.Handler) error {
	if !isHTTPS(r) {
		setGateHeaders(w)
		if (r.Method == http.MethodGet || r.Method == http.MethodHead) && isSafeHost(r.Host) {
			http.Redirect(w, r, "https://"+r.Host+safePath(r.URL.RequestURI()), http.StatusPermanentRedirect)
			return nil
		}
		w.WriteHeader(http.StatusBadRequest)
		return nil
	}

	if r.Method == http.MethodPost && r.URL.Path == logoutPath {
		return l.handleLogout(w, r)
	}

	if c, err := r.Cookie(sessionCookie); err == nil && l.st.verifySession(c.Value) {
		if r.Header.Get("Upgrade") != "" && !isSameOriginWS(r) {
			setGateHeaders(w)
			w.WriteHeader(http.StatusForbidden)
			return nil
		}
		return next.ServeHTTP(w, r)
	}

	if r.Method == http.MethodPost {
		return l.handleLoginPost(w, r)
	}

	if (r.Method == http.MethodGet || r.Method == http.MethodHead) && isBrowserNav(r) {
		l.renderLogin(w, r, http.StatusOK, 0)
		return nil
	}

	setGateHeaders(w)
	w.WriteHeader(http.StatusUnauthorized)
	return nil
}

func (l *Lock) handleLogout(w http.ResponseWriter, r *http.Request) error {
	setGateHeaders(w)
	if err := l.st.cop.Check(r); err != nil {
		w.WriteHeader(http.StatusForbidden)
		return nil
	}
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookie,
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteLaxMode,
	})
	if isBrowserNav(r) {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return nil
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

func (l *Lock) handleLoginPost(w http.ResponseWriter, r *http.Request) error {
	ct := strings.ToLower(r.Header.Get("Content-Type"))
	if !strings.HasPrefix(ct, "application/x-www-form-urlencoded") {
		setGateHeaders(w)
		w.WriteHeader(http.StatusUnauthorized)
		return nil
	}
	if err := l.st.cop.Check(r); err != nil {
		setGateHeaders(w)
		w.WriteHeader(http.StatusForbidden)
		return nil
	}

	r.Body = http.MaxBytesReader(w, r.Body, maxBodyBytes)
	if err := r.ParseForm(); err != nil {
		l.renderLogin(w, r, http.StatusBadRequest, 0)
		return nil
	}
	if r.PostForm.Get("_lock") != "1" {
		if isBrowserNav(r) {
			l.renderLogin(w, r, http.StatusOK, 0)
			return nil
		}
		setGateHeaders(w)
		w.WriteHeader(http.StatusUnauthorized)
		return nil
	}

	if !l.st.mu.TryLock() {
		l.renderLogin(w, r, http.StatusTooManyRequests, 5)
		return nil
	}
	defer l.st.mu.Unlock()

	now := l.st.now()
	if l.st.lockUntil.After(now) {
		wait := int(l.st.lockUntil.Sub(now).Seconds()) + 1
		l.renderLogin(w, r, http.StatusTooManyRequests, wait)
		return nil
	}

	pwOK := l.st.verifyPw(r.PostForm.Get("password"))
	step, totpOK := l.st.matchTOTP(r.PostForm.Get("totp"), now)
	if !pwOK || !totpOK {
		l.st.fails++
		if l.st.fails >= 5 {
			cooldown := min(time.Duration(l.st.fails-4)*5*time.Second, 60*time.Second)
			l.st.lockUntil = now.Add(cooldown)
			l.renderLogin(w, r, http.StatusTooManyRequests, int(cooldown/time.Second))
			return nil
		}
		l.renderLogin(w, r, http.StatusUnauthorized, 0)
		return nil
	}

	l.st.fails = 0
	l.st.lockUntil = time.Time{}
	if len(l.st.totpSecret) > 0 {
		l.st.lastTOTPStep = step
	}

	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookie,
		Value:    l.st.issueSession(now),
		Path:     "/",
		MaxAge:   int(sessionTTL / time.Second),
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteLaxMode,
	})
	setGateHeaders(w)
	http.Redirect(w, r, safePath(r.URL.RequestURI()), http.StatusSeeOther)
	return nil
}

func (s *lockState) matchTOTP(code string, now time.Time) (int64, bool) {
	if len(s.totpSecret) == 0 {
		return 0, true
	}
	cleaned := strings.NewReplacer(" ", "", "\t", "", "-", "").Replace(code)
	if len(cleaned) != 6 {
		return 0, false
	}
	for i := range 6 {
		if cleaned[i] < '0' || cleaned[i] > '9' {
			return 0, false
		}
	}
	cur := now.Unix() / 30
	for _, step := range [3]int64{cur - 1, cur, cur + 1} {
		if step <= s.lastTOTPStep {
			continue
		}
		if subtle.ConstantTimeCompare([]byte(totpAt(s.totpSecret, step)), []byte(cleaned)) == 1 {
			return step, true
		}
	}
	return 0, false
}

func totpAt(secret []byte, step int64) string {
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], uint64(step))
	mac := hmac.New(sha1.New, secret)
	mac.Write(msg[:])
	sum := mac.Sum(nil)
	off := sum[len(sum)-1] & 0x0f
	code := (uint32(sum[off]&0x7f)<<24 | uint32(sum[off+1])<<16 | uint32(sum[off+2])<<8 | uint32(sum[off+3])) % 1_000_000
	return fmt.Sprintf("%06d", code)
}

func (s *lockState) issueSession(now time.Time) string {
	iat := strconv.FormatInt(now.Unix(), 10)
	return iat + "." + base64.RawURLEncoding.EncodeToString(s.signSession(iat))
}

func (s *lockState) verifySession(tok string) bool {
	if len(tok) > 128 {
		return false
	}
	iatStr, sigB64, ok := strings.Cut(tok, ".")
	if !ok {
		return false
	}
	iat, err := strconv.ParseInt(iatStr, 10, 64)
	if err != nil {
		return false
	}
	now := s.now().Unix()
	if iat <= 0 || iat > now+60 || now-iat >= int64(sessionTTL/time.Second) {
		return false
	}
	sig, err := base64.RawURLEncoding.DecodeString(sigB64)
	if err != nil || len(sig) != sha256.Size {
		return false
	}
	return hmac.Equal(sig, s.signSession(iatStr))
}

func (s *lockState) signSession(iat string) []byte {
	mac := hmac.New(sha256.New, s.signKey)
	mac.Write([]byte("sid:"))
	mac.Write([]byte(iat))
	return mac.Sum(nil)
}

func isHTTPS(r *http.Request) bool {
	if r.TLS != nil {
		return true
	}
	trusted, _ := caddyhttp.GetVar(r.Context(), caddyhttp.TrustedProxyVarKey).(bool)
	return trusted && strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https")
}

func isSameOriginWS(r *http.Request) bool {
	if sfs := r.Header.Get("Sec-Fetch-Site"); sfs != "" && sfs != "same-origin" {
		return false
	}
	if orig := r.Header.Get("Origin"); orig != "" {
		o := strings.TrimSuffix(strings.ToLower(orig), ":443")
		h := strings.TrimSuffix(strings.ToLower(r.Host), ":443")
		if o != "https://"+h {
			return false
		}
	}
	return true
}

func isBrowserNav(r *http.Request) bool {
	if r.Header.Get("Upgrade") != "" {
		return false
	}
	if mode := r.Header.Get("Sec-Fetch-Mode"); mode != "" {
		return mode == "navigate" && r.Header.Get("Sec-Fetch-Dest") == "document"
	}
	return strings.Contains(strings.ToLower(r.Header.Get("Accept")), "text/html")
}

func isSafeHost(host string) bool {
	return host != "" && !strings.ContainsAny(host, "/\\@\r\n \t")
}

func safePath(target string) string {
	if !strings.HasPrefix(target, "/") || strings.HasPrefix(target, "//") || strings.HasPrefix(target, "/\\") || strings.ContainsAny(target, "\r\n") {
		return "/"
	}
	return target
}

func setGateHeaders(w http.ResponseWriter) {
	h := w.Header()
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	h.Set("X-Robots-Tag", "noindex, nofollow")
	h.Set("Referrer-Policy", "no-referrer")
}

func (l *Lock) renderLogin(w http.ResponseWriter, r *http.Request, status, waitSec int) {
	setGateHeaders(w)
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Content-Security-Policy", loginCSP)
	if waitSec > 0 {
		h.Set("Retry-After", strconv.Itoa(waitSec))
	}
	w.WriteHeader(status)
	if r.Method == http.MethodHead {
		return
	}

	var b strings.Builder
	b.Grow(1700)
	b.WriteString(loginHeadStart)
	if l.st.title != "" {
		b.WriteString(l.st.title)
	} else {
		b.WriteString(`&#x200E;`)
	}
	b.WriteString(loginHeadMid)
	if l.st.title != "" {
		b.WriteString(`<h1>`)
		b.WriteString(l.st.title)
		b.WriteString(`</h1>`)
	}
	b.WriteString(loginPassHTML)
	if len(l.st.totpSecret) > 0 {
		b.WriteString(loginTOTPHTML)
	}
	b.WriteString(loginSubmitHTML)
	if waitSec > 0 {
		fmt.Fprintf(&b, `<p>%s%d:%02d</p>`, iconClockSVG, waitSec/60, waitSec%60)
	} else if status >= 400 {
		b.WriteString(`<p>` + iconErrSVG + `</p>`)
	}
	b.WriteString(`</form>`)
	_, _ = w.Write([]byte(b.String()))
}

const (
	loginHeadStart = `<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">` +
		`<link rel="icon" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24' fill='none' stroke='%2364748b' stroke-width='2' stroke-linecap='round' stroke-linejoin='round'%3E%3Crect x='4' y='11' width='16' height='10' rx='2'/%3E%3Cpath d='M8 11V7a4 4 0 0 1 8 0v4'/%3E%3C/svg%3E"><title>`
	loginHeadMid = `</title><style>` +
		`*{box-sizing:border-box}` +
		`body{margin:0;min-height:100dvh;display:grid;place-items:center;font:16px system-ui;color-scheme:light dark}` +
		`form{display:grid;gap:12px;width:min(300px,88vw)}` +
		`svg{fill:none;stroke:currentColor;stroke-width:1.8;stroke-linecap:round;stroke-linejoin:round;display:block}` +
		`.h{width:30px;height:30px;margin:0 auto 4px;opacity:.75}` +
		`h1{margin:0 0 6px;text-align:center;font-size:18px;font-weight:600;letter-spacing:-.01em}` +
		`label{position:relative;display:flex;align-items:center}` +
		`label svg{position:absolute;left:13px;width:18px;height:18px;opacity:.5;pointer-events:none}` +
		`input,button{width:100%;height:44px;font:inherit;border-radius:10px}` +
		`input{padding:0 12px 0 42px;border:1px solid #8885;background:transparent;outline:none}` +
		`input:focus{border-color:currentColor}` +
		`input[inputmode]{font-variant-numeric:tabular-nums;letter-spacing:.14em}` +
		`button{display:grid;place-items:center;background:CanvasText;color:Canvas;border:0;cursor:pointer}` +
		`button:hover{opacity:.88}` +
		`button svg{width:18px;height:18px}` +
		`p{margin:2px 0 0;display:flex;align-items:center;justify-content:center;gap:6px;color:#dc2626;font-variant-numeric:tabular-nums}` +
		`p svg{width:16px;height:16px}` +
		`</style><form method="post"><input type="hidden" name="_lock" value="1">` +
		`<svg class="h" viewBox="0 0 24 24"><rect x="4" y="11" width="16" height="10" rx="2"/><path d="M8 11V7a4 4 0 0 1 8 0v4"/><circle cx="12" cy="16" r="1"/></svg>`
	loginPassHTML = `<label><svg viewBox="0 0 24 24"><circle cx="7.5" cy="15.5" r="4.5"/><path d="m10.7 12.3 8.8-8.8M16 7l2.5 2.5M19 4l2.5 2.5"/></svg>` +
		`<input type="password" name="password" autocomplete="current-password" placeholder="••••••••" required autofocus></label>`
	loginTOTPHTML = `<label><svg viewBox="0 0 24 24"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10"/><path d="m9 12 2 2 4-4"/></svg>` +
		`<input type="text" name="totp" inputmode="numeric" autocomplete="one-time-code" placeholder="000 000" required></label>`
	loginSubmitHTML = `<button type="submit"><svg viewBox="0 0 24 24"><path d="M5 12h14m-6-6 6 6-6 6"/></svg></button>`
	iconErrSVG      = `<svg viewBox="0 0 24 24"><path d="M18 6 6 18M6 6l12 12"/></svg>`
	iconClockSVG    = `<svg viewBox="0 0 24 24"><circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/></svg>`
)

var (
	_ caddy.Provisioner           = (*Lock)(nil)
	_ caddyhttp.MiddlewareHandler = (*Lock)(nil)
	_ caddyfile.Unmarshaler       = (*Lock)(nil)
)
