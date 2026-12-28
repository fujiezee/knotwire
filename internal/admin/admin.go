// Package admin serves the admin page on this device and passes its requests to the server.
package admin

import (
	"context"
	"embed"
	"encoding/json"
	"io/fs"
	"net"
	"net/http"
	"net/netip"
	"regexp"
	"strings"
	"time"

	"github.com/fujiezee/knotwire/internal/limit"
	"github.com/fujiezee/knotwire/internal/proto"
)

//go:embed web
var files embed.FS

// Backend is the coordination server, reached with this device's identity.
type Backend interface {
	Admin(ctx context.Context, method, action, session string, body []byte) (status int, answer []byte, err error)
	// JoinKey completes a new join key and names the server to use it with.
	JoinKey(secret string) (key, server string, err error)
}

const maxBody = 16 << 10

// validAction keeps the page to admin actions. Anything else could become another path on the server,
// where the request carries this device's token.
var validAction = regexp.MustCompile(`^[a-z]+(-[a-z]+)*$`)

// client is an IPv4 address, or an IPv6 network, because one client has many addresses in it.
func client(remote string) netip.Prefix {
	a, _ := netip.ParseAddrPort(remote)
	ip := a.Addr().Unmap().WithZone("")
	bits := 64
	if ip.Is4() {
		bits = 32
	}
	p, _ := ip.Prefix(bits)
	return p
}

// Handler serves the page on a device at host, such as 127.0.0.1:8441. The browser keeps the
// session in a cookie that scripts cannot read. The device's own token never reaches the browser.
func Handler(host string, b Backend) http.Handler { return handler(host, b, false, nil) }

// Public serves the page on the server at an HTTPS domain. Signing in also needs the account.
// With a site, that is served at the domain and the admin page moves to /admin/.
func Public(domain string, b Backend, site fs.FS) http.Handler {
	return handler(domain, b, true, site)
}

func handler(host string, b Backend, public bool, site fs.FS) http.Handler {
	web, err := fs.Sub(files, "web")
	if err != nil {
		panic(err)
	}
	_, port, _ := net.SplitHostPort(host)
	cookie := "knotwire-" + port // browsers share cookies between ports
	if public {
		cookie = "__Host-knotwire"
	}
	attempts := limit.New[netip.Prefix](time.Now)
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/page", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]bool{"accounts": public})
	})
	page := http.FileServerFS(web)
	if site == nil {
		mux.Handle("/", page)
	} else {
		mux.Handle("/", http.FileServerFS(site))
		mux.Handle("/admin/", http.StripPrefix("/admin", page))
	}
	mux.HandleFunc("/api/{action}", func(w http.ResponseWriter, r *http.Request) {
		action, session := r.PathValue("action"), ""
		if !validAction.MatchString(action) {
			http.NotFound(w, r)
			return
		}
		if c, err := r.Cookie(cookie); err == nil {
			session = c.Value
		}
		body, ok := readBody(w, r)
		if !ok {
			return
		}
		from := client(r.RemoteAddr)
		guess := public && (action == "sign-in" || action == "register")
		if guess && !attempts.Begin(from) {
			http.Error(w, "too many attempts", http.StatusTooManyRequests)
			return
		}
		status, answer, err := b.Admin(r.Context(), r.Method, action, session, body)
		if guess && status != http.StatusUnauthorized {
			attempts.Passed(from)
		}
		if err != nil {
			http.Error(w, "server unreachable: "+err.Error(), http.StatusBadGateway)
			return
		}
		set := func(value string, age int) {
			http.SetCookie(w, &http.Cookie{Name: cookie, Value: value, Path: "/", MaxAge: age, HttpOnly: true, Secure: public, SameSite: http.SameSiteStrictMode})
		}
		switch {
		case status == http.StatusOK && (action == "sign-in" || action == "register"):
			var s proto.AdminSession
			if json.Unmarshal(answer, &s) != nil || s.Session == "" {
				http.Error(w, "unexpected answer from the server", http.StatusBadGateway)
				return
			}
			set(s.Session, int(12*time.Hour/time.Second))
			answer = []byte("{}")
		case status == http.StatusOK && action == "sign-out":
			set("", -1)
		case status == http.StatusOK && action == "key":
			var k proto.AdminKey
			if err := json.Unmarshal(answer, &k); err != nil {
				http.Error(w, "unexpected answer from the server", http.StatusBadGateway)
				return
			}
			key, server, err := b.JoinKey(k.Secret)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadGateway)
				return
			}
			answer, _ = json.Marshal(map[string]any{"key": key, "server": server, "minutes": k.Minutes})
		}
		if status == http.StatusOK {
			w.Header().Set("Content-Type", "application/json")
		} else {
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		}
		w.WriteHeader(status)
		w.Write(answer)
	})
	sameOrigin := http.NewCrossOriginProtection().Handler(mux)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Another name for this address means that a website points its own domain here.
		if r.Host != host && (public || r.Host != "localhost:"+port) {
			http.Error(w, "this page has another address", http.StatusMisdirectedRequest)
			return
		}
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self'; form-action 'none'; frame-ancestors 'none'; base-uri 'none'")
		if public {
			h.Set("Strict-Transport-Security", "max-age=31536000")
		}
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cache-Control", "no-store")
		if strings.HasPrefix(r.URL.Path, "/api/") && r.Method == http.MethodGet && r.Header.Get("Sec-Fetch-Site") == "cross-site" {
			http.Error(w, "cross-origin request", http.StatusForbidden)
			return
		}
		sameOrigin.ServeHTTP(w, r)
	})
}

func readBody(w http.ResponseWriter, r *http.Request) ([]byte, bool) {
	var raw json.RawMessage
	if r.Method != http.MethodPost {
		return nil, true
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBody)).Decode(&raw); err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return nil, false
	}
	return raw, true
}
