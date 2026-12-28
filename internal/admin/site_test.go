package admin

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/fstest"
)

func TestSite(t *testing.T) {
	site := fstest.MapFS{"index.html": {Data: []byte("homepage")}, "zh/index.html": {Data: []byte("chinese")}}
	get := func(h http.Handler, path string) (int, string) {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", "https://example.com"+path, nil))
		if w.Header().Get("Content-Security-Policy") == "" {
			t.Errorf("%s has no content security policy", path)
		}
		return w.Code, w.Body.String()
	}
	const login = `id="login-form"`
	with, without := Public("example.com", nil, site), Public("example.com", nil, nil)
	for _, c := range []struct {
		h          http.Handler
		path, want string
		code       int
	}{
		{with, "/", "homepage", 200},
		{with, "/zh/", "chinese", 200},
		{with, "/admin/", login, 200},
		{with, "/admin/app.js", "sign-in", 200},
		{with, "/admin", "", http.StatusMovedPermanently},
		{with, "/app.js", "", 404},
		{with, "/api/page", `"accounts":true`, 200},
		{without, "/", login, 200},
		{without, "/admin/", "", 404},
	} {
		if code, body := get(c.h, c.path); code != c.code && !(c.code == 301 && code == 307) || !strings.Contains(body, c.want) {
			t.Errorf("%s: %d %.60q", c.path, code, body)
		}
	}
}
