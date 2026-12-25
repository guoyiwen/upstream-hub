package newapi

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/worryzyy/upstream-hub/internal/connector"
)

// newStatelessSite 模拟 v1.0.0-rc.22 及以上版本：只认 Authorization 头。
func newStatelessSite(t *testing.T, loginBody string) *connector.Channel {
	t.Helper()
	mux := http.NewServeMux()
	auth := func(body string) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Authorization") != "Bearer good" {
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = w.Write([]byte(`{"code":"AUTH_UNAUTHORIZED","message":"Unauthorized, invalid access token","success":false}`))
				return
			}
			if r.Header.Get("Cookie") != "" {
				t.Error("使用访问令牌时不应发送 Cookie")
			}
			_, _ = w.Write([]byte(body))
		}
	}
	mux.HandleFunc("/api/status", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"success":true,"data":{"quota_per_unit":500000}}`))
	})
	mux.HandleFunc("/api/user/self", auth(`{"success":true,"data":{"id":7,"quota":1000000}}`))
	mux.HandleFunc("/api/user/self/groups", auth(`{"success":true,"data":{"default":{"ratio":1.5,"desc":"d"},"auto":{"ratio":"自动"}}}`))
	mux.HandleFunc("/api/user/login", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(loginBody))
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return &connector.Channel{SiteURL: srv.URL + "/", Username: "u", Password: "p"}
}

func TestAccessTokenSession(t *testing.T) {
	ch := newStatelessSite(t, "")
	c, ctx := New(), context.Background()
	session := &connector.AuthSession{AccessToken: "good", Cookie: "session=old"}

	if err := c.CheckAuth(ctx, ch, session); err != nil {
		t.Fatalf("CheckAuth: %v", err)
	}
	balance, err := c.GetBalance(ctx, ch, session)
	if err != nil || balance.Balance != 2 {
		t.Fatalf("GetBalance = %+v, %v", balance, err)
	}
	rates, err := c.GetRates(ctx, ch, session)
	if err != nil || len(rates) != 1 || rates[0].Ratio != 1.5 {
		t.Fatalf("GetRates = %+v, %v", rates, err)
	}
}

func TestCheckAuthErrors(t *testing.T) {
	ch := newStatelessSite(t, "")
	c, ctx := New(), context.Background()

	err := c.CheckAuth(ctx, ch, &connector.AuthSession{Cookie: "session=x", UserID: "7"})
	if !errors.Is(err, connector.ErrCookieAuthUnsupported) {
		t.Fatalf("新版站点使用 Cookie 应提示改用访问令牌，得到 %v", err)
	}
	err = c.CheckAuth(ctx, ch, &connector.AuthSession{AccessToken: "bad"})
	if err == nil || errors.Is(err, connector.ErrCookieAuthUnsupported) {
		t.Fatalf("无效访问令牌的错误不正确：%v", err)
	}
	if err = c.CheckAuth(ctx, ch, &connector.AuthSession{}); err == nil {
		t.Fatal("空凭据应报错")
	}
}

func TestCookieSessionOnLegacySite(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/user/login" {
			http.SetCookie(w, &http.Cookie{Name: "session", Value: "abc"})
			_, _ = w.Write([]byte(`{"success":true,"data":{"id":7,"username":"u"}}`))
			return
		}
		// resty 自带 cookie jar，登录后同名 Cookie 可能出现多次，这里只校验值。
		cookie, err := r.Cookie("session")
		if err != nil || cookie.Value != "abc" || r.Header.Get("New-Api-User") != "7" || r.Header.Get("Authorization") != "" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_, _ = w.Write([]byte(`{"success":true,"data":{}}`))
	}))
	defer srv.Close()
	c, ctx := New(), context.Background()
	ch := &connector.Channel{SiteURL: srv.URL}

	session, err := c.Login(ctx, ch)
	if err != nil {
		t.Fatalf("Login: %v", err)
	}
	if err := c.CheckAuth(ctx, ch, session); err != nil {
		t.Fatalf("CheckAuth: %v", err)
	}
}

func TestLoginStatelessSite(t *testing.T) {
	ch := newStatelessSite(t, `{"success":true,"data":{"access_token":"good","token_type":"Bearer","access_expires_at":4102444800,"user":{"id":7}}}`)
	c, ctx := New(), context.Background()

	session, err := c.Login(ctx, ch)
	if err != nil {
		t.Fatalf("Login: %v", err)
	}
	if session.UserID != "7" || session.AccessToken != "good" || !session.ExpiresAt.Equal(time.Unix(4102444800, 0)) {
		t.Fatalf("session = %+v", session)
	}
	if err := c.CheckAuth(ctx, ch, session); err != nil {
		t.Fatalf("CheckAuth: %v", err)
	}
}

func TestRefreshSession(t *testing.T) {
	const body = `{"success":true,"data":{"access_token":"good","access_expires_at":4102444800,"user":{"id":7}}}`
	current := "sid.1"
	var site string
	mux := http.NewServeMux()
	issue := func(w http.ResponseWriter) {
		http.SetCookie(w, &http.Cookie{Name: "new_api_session_hint", Value: "1"})
		http.SetCookie(w, &http.Cookie{Name: "new_api_refresh", Value: current, Path: "/api/user/auth"})
		_, _ = w.Write([]byte(body))
	}
	mux.HandleFunc("/api/user/login", func(w http.ResponseWriter, _ *http.Request) { issue(w) })
	mux.HandleFunc("/api/user/auth/refresh", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.Header.Get("Origin") != site {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		if cookie, err := r.Cookie("new_api_refresh"); err != nil || cookie.Value != current {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		current += "x" // 每次刷新都轮换
		issue(w)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	site = srv.URL
	ctx, ch := context.Background(), &connector.Channel{SiteURL: srv.URL + "/"}

	first, err := New().Login(ctx, ch)
	if err != nil || first.Cookie != "new_api_refresh=sid.1" {
		t.Fatalf("Login = %+v, %v", first, err)
	}
	second, err := New().RefreshSession(ctx, ch, first)
	if err != nil || second.Cookie != "new_api_refresh=sid.1x" || second.AccessToken != "good" || second.UserID != "7" {
		t.Fatalf("RefreshSession = %+v, %v", second, err)
	}
	if _, err := New().RefreshSession(ctx, ch, second); err != nil {
		t.Fatalf("用轮换后的令牌再次续期: %v", err)
	}
	if _, err := New().RefreshSession(ctx, ch, first); err == nil {
		t.Fatal("旧刷新令牌应失效")
	}
	// 旧版 session cookie 与用户自填的访问令牌都没有刷新凭据。
	for _, session := range []*connector.AuthSession{nil, {Cookie: "session=x"}, {AccessToken: "nap_x"}} {
		if _, err := New().RefreshSession(ctx, ch, session); !errors.Is(err, connector.ErrRefreshUnsupported) {
			t.Fatalf("session %+v: err = %v", session, err)
		}
	}
}

func TestLoginRequiresVerification(t *testing.T) {
	ch := newStatelessSite(t, `{"success":true,"data":{"require_verification":true,"flow_token":"f"}}`)
	if _, err := New().Login(context.Background(), ch); err == nil {
		t.Fatal("需要二次验证时应报错")
	}
}
