package sub2api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/worryzyy/upstream-hub/internal/connector"
)

func newSite(t *testing.T, handler http.HandlerFunc) *connector.Channel {
	t.Helper()
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)
	return &connector.Channel{SiteURL: srv.URL + "/", Username: "u", Password: "p"}
}

func TestLoginKeepsRefreshToken(t *testing.T) {
	cases := []struct {
		name, body, refresh string
		ttl                 time.Duration
	}{
		{"新版站点", `{"code":0,"data":{"access_token":"a1","refresh_token":"rt_1","expires_in":86400}}`, "rt_1", 24 * time.Hour},
		{"旧版站点不返回刷新令牌", `{"code":0,"data":{"access_token":"a1"}}`, "", time.Hour},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ch := newSite(t, func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(tc.body)) })
			session, err := New().Login(context.Background(), ch)
			if err != nil {
				t.Fatalf("Login: %v", err)
			}
			if session.AccessToken != "a1" || session.Cookie != tc.refresh {
				t.Fatalf("session = %+v", session)
			}
			if ttl := time.Until(session.ExpiresAt); ttl < tc.ttl-time.Minute || ttl > tc.ttl {
				t.Fatalf("有效期 = %v，期望约 %v", ttl, tc.ttl)
			}
		})
	}
}

func TestRefreshSessionRotatesToken(t *testing.T) {
	ch := newSite(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/api/v1/auth/refresh" {
			t.Errorf("意外的请求：%s %s", r.Method, r.URL.Path)
		}
		var in map[string]string
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil || in["refresh_token"] != "rt_1" {
			t.Errorf("请求体 = %v, %v", in, err)
		}
		_, _ = w.Write([]byte(`{"code":0,"data":{"access_token":"a2","refresh_token":"rt_2","expires_in":3600}}`))
	})
	got, err := New().RefreshSession(context.Background(), ch, &connector.AuthSession{AccessToken: "a1", Cookie: "rt_1"})
	if err != nil {
		t.Fatalf("RefreshSession: %v", err)
	}
	if got.AccessToken != "a2" || got.Cookie != "rt_2" || time.Until(got.ExpiresAt) < 59*time.Minute {
		t.Fatalf("session = %+v", got)
	}
}

func TestRefreshSessionErrors(t *testing.T) {
	c, ctx := New(), context.Background()
	for _, session := range []*connector.AuthSession{nil, {AccessToken: "a1"}} {
		if _, err := c.RefreshSession(ctx, &connector.Channel{}, session); !errors.Is(err, connector.ErrRefreshUnsupported) {
			t.Fatalf("没有刷新令牌应返回 ErrRefreshUnsupported，得到 %v", err)
		}
	}

	cases := []struct {
		name       string
		status     int
		body       string
		wantStatus int // 0 表示不应是 StatusError
	}{
		{"刷新令牌失效", 401, `{"code":401,"message":"invalid refresh token"}`, 401},
		{"旧版站点没有接口", 404, `404 page not found`, 404},
		{"上游故障", 503, `{"code":503,"message":"service temporarily unavailable"}`, 503},
		{"业务错误", 200, `{"code":1,"message":"failed"}`, 0},
		{"返回网页", 200, `<!doctype html>`, 0},
		{"缺少访问令牌", 200, `{"code":0,"data":{}}`, 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ch := newSite(t, func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(tc.body))
			})
			_, err := c.RefreshSession(ctx, ch, &connector.AuthSession{Cookie: "rt_1"})
			if err == nil {
				t.Fatal("应返回错误")
			}
			var statusErr *connector.StatusError
			if got := errors.As(err, &statusErr); got != (tc.wantStatus != 0) || (got && statusErr.StatusCode != tc.wantStatus) {
				t.Fatalf("err = %v，期望状态码 %d", err, tc.wantStatus)
			}
		})
	}
}
