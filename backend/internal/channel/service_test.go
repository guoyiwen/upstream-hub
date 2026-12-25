package channel

import (
	"errors"
	"net/url"
	"strings"
	"testing"

	"github.com/worryzyy/upstream-hub/internal/connector"
	"github.com/worryzyy/upstream-hub/internal/storage"
)

func TestValidateNewAPITokenCredential(t *testing.T) {
	cases := []struct {
		name, raw string
		wantErr   bool
	}{
		{"仅访问令牌", `{"access_token":"nap_x"}`, false},
		{"带 Bearer 前缀", `{"access_token":"Bearer nap_x"}`, false},
		{"仅 Bearer 前缀", `{"access_token":"Bearer "}`, true},
		{"网页临时令牌", `{"access_token":"Bearer eyJa.eyJb.c"}`, true},
		{"旧凭据格式", `{"cookie":"session=x","user_id":"1"}`, false},
		{"Cookie 缺少 User ID", `{"cookie":"session=x"}`, true},
		{"浏览器刷新令牌", `{"cookie":"new_api_refresh=sid.x; Path=/api/user/auth; HttpOnly"}`, false},
		{"刷新令牌为空", `{"cookie":"new_api_refresh="}`, true},
		{"全空", `{}`, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := validateCredential(storage.ChannelTypeNewAPI, storage.CredentialModeToken, tc.raw)
			if (err != nil) != tc.wantErr {
				t.Fatalf("err = %v, wantErr = %v", err, tc.wantErr)
			}
		})
	}
}

func TestTokenCheckErrorMessage(t *testing.T) {
	cases := []struct {
		name   string
		err    error
		prefix string
	}{
		{"401", connector.HTTPStatusError(401, nil), "token 已失效"},
		{"403", connector.HTTPStatusError(403, nil), "上游拒绝访问"},
		{"502", connector.HTTPStatusError(502, nil), "上游返回异常"},
		{"网络错误", &url.Error{Op: "Get", URL: "http://x", Err: errors.New("timeout")}, "无法连接上游"},
		{"Cookie 不受支持", connector.ErrCookieAuthUnsupported, "该站点的 NewAPI 版本"},
		{"旧版 200 失败", errors.New("access token 无效"), "token 已失效"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := tokenCheckErrorMessage(tc.err); !strings.HasPrefix(got, tc.prefix) {
				t.Fatalf("got %q, want prefix %q", got, tc.prefix)
			}
		})
	}
}
