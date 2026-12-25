// Package newapi 实现对 NewAPI 风格上游站点的 connector，参考 docs/USER_BALANCE_GROUP_RATE_AUTH_API_CN-newapi.md。
package newapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/go-resty/resty/v2"
	"github.com/worryzyy/upstream-hub/internal/connector"
)

// codeAuthUnauthorized 新版 NewAPI（v1.0.0-rc.22 起）鉴权失败的错误码；
// 只带 Cookie、不带 Authorization 头时也会返回它。旧版响应没有 code 字段。
const codeAuthUnauthorized = "AUTH_UNAUTHORIZED"

// refreshCookieName 新版 NewAPI 登录后下发的刷新令牌 Cookie，只用于 /api/user/auth/refresh。
const refreshCookieName = "new_api_refresh"

// defaultAccessTokenTTL 新版登录响应缺少过期时间时的兜底有效期。
const defaultAccessTokenTTL = 15 * time.Minute

func init() {
	connector.Register(connector.TypeNewAPI, func() connector.Connector { return New() })
}

// Client NewAPI connector 实现。
type Client struct {
	http *resty.Client
}

func New() *Client {
	c := resty.New().
		SetTimeout(30 * time.Second).
		SetHeader("User-Agent", "upstream-hub/0.1").
		SetHeader("Accept", "application/json")
	return &Client{http: c}
}

// newapiResp NewAPI 统一响应外壳：{ success, message, data }。
type newapiResp struct {
	Success bool            `json:"success"`
	Message string          `json:"message"`
	Data    json.RawMessage `json:"data"`
}

func (c *Client) GetTurnstileSiteKey(ctx context.Context, ch *connector.Channel) (string, error) {
	body, err := c.getJSON(ctx, strings.TrimRight(ch.SiteURL, "/")+"/api/status", nil)
	if err != nil {
		return "", fmt.Errorf("newapi status: %w", err)
	}
	var status struct {
		TurnstileCheck   bool   `json:"turnstile_check"`
		TurnstileSiteKey string `json:"turnstile_site_key"`
	}
	if err := json.Unmarshal(body, &status); err != nil {
		return "", fmt.Errorf("newapi status decode: %w", err)
	}
	if !status.TurnstileCheck {
		return "", nil
	}
	return status.TurnstileSiteKey, nil
}

func (c *Client) Login(ctx context.Context, ch *connector.Channel) (*connector.AuthSession, error) {
	site := strings.TrimRight(ch.SiteURL, "/")
	req := c.http.R().
		SetContext(ctx).
		SetHeader("Content-Type", "application/json").
		SetBody(map[string]string{
			"username": ch.Username,
			"password": ch.Password,
		})
	if ch.TurnstileToken != "" {
		req.SetQueryParam("turnstile", ch.TurnstileToken)
	}

	resp, err := req.Post(site + "/api/user/login")
	if err != nil {
		return nil, fmt.Errorf("newapi login http: %w", err)
	}
	if resp.IsError() {
		return nil, fmt.Errorf("newapi login: %w", connector.HTTPStatusError(resp.StatusCode(), resp.Body()))
	}
	var wrapped newapiResp
	if err := json.Unmarshal(resp.Body(), &wrapped); err != nil {
		return nil, fmt.Errorf("newapi login decode: %w", err)
	}
	if !wrapped.Success {
		return nil, fmt.Errorf("newapi login: %s", wrapped.Message)
	}

	var data struct {
		Require2FA bool  `json:"require_2fa"`
		ID         int64 `json:"id"`
		// 以下为新版（v1.0.0-rc.22 起）字段：登录直接返回短期访问令牌，不再使用 session cookie。
		RequireVerification bool `json:"require_verification"`
		authBundle
	}
	if err := json.Unmarshal(wrapped.Data, &data); err != nil {
		return nil, fmt.Errorf("newapi login data decode: %w", err)
	}
	if data.Require2FA || data.RequireVerification {
		return nil, errors.New("newapi account requires 2FA; please disable it for monitoring accounts")
	}

	if data.AccessToken != "" {
		session, err := data.authBundle.toSession(resp.Cookies())
		if err != nil {
			return nil, fmt.Errorf("newapi login: %w", err)
		}
		return session, nil
	}

	cookie := joinCookies(resp.Cookies())
	if cookie == "" {
		return nil, errors.New("newapi login: no session cookie returned")
	}
	if data.ID == 0 {
		// 用户 id 是后续 New-Api-User 头的必需值；缺失说明响应格式不对。
		return nil, errors.New("newapi login: missing user id in response")
	}
	// NewAPI session 默认有效期较长，保守按 7 天估算；CheckAuth 会兜底失效检测。
	return &connector.AuthSession{
		UserID:    strconv.FormatInt(data.ID, 10),
		Cookie:    cookie,
		ExpiresAt: time.Now().Add(7 * 24 * time.Hour),
	}, nil
}

// authBundle 新版 NewAPI 登录与刷新接口共用的响应结构。
type authBundle struct {
	AccessToken     string `json:"access_token"`
	AccessExpiresAt int64  `json:"access_expires_at"`
	User            struct {
		ID int64 `json:"id"`
	} `json:"user"`
}

// toSession 转成 AuthSession；刷新令牌 Cookie 存进 Cookie 字段，供 RefreshSession 使用。
func (b authBundle) toSession(cookies []*http.Cookie) (*connector.AuthSession, error) {
	if b.AccessToken == "" {
		return nil, errors.New("missing access token in response")
	}
	if b.User.ID == 0 {
		return nil, errors.New("missing user id in response")
	}
	session := &connector.AuthSession{
		UserID:      strconv.FormatInt(b.User.ID, 10),
		AccessToken: b.AccessToken,
		ExpiresAt:   time.Now().Add(defaultAccessTokenTTL),
	}
	if b.AccessExpiresAt > 0 {
		session.ExpiresAt = time.Unix(b.AccessExpiresAt, 0)
	}
	for _, cookie := range cookies {
		if cookie.Name == refreshCookieName && cookie.Value != "" {
			session.Cookie = cookie.Name + "=" + cookie.Value
		}
	}
	return session, nil
}

// RefreshSession 用刷新令牌换取新的访问令牌，无需账号密码和打码。仅新版 NewAPI 的登录会话支持。
// 上游每次都会轮换刷新令牌，旧令牌随即失效。
func (c *Client) RefreshSession(ctx context.Context, ch *connector.Channel, session *connector.AuthSession) (*connector.AuthSession, error) {
	if session == nil || !strings.HasPrefix(session.Cookie, refreshCookieName+"=") {
		return nil, connector.ErrRefreshUnsupported
	}
	site := strings.TrimRight(ch.SiteURL, "/")
	parsed, err := url.Parse(site)
	if err != nil {
		return nil, fmt.Errorf("newapi refresh: parse site url: %w", err)
	}
	resp, err := c.http.R().
		SetContext(ctx).
		SetHeader("Cookie", session.Cookie).
		// 上游对该接口做同源校验，缺少 Origin 会返回 403。
		SetHeader("Origin", parsed.Scheme+"://"+parsed.Host).
		Post(site + "/api/user/auth/refresh")
	if err != nil {
		return nil, fmt.Errorf("newapi refresh http: %w", err)
	}
	if resp.IsError() {
		return nil, fmt.Errorf("newapi refresh: %w", connector.HTTPStatusError(resp.StatusCode(), resp.Body()))
	}
	var wrapped newapiResp
	if err := json.Unmarshal(resp.Body(), &wrapped); err != nil {
		return nil, fmt.Errorf("newapi refresh decode: %w", err)
	}
	if !wrapped.Success {
		return nil, fmt.Errorf("newapi refresh: %s", wrapped.Message)
	}
	var bundle authBundle
	if err := json.Unmarshal(wrapped.Data, &bundle); err != nil {
		return nil, fmt.Errorf("newapi refresh data decode: %w", err)
	}
	refreshed, err := bundle.toSession(resp.Cookies())
	if err != nil {
		return nil, fmt.Errorf("newapi refresh: %w", err)
	}
	return refreshed, nil
}

func (c *Client) CheckAuth(ctx context.Context, ch *connector.Channel, session *connector.AuthSession) error {
	if session == nil || (session.AccessToken == "" && session.Cookie == "") {
		return errors.New("missing newapi access token or cookie")
	}
	_, err := c.getJSON(ctx, strings.TrimRight(ch.SiteURL, "/")+"/api/user/self", session)
	var statusErr *connector.StatusError
	if session.AccessToken == "" && errors.As(err, &statusErr) && statusErr.Code == codeAuthUnauthorized {
		return fmt.Errorf("%w：%w", connector.ErrCookieAuthUnsupported, err)
	}
	return err
}

func (c *Client) GetBalance(ctx context.Context, ch *connector.Channel, session *connector.AuthSession) (*connector.BalanceResult, error) {
	site := strings.TrimRight(ch.SiteURL, "/")
	statusBody, err := c.getJSON(ctx, site+"/api/status", nil)
	if err != nil {
		return nil, fmt.Errorf("newapi status: %w", err)
	}
	var status struct {
		QuotaPerUnit float64 `json:"quota_per_unit"`
	}
	if err := json.Unmarshal(statusBody, &status); err != nil {
		return nil, fmt.Errorf("newapi status decode: %w", err)
	}
	if status.QuotaPerUnit <= 0 {
		status.QuotaPerUnit = 500000
	}

	selfBody, err := c.getJSON(ctx, site+"/api/user/self", session)
	if err != nil {
		return nil, fmt.Errorf("newapi self: %w", err)
	}
	var self struct {
		Quota float64 `json:"quota"`
	}
	if err := json.Unmarshal(selfBody, &self); err != nil {
		return nil, fmt.Errorf("newapi self decode: %w", err)
	}
	return &connector.BalanceResult{
		Balance:   self.Quota / status.QuotaPerUnit,
		SampledAt: time.Now(),
	}, nil
}

func (c *Client) GetRates(ctx context.Context, ch *connector.Channel, session *connector.AuthSession) ([]connector.RateResult, error) {
	body, err := c.getJSON(ctx, strings.TrimRight(ch.SiteURL, "/")+"/api/user/self/groups", session)
	if err != nil {
		return nil, fmt.Errorf("newapi groups: %w", err)
	}
	// data: { "default": { "ratio": 1, "desc": "..." }, "auto": { "ratio": "自动", ... } }
	raw := map[string]struct {
		Ratio json.RawMessage `json:"ratio"`
		Desc  string          `json:"desc"`
	}{}
	if err := json.Unmarshal(body, &raw); err != nil {
		return nil, fmt.Errorf("newapi groups decode: %w", err)
	}
	out := make([]connector.RateResult, 0, len(raw))
	for name, v := range raw {
		var ratio float64
		if err := json.Unmarshal(v.Ratio, &ratio); err != nil {
			// "auto" 组的 ratio 是字符串 "自动"，跳过。
			continue
		}
		out = append(out, connector.RateResult{
			ModelName:   name,
			Description: v.Desc,
			Ratio:       ratio,
		})
	}
	return out, nil
}

func (c *Client) getJSON(ctx context.Context, url string, session *connector.AuthSession) ([]byte, error) {
	req := c.http.R().SetContext(ctx)
	if session != nil {
		// 访问令牌优先；Cookie 仅用于不支持令牌登录态的旧版站点。
		if session.AccessToken != "" {
			req.SetHeader("Authorization", "Bearer "+session.AccessToken)
		} else if session.Cookie != "" {
			req.SetHeader("Cookie", session.Cookie)
		}
		// 旧版 NewAPI 即便用 session 鉴权也要求带 New-Api-User 头（"unauthorized, New-Api-User header not provided"）。
		if session.UserID != "" {
			req.SetHeader("New-Api-User", session.UserID)
		}
	}
	resp, err := req.Get(url)
	if err != nil {
		return nil, err
	}
	if resp.IsError() {
		return nil, connector.HTTPStatusError(resp.StatusCode(), resp.Body())
	}
	var wrapped newapiResp
	if err := json.Unmarshal(resp.Body(), &wrapped); err != nil {
		return nil, fmt.Errorf("decode: %w", err)
	}
	if !wrapped.Success {
		return nil, errors.New(wrapped.Message)
	}
	return wrapped.Data, nil
}

func joinCookies(cookies []*http.Cookie) string {
	if len(cookies) == 0 {
		return ""
	}
	parts := make([]string, 0, len(cookies))
	for _, c := range cookies {
		parts = append(parts, c.Name+"="+c.Value)
	}
	return strings.Join(parts, "; ")
}
