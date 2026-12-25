package connector

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

const maxHTTPErrorSummaryRunes = 300

// ErrCookieAuthUnsupported 上游版本不再接受 Cookie 会话鉴权，必须改用访问令牌。
var ErrCookieAuthUnsupported = errors.New("该站点的 NewAPI 版本已不支持 Cookie 鉴权，请改用访问令牌（在站点的安全设置里创建）或 new_api_refresh Cookie")

// StatusError 上游返回的 HTTP 错误状态，调用方可用 errors.As 取出状态码与错误码。
type StatusError struct {
	StatusCode int
	Code       string // 响应 JSON 里的字符串 code 字段；没有则为空
	Summary    string
}

func (e *StatusError) Error() string {
	if e.Summary == "" {
		return fmt.Sprintf("status %d", e.StatusCode)
	}
	return fmt.Sprintf("status %d: %s", e.StatusCode, e.Summary)
}

func HTTPStatusError(statusCode int, body []byte) error {
	return &StatusError{
		StatusCode: statusCode,
		Code:       httpErrorCode(body),
		Summary:    summarizeHTTPErrorBody(body),
	}
}

func httpErrorCode(body []byte) string {
	var payload struct {
		Code any `json:"code"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		return ""
	}
	code, _ := payload.Code.(string)
	return code
}

func summarizeHTTPErrorBody(body []byte) string {
	text := strings.TrimSpace(string(body))
	if text == "" {
		return ""
	}

	var payload map[string]any
	if err := json.Unmarshal(body, &payload); err == nil {
		for _, key := range []string{"message", "error", "detail", "msg"} {
			if value, ok := payload[key]; ok {
				msg := strings.TrimSpace(fmt.Sprint(value))
				if msg != "" {
					return truncateHTTPErrorSummary(collapseHTTPErrorWhitespace(msg))
				}
			}
		}
	}

	if title := htmlTagText(text, "title"); title != "" {
		return truncateHTTPErrorSummary(collapseHTTPErrorWhitespace(title))
	}
	if h1 := htmlTagText(text, "h1"); h1 != "" {
		return truncateHTTPErrorSummary(collapseHTTPErrorWhitespace(h1))
	}

	return truncateHTTPErrorSummary(collapseHTTPErrorWhitespace(text))
}

func htmlTagText(text string, tag string) string {
	lower := strings.ToLower(text)
	open := "<" + tag
	start := strings.Index(lower, open)
	if start < 0 {
		return ""
	}
	gt := strings.Index(lower[start:], ">")
	if gt < 0 {
		return ""
	}
	contentStart := start + gt + 1
	closeTag := "</" + tag + ">"
	end := strings.Index(lower[contentStart:], closeTag)
	if end < 0 {
		return ""
	}
	return strings.TrimSpace(text[contentStart : contentStart+end])
}

func collapseHTTPErrorWhitespace(s string) string {
	return strings.Join(strings.Fields(s), " ")
}

func truncateHTTPErrorSummary(s string) string {
	runes := []rune(s)
	if len(runes) <= maxHTTPErrorSummaryRunes {
		return s
	}
	return string(runes[:maxHTTPErrorSummaryRunes]) + "..."
}
