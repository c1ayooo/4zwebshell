package webshell

// 本地精简 DeepClient（上游 Jingwei scanner/deepuse.go 的出口池/节奏器依赖不在本仓，
// 这里保留协议层需要的最小 HTTP 客户端：不跟随重定向、忽略 TLS 校验、可选固定代理）。
// RCE/webshell 协议层的调用面（Do/DeepRequest/DeepResponse）与上游保持一致。

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const deepMaxBody = 2 << 20

type DeepRequest struct {
	Method   string
	URL      string
	Headers  map[string]string
	Cookies  []string
	Body     string
	BodyType string
	Timeout  time.Duration
}

type DeepResponse struct {
	StatusCode int
	Headers    http.Header
	Body       string
	Length     int
	Elapsed    time.Duration
	Truncated  bool
	Error      string
	Err        error
}

func (r DeepResponse) transportErr() error {
	if r.Err != nil {
		return r.Err
	}
	return fmt.Errorf("%s", r.Error)
}

func (r DeepResponse) OK() bool { return r.Error == "" }

type DeepClient struct {
	client  *http.Client
	timeout time.Duration
}

func NewDeepClient(timeout time.Duration) *DeepClient { return NewDeepClientWithProxy(timeout, "") }

func NewDeepClientWithProxy(timeout time.Duration, proxy string) *DeepClient {
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	return &DeepClient{client: newDeepHTTPClient(timeout, proxy), timeout: timeout}
}

func newDeepHTTPClient(timeout time.Duration, proxy string) *http.Client {
	tr := &http.Transport{
		TLSClientConfig:     &tls.Config{InsecureSkipVerify: true},
		DisableKeepAlives:   true,
		TLSHandshakeTimeout: timeout,
		DialContext:         (&net.Dialer{Timeout: 5 * time.Second}).DialContext,
	}
	if proxy = strings.TrimSpace(proxy); proxy != "" {
		if u, err := url.Parse(proxy); err == nil && u.Host != "" {
			tr.Proxy = http.ProxyURL(u)
		}
	}
	return &http.Client{
		Transport: tr,
		Timeout:   timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func (c *DeepClient) Do(ctx context.Context, req DeepRequest) DeepResponse {
	method := strings.ToUpper(strings.TrimSpace(req.Method))
	if method == "" {
		method = http.MethodGet
	}
	var body io.Reader
	contentType := ""
	switch strings.ToLower(req.BodyType) {
	case "json":
		body = strings.NewReader(req.Body)
		contentType = "application/json"
	case "form":
		body = strings.NewReader(req.Body)
		contentType = "application/x-www-form-urlencoded"
	default:
		if req.Body != "" {
			body = strings.NewReader(req.Body)
		}
	}
	httpReq, err := http.NewRequestWithContext(ctx, method, req.URL, body)
	if err != nil {
		return DeepResponse{Error: err.Error()}
	}
	if contentType != "" {
		httpReq.Header.Set("Content-Type", contentType)
	}
	if httpReq.Header.Get("User-Agent") == "" {
		httpReq.Header.Set("User-Agent", deepUserAgent)
	}
	for k, v := range req.Headers {
		if strings.TrimSpace(k) == "" {
			continue
		}
		httpReq.Header.Set(k, v)
	}
	for _, ck := range req.Cookies {
		if ck == "" {
			continue
		}
		httpReq.AddCookie(&http.Cookie{Name: cookieName(ck), Value: cookieValue(ck)})
	}
	if req.Timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, req.Timeout)
		defer cancel()
		httpReq = httpReq.WithContext(ctx)
	}
	started := time.Now()
	resp, err := c.client.Do(httpReq)
	if err != nil {
		return DeepResponse{Elapsed: time.Since(started), Error: err.Error(), Err: err}
	}
	defer resp.Body.Close()
	raw, truncated, readErr := readLimited(resp.Body, deepMaxBody)
	out := DeepResponse{StatusCode: resp.StatusCode, Headers: resp.Header, Length: len(raw), Elapsed: time.Since(started), Truncated: truncated}
	if readErr != nil {
		out.Error = readErr.Error()
		out.Err = readErr
	}
	out.Body = string(raw)
	return out
}

func readLimited(r io.Reader, limit int) ([]byte, bool, error) {
	buf, err := io.ReadAll(io.LimitReader(r, int64(limit)+1))
	if err != nil {
		return buf, false, err
	}
	if len(buf) > limit {
		return buf[:limit], true, nil
	}
	return buf, false, nil
}

const deepUserAgent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36"

func cookieName(c string) string {
	if i := strings.Index(c, "="); i > 0 {
		return strings.TrimSpace(c[:i])
	}
	return strings.TrimSpace(c)
}

func cookieValue(c string) string {
	if i := strings.Index(c, "="); i >= 0 {
		return c[i+1:]
	}
	return ""
}
