package opsec

import (
	"math/rand/v2"
	"net/http"
	"strconv"
	"sync/atomic"
	"time"

	"github.com/loosehose/lazy/internal/config"
)

// Default user agents that mimic legitimate Azure tooling.
var DefaultUserAgents = []string{
	"AZURECLI/2.67.0 azsdk-python-core/1.30.0 Python/3.11.0 (Windows-10-10.0.22631-SP0)",
	"azsdk-go-azblob/v1.5.0 (go1.22.0; darwin)",
	"azsdk-go-armstorage/v1.5.0 (go1.22.0; linux)",
	"Azure-Storage/1.0 Microsoft-HTTPAPI/2.0",
	"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
}

// Client wraps http.Client with OPSEC-aware features.
type Client struct {
	baseClient *http.Client
	config     *config.OPSECConfig
	userAgents []string
	uaIndex    uint64
}

// NewClient creates a new OPSEC-aware HTTP client.
func NewClient(cfg *config.OPSECConfig) *Client {
	if cfg == nil {
		cfg = config.NewOPSECConfig()
	}

	return &Client{
		baseClient: &http.Client{
			Timeout: 30 * time.Second,
		},
		config:     cfg,
		userAgents: DefaultUserAgents,
	}
}

// Do executes an HTTP request with OPSEC features applied.
func (c *Client) Do(req *http.Request) (*http.Response, error) {
	if c.config.Enabled {
		c.applyJitter()
		c.rotateUserAgent(req)
	}

	resp, err := c.baseClient.Do(req)
	if err != nil {
		return nil, err
	}

	if resp.StatusCode == http.StatusTooManyRequests {
		return c.handleRateLimit(req, resp)
	}

	return resp, nil
}

// applyJitter adds a random delay between requests.
func (c *Client) applyJitter() {
	if c.config.MinDelayMs <= 0 || c.config.MaxDelayMs <= 0 {
		return
	}

	baseDelay := c.config.MinDelayMs + rand.IntN(c.config.MaxDelayMs-c.config.MinDelayMs)
	jitter := float64(baseDelay) * c.config.JitterPct * (rand.Float64()*2 - 1)
	delay := time.Duration(float64(baseDelay)+jitter) * time.Millisecond

	if delay > 0 {
		time.Sleep(delay)
	}
}

// rotateUserAgent cycles through user agents for each request.
func (c *Client) rotateUserAgent(req *http.Request) {
	if len(c.userAgents) == 0 {
		return
	}

	idx := atomic.AddUint64(&c.uaIndex, 1) % uint64(len(c.userAgents))
	req.Header.Set("User-Agent", c.userAgents[idx])
}

// handleRateLimit implements exponential backoff on 429 responses.
func (c *Client) handleRateLimit(req *http.Request, resp *http.Response) (*http.Response, error) {
	resp.Body.Close()

	retryAfter := 5 * time.Second
	if ra := resp.Header.Get("Retry-After"); ra != "" {
		if seconds, err := strconv.Atoi(ra); err == nil {
			retryAfter = time.Duration(seconds) * time.Second
		}
	}

	jitter := time.Duration(rand.IntN(1000)) * time.Millisecond
	time.Sleep(retryAfter + jitter)

	return c.baseClient.Do(req)
}

// SetUserAgents allows customizing the user agent rotation list.
func (c *Client) SetUserAgents(agents []string) {
	c.userAgents = agents
}

// GetHTTPClient returns the underlying http.Client for SDK integration.
func (c *Client) GetHTTPClient() *http.Client {
	return c.baseClient
}
