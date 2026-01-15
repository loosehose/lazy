package opsec

import (
	"math/rand/v2"
	"net/http"
	"strconv"
	"sync/atomic"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore/policy"
	"github.com/loosehose/lazy/internal/config"
)

// Policy implements azcore.Policy for OPSEC-aware request handling.
type Policy struct {
	config     *config.OPSECConfig
	userAgents []string
	uaIndex    uint64
}

// NewPolicy creates a new OPSEC policy for Azure SDK integration.
func NewPolicy(cfg *config.OPSECConfig) *Policy {
	if cfg == nil {
		cfg = config.NewOPSECConfig()
	}

	return &Policy{
		config:     cfg,
		userAgents: DefaultUserAgents,
	}
}

// Do implements policy.Policy - called for every Azure SDK request.
func (p *Policy) Do(req *policy.Request) (*http.Response, error) {
	if p.config.Enabled {
		p.applyJitter()
		p.rotateUserAgent(req)
	}

	resp, err := req.Next()
	if err != nil {
		return nil, err
	}

	if resp.StatusCode == http.StatusTooManyRequests {
		return p.handleRateLimit(req, resp)
	}

	return resp, err
}

// applyJitter adds a random delay before the request.
func (p *Policy) applyJitter() {
	if p.config.MinDelayMs <= 0 || p.config.MaxDelayMs <= 0 {
		return
	}

	delayRange := p.config.MaxDelayMs - p.config.MinDelayMs
	if delayRange <= 0 {
		return
	}

	baseDelay := p.config.MinDelayMs + rand.IntN(delayRange)
	jitter := float64(baseDelay) * p.config.JitterPct * (rand.Float64()*2 - 1)
	delay := time.Duration(float64(baseDelay)+jitter) * time.Millisecond

	if delay > 0 {
		time.Sleep(delay)
	}
}

// rotateUserAgent cycles through user agents.
func (p *Policy) rotateUserAgent(req *policy.Request) {
	if len(p.userAgents) == 0 {
		return
	}

	idx := atomic.AddUint64(&p.uaIndex, 1) % uint64(len(p.userAgents))
	req.Raw().Header.Set("User-Agent", p.userAgents[idx])
}

// handleRateLimit implements backoff on 429 responses.
func (p *Policy) handleRateLimit(req *policy.Request, resp *http.Response) (*http.Response, error) {
	resp.Body.Close()

	retryAfter := 5 * time.Second
	if ra := resp.Header.Get("Retry-After"); ra != "" {
		if seconds, err := strconv.Atoi(ra); err == nil {
			retryAfter = time.Duration(seconds) * time.Second
		}
	}

	// Add jitter to avoid thundering herd
	jitter := time.Duration(rand.IntN(1000)) * time.Millisecond
	time.Sleep(retryAfter + jitter)

	// Retry the request
	return req.Next()
}
