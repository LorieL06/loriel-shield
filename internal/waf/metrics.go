package waf

import (
	"strconv"
	"time"

	"github.com/LorieL06/loriel-shield/internal/metrics"
	"github.com/LorieL06/loriel-shield/internal/rules"
)

type Metrics struct {
	Requests    *metrics.CounterVec
	RuleMatches *metrics.CounterVec
	Upstream    *metrics.CounterVec
	Duration    *metrics.Histogram
}

func NewMetrics(reg *metrics.Registry) *Metrics {
	if reg == nil {
		reg = metrics.NewRegistry()
	}
	return &Metrics{
		Requests:    reg.NewCounterVec("shield_requests_total", "Requests handled by the shield, by decision.", "decision"),
		RuleMatches: reg.NewCounterVec("shield_rule_matches_total", "Rule engine matches, by rule.", "rule", "category"),
		Upstream:    reg.NewCounterVec("shield_upstream_responses_total", "Upstream responses by upstream and status class.", "upstream", "class"),
		Duration:    reg.NewHistogram("shield_request_duration_seconds", "Total time spent handling a request, including the upstream.", nil),
	}
}

func (m *Metrics) request(decision string, elapsed time.Duration) {
	m.Requests.Inc(decision)
	m.Duration.Observe(elapsed.Seconds())
}

func (m *Metrics) ruleMatch(match rules.Match) {
	m.RuleMatches.Inc(match.RuleID, match.Category)
}

func (m *Metrics) upstreamResponse(upstream string, status int) {
	m.Upstream.Inc(upstream, strconv.Itoa(status/100)+"xx")
}
