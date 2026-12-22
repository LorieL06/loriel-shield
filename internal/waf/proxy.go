package waf

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"strings"
	"time"
)

func NewTransport(dialTimeout, responseHeaderTimeout time.Duration) *http.Transport {
	dialer := &net.Dialer{Timeout: dialTimeout, KeepAlive: 30 * time.Second}
	return &http.Transport{
		Proxy:                 nil,
		DialContext:           dialer.DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          256,
		MaxIdleConnsPerHost:   64,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: responseHeaderTimeout,
		ExpectContinueTimeout: time.Second,
	}
}

func (s *Shield) newReverseProxy(transport http.RoundTripper, preserveHost bool) *httputil.ReverseProxy {
	return &httputil.ReverseProxy{
		Transport: transport,
		Rewrite: func(pr *httputil.ProxyRequest) {
			tx := txFrom(pr.In.Context())
			pr.SetURL(tx.upstream.URL)
			if preserveHost {
				pr.Out.Host = pr.In.Host
			}
			setForwardedHeaders(pr, tx)
		},
		ModifyResponse: func(resp *http.Response) error {
			s.headers.Apply(resp.Header)
			if tx := txFrom(resp.Request.Context()); tx != nil {
				s.metrics.upstreamResponse(tx.upstream.Name(), resp.StatusCode)
			}
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			tx := txFrom(r.Context())
			tx.err = err
			var tooLarge *http.MaxBytesError
			switch {
			case errors.As(err, &tooLarge):
				s.deny(w, tx, http.StatusRequestEntityTooLarge, DecisionBodyTooLarge)
			case errors.Is(err, context.Canceled):
				s.deny(w, tx, 499, DecisionUpstreamError)
			case errors.Is(err, context.DeadlineExceeded) || isTimeout(err):
				s.metrics.upstreamResponse(tx.upstream.Name(), http.StatusGatewayTimeout)
				s.deny(w, tx, http.StatusGatewayTimeout, DecisionUpstreamError)
			default:
				s.metrics.upstreamResponse(tx.upstream.Name(), http.StatusBadGateway)
				s.deny(w, tx, http.StatusBadGateway, DecisionUpstreamError)
			}
		},
		ErrorLog: slog.NewLogLogger(s.logger.Handler(), slog.LevelWarn),
	}
}

func isTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

func setForwardedHeaders(pr *httputil.ProxyRequest, tx *transaction) {
	peer := addrString(tx.peer)
	xff := peer
	if tx.peerTrusted {
		if prior := strings.Join(pr.In.Header.Values("X-Forwarded-For"), ", "); prior != "" {
			xff = prior + ", " + peer
		}
	}
	if xff != "" {
		pr.Out.Header.Set("X-Forwarded-For", xff)
	}

	proto := "http"
	if pr.In.TLS != nil {
		proto = "https"
	} else if tx.peerTrusted {
		if p := pr.In.Header.Get("X-Forwarded-Proto"); p == "https" || p == "http" {
			proto = p
		}
	}
	pr.Out.Header.Set("X-Forwarded-Proto", proto)
	pr.Out.Header.Set("X-Forwarded-Host", pr.In.Host)
	pr.Out.Header.Set("X-Real-IP", addrString(tx.client))
	pr.Out.Header.Set("X-Request-Id", tx.id)
}
