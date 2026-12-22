package waf

import (
	"net/http"
	"strconv"
)

type HeaderPolicy struct {
	HSTS                  bool
	HSTSMaxAge            int
	HSTSIncludeSubdomains bool
	FrameOptions          string
	ReferrerPolicy        string
	ContentSecurityPolicy string
	RemoveServer          bool
}

var leakyHeaders = []string{"Server", "X-Powered-By", "X-AspNet-Version", "X-AspNetMvc-Version", "X-Generator"}

func (p HeaderPolicy) Apply(h http.Header) {
	if p.RemoveServer {
		for _, name := range leakyHeaders {
			h.Del(name)
		}
	}
	h.Set("X-Content-Type-Options", "nosniff")
	setIfMissing(h, "Referrer-Policy", p.ReferrerPolicy)
	setIfMissing(h, "X-Frame-Options", p.FrameOptions)
	setIfMissing(h, "Content-Security-Policy", p.ContentSecurityPolicy)
	if p.HSTS {
		value := "max-age=" + strconv.Itoa(p.HSTSMaxAge)
		if p.HSTSIncludeSubdomains {
			value += "; includeSubDomains"
		}
		h.Set("Strict-Transport-Security", value)
	}
}

func setIfMissing(h http.Header, name, value string) {
	if value != "" && h.Get(name) == "" {
		h.Set(name, value)
	}
}
