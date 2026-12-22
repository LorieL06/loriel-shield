package waf

import (
	"crypto/rand"
	"encoding/hex"
	"net/http"
)

func requestID(r *http.Request, peerTrusted bool) string {
	if peerTrusted {
		if id := r.Header.Get("X-Request-Id"); validRequestID(id) {
			return id
		}
	}
	var b [12]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

func validRequestID(id string) bool {
	if id == "" || len(id) > 64 {
		return false
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '-', c == '_', c == '.':
		default:
			return false
		}
	}
	return true
}
