package waf

import (
	"bytes"
	"encoding/json"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"strings"

	"github.com/LorieL06/loriel-shield/internal/normalize"
	"github.com/LorieL06/loriel-shield/internal/rules"
)

const (
	maxInspectedValues = 512
	maxJSONDepth       = 32
	maxMultipartParts  = 64
	maxPartBytes       = 64 << 10
)

func buildInput(r *http.Request, body []byte) *rules.Input {
	in := &rules.Input{
		Path:      normalize.Text(r.URL.EscapedPath()),
		Query:     splitForm(r.URL.RawQuery, nil),
		UserAgent: normalize.Text(r.UserAgent()),
	}
	for name, values := range r.Header {
		if name == "User-Agent" {
			continue
		}
		for _, v := range values {
			if len(in.Headers) >= maxInspectedValues {
				break
			}
			in.Headers = append(in.Headers, normalize.Text(v))
		}
	}
	if len(body) > 0 {
		in.Body = bodyValues(r.Header.Get("Content-Type"), body)
	}
	return in
}

func splitForm(raw string, out []string) []string {
	for pair := range strings.SplitSeq(raw, "&") {
		if pair == "" {
			continue
		}
		if len(out) >= maxInspectedValues {
			break
		}
		key, value, _ := strings.Cut(pair, "=")
		if k := normalize.Query(key); k != "" {
			out = append(out, k)
		}
		if v := normalize.Query(value); v != "" {
			out = append(out, v)
		}
	}
	return out
}

func bodyValues(contentType string, body []byte) []string {
	mediaType, params, err := mime.ParseMediaType(contentType)
	if err != nil {
		mediaType = ""
	}
	switch {
	case mediaType == "application/x-www-form-urlencoded":
		return splitForm(string(body), nil)
	case mediaType == "application/json" || strings.HasSuffix(mediaType, "+json"):
		if values, ok := jsonValues(body); ok {
			return values
		}
		return []string{normalize.Text(string(body))}
	case mediaType == "multipart/form-data":
		return multipartValues(body, params["boundary"])
	case strings.HasPrefix(mediaType, "text/"), strings.HasSuffix(mediaType, "xml"), mediaType == "":
		return []string{normalize.Text(string(body))}
	}
	return nil
}

func jsonValues(body []byte) ([]string, bool) {
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	var doc any
	if err := dec.Decode(&doc); err != nil {
		return nil, false
	}
	var out []string
	var walk func(v any, depth int)
	walk = func(v any, depth int) {
		if depth > maxJSONDepth || len(out) >= maxInspectedValues {
			return
		}
		switch t := v.(type) {
		case string:
			out = append(out, normalize.Text(t))
		case map[string]any:
			for k, child := range t {
				out = append(out, normalize.Text(k))
				walk(child, depth+1)
			}
		case []any:
			for _, child := range t {
				walk(child, depth+1)
			}
		}
	}
	walk(doc, 0)
	return out, true
}

func multipartValues(body []byte, boundary string) []string {
	if boundary == "" {
		return []string{normalize.Text(string(body))}
	}
	mr := multipart.NewReader(bytes.NewReader(body), boundary)
	var out []string
	for range maxMultipartParts {
		part, err := mr.NextPart()
		if err != nil {
			break
		}
		if name := part.FormName(); name != "" {
			out = append(out, normalize.Text(name))
		}
		if filename := rawFilename(part); filename != "" {
			out = append(out, normalize.Text(filename))
			part.Close()
			continue
		}
		data, _ := io.ReadAll(io.LimitReader(part, maxPartBytes))
		out = append(out, normalize.Text(string(data)))
		part.Close()
	}
	return out
}

func rawFilename(part *multipart.Part) string {
	_, params, err := mime.ParseMediaType(part.Header.Get("Content-Disposition"))
	if err != nil {
		return ""
	}
	return params["filename"]
}
