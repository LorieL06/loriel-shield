package metrics

import (
	"bytes"
	"fmt"
	"io"
	"math"
	"net/http"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
)

type metric interface {
	write(b *bytes.Buffer)
}

type Registry struct {
	mu      sync.Mutex
	metrics map[string]metric
}

func NewRegistry() *Registry {
	return &Registry{metrics: map[string]metric{}}
}

var validName = regexp.MustCompile(`^[a-zA-Z_:][a-zA-Z0-9_:]*$`)

func (r *Registry) register(name string, m metric) {
	if !validName.MatchString(name) {
		panic(fmt.Sprintf("metrics: invalid name %q", name))
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, dup := r.metrics[name]; dup {
		panic(fmt.Sprintf("metrics: %q registered twice", name))
	}
	r.metrics[name] = m
}

func (r *Registry) WriteText(w io.Writer) error {
	r.mu.Lock()
	names := make([]string, 0, len(r.metrics))
	for name := range r.metrics {
		names = append(names, name)
	}
	sort.Strings(names)
	list := make([]metric, len(names))
	for i, name := range names {
		list[i] = r.metrics[name]
	}
	r.mu.Unlock()

	var b bytes.Buffer
	for _, m := range list {
		m.write(&b)
	}
	_, err := w.Write(b.Bytes())
	return err
}

func (r *Registry) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		_ = r.WriteText(w)
	})
}

type desc struct {
	name   string
	help   string
	kind   string
	labels []string
}

func (d desc) header(b *bytes.Buffer) {
	fmt.Fprintf(b, "# HELP %s %s\n# TYPE %s %s\n", d.name, escapeHelp(d.help), d.name, d.kind)
}

type series struct {
	values []string
	value  float64
}

type vec struct {
	desc
	mu     sync.Mutex
	series map[string]*series
}

func newVec(d desc) *vec {
	return &vec{desc: d, series: map[string]*series{}}
}

func (v *vec) get(values []string) *series {
	if len(values) != len(v.labels) {
		panic(fmt.Sprintf("metrics: %s expects %d label values, got %d", v.name, len(v.labels), len(values)))
	}
	key := strings.Join(values, "\xff")
	s, ok := v.series[key]
	if !ok {
		s = &series{values: slices.Clone(values)}
		v.series[key] = s
	}
	return s
}

func (v *vec) write(b *bytes.Buffer) {
	v.header(b)
	v.mu.Lock()
	keys := make([]string, 0, len(v.series))
	for k := range v.series {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		s := v.series[k]
		b.WriteString(v.name)
		writeLabels(b, v.labels, s.values)
		b.WriteByte(' ')
		b.WriteString(formatFloat(s.value))
		b.WriteByte('\n')
	}
	v.mu.Unlock()
}

type CounterVec struct{ v *vec }

func (r *Registry) NewCounterVec(name, help string, labels ...string) *CounterVec {
	c := &CounterVec{v: newVec(desc{name: name, help: help, kind: "counter", labels: labels})}
	r.register(name, c.v)
	return c
}

func (c *CounterVec) Inc(values ...string) {
	c.Add(1, values...)
}

func (c *CounterVec) Add(delta float64, values ...string) {
	if delta < 0 {
		panic("metrics: counters cannot decrease")
	}
	c.v.mu.Lock()
	c.v.get(values).value += delta
	c.v.mu.Unlock()
}

func (c *CounterVec) Value(values ...string) float64 {
	c.v.mu.Lock()
	defer c.v.mu.Unlock()
	return c.v.get(values).value
}

type GaugeVec struct{ v *vec }

func (r *Registry) NewGaugeVec(name, help string, labels ...string) *GaugeVec {
	g := &GaugeVec{v: newVec(desc{name: name, help: help, kind: "gauge", labels: labels})}
	r.register(name, g.v)
	return g
}

func (g *GaugeVec) Set(value float64, values ...string) {
	g.v.mu.Lock()
	g.v.get(values).value = value
	g.v.mu.Unlock()
}

func (g *GaugeVec) Value(values ...string) float64 {
	g.v.mu.Lock()
	defer g.v.mu.Unlock()
	return g.v.get(values).value
}

type funcMetric struct {
	desc
	fn func() float64
}

func (f *funcMetric) write(b *bytes.Buffer) {
	f.header(b)
	fmt.Fprintf(b, "%s %s\n", f.name, formatFloat(f.fn()))
}

func (r *Registry) NewGaugeFunc(name, help string, fn func() float64) {
	r.register(name, &funcMetric{desc: desc{name: name, help: help, kind: "gauge"}, fn: fn})
}

func (r *Registry) NewCounterFunc(name, help string, fn func() float64) {
	r.register(name, &funcMetric{desc: desc{name: name, help: help, kind: "counter"}, fn: fn})
}

type Histogram struct {
	desc
	buckets []float64
	mu      sync.Mutex
	counts  []uint64
	sum     float64
	count   uint64
}

var DefaultBuckets = []float64{0.0005, 0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10}

func (r *Registry) NewHistogram(name, help string, buckets []float64) *Histogram {
	if len(buckets) == 0 {
		buckets = DefaultBuckets
	}
	buckets = slices.Clone(buckets)
	sort.Float64s(buckets)
	h := &Histogram{
		desc:    desc{name: name, help: help, kind: "histogram"},
		buckets: buckets,
		counts:  make([]uint64, len(buckets)),
	}
	r.register(name, h)
	return h
}

func (h *Histogram) Observe(v float64) {
	i := sort.SearchFloat64s(h.buckets, v)
	h.mu.Lock()
	if i < len(h.counts) {
		h.counts[i]++
	}
	h.sum += v
	h.count++
	h.mu.Unlock()
}

func (h *Histogram) Count() uint64 {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.count
}

func (h *Histogram) write(b *bytes.Buffer) {
	h.header(b)
	h.mu.Lock()
	defer h.mu.Unlock()
	var cumulative uint64
	for i, upper := range h.buckets {
		cumulative += h.counts[i]
		fmt.Fprintf(b, "%s_bucket{le=\"%s\"} %d\n", h.name, formatFloat(upper), cumulative)
	}
	fmt.Fprintf(b, "%s_bucket{le=\"+Inf\"} %d\n", h.name, h.count)
	fmt.Fprintf(b, "%s_sum %s\n", h.name, formatFloat(h.sum))
	fmt.Fprintf(b, "%s_count %d\n", h.name, h.count)
}

func writeLabels(b *bytes.Buffer, names, values []string) {
	if len(names) == 0 {
		return
	}
	b.WriteByte('{')
	for i, name := range names {
		if i > 0 {
			b.WriteByte(',')
		}
		fmt.Fprintf(b, "%s=\"%s\"", name, escapeLabel(values[i]))
	}
	b.WriteByte('}')
}

var (
	labelEscaper = strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`)
	helpEscaper  = strings.NewReplacer(`\`, `\\`, "\n", `\n`)
)

func escapeLabel(s string) string { return labelEscaper.Replace(s) }

func escapeHelp(s string) string { return helpEscaper.Replace(s) }

func formatFloat(v float64) string {
	switch {
	case math.IsInf(v, 1):
		return "+Inf"
	case math.IsInf(v, -1):
		return "-Inf"
	case math.IsNaN(v):
		return "NaN"
	}
	return strconv.FormatFloat(v, 'g', -1, 64)
}
