package rules

import (
	"fmt"
	"regexp"
	"strings"
)

type Target uint8

const (
	TargetPath Target = 1 << iota
	TargetQuery
	TargetBody
	TargetUserAgent
	TargetHeaders
)

const targetAll = TargetPath | TargetQuery | TargetBody | TargetUserAgent | TargetHeaders

var targetNames = []struct {
	target Target
	name   string
}{
	{TargetPath, "path"},
	{TargetQuery, "query"},
	{TargetBody, "body"},
	{TargetUserAgent, "user_agent"},
	{TargetHeaders, "headers"},
}

func ParseTarget(name string) (Target, error) {
	for _, tn := range targetNames {
		if tn.name == name {
			return tn.target, nil
		}
	}
	return 0, fmt.Errorf("unknown target %q", name)
}

func (t Target) String() string {
	var parts []string
	for _, tn := range targetNames {
		if t&tn.target != 0 {
			parts = append(parts, tn.name)
		}
	}
	return strings.Join(parts, ",")
}

type Action string

const (
	ActionBlock Action = "block"
	ActionLog   Action = "log"
)

type Rule struct {
	ID          string
	Category    string
	Description string
	OWASP       string
	Targets     Target
	Action      Action
	hints       []string
	sqlView     bool
	re          *regexp.Regexp
}

type Info struct {
	ID          string `json:"id"`
	Category    string `json:"category"`
	Description string `json:"description"`
	OWASP       string `json:"owasp,omitempty"`
	Targets     string `json:"targets"`
	Action      Action `json:"action"`
}

type Match struct {
	RuleID   string
	Category string
	Target   Target
	Action   Action
}

type Input struct {
	Path      string
	Query     []string
	Body      []string
	UserAgent string
	Headers   []string
}

type Custom struct {
	ID          string
	Description string
	Targets     []string
	Pattern     string
	Action      string
}

type Options struct {
	Disabled  []string
	LogOnly   []string
	WordPress bool
	Custom    []Custom
}

type Engine struct {
	rules []*Rule
}

func New(opts Options) (*Engine, error) {
	builtin := Builtin()
	byID := make(map[string]*Rule, len(builtin))
	for _, r := range builtin {
		byID[r.ID] = r
	}

	disabled := map[string]bool{}
	for _, id := range opts.Disabled {
		if byID[id] == nil {
			return nil, fmt.Errorf("rules.disabled: unknown rule %q", id)
		}
		disabled[id] = true
	}
	if opts.WordPress {
		disabled["FILE-003"] = true
	}
	for _, id := range opts.LogOnly {
		r := byID[id]
		if r == nil {
			return nil, fmt.Errorf("rules.log_only: unknown rule %q", id)
		}
		r.Action = ActionLog
	}

	e := &Engine{}
	for _, r := range builtin {
		if !disabled[r.ID] {
			e.rules = append(e.rules, r)
		}
	}

	for _, c := range opts.Custom {
		if byID[c.ID] != nil {
			return nil, fmt.Errorf("custom rule %q clashes with a built-in rule", c.ID)
		}
		r, err := compileCustom(c)
		if err != nil {
			return nil, err
		}
		byID[c.ID] = r
		e.rules = append(e.rules, r)
	}
	return e, nil
}

func compileCustom(c Custom) (*Rule, error) {
	re, err := regexp.Compile("(?i)" + c.Pattern)
	if err != nil {
		return nil, fmt.Errorf("custom rule %q: %w", c.ID, err)
	}
	var targets Target
	for _, name := range c.Targets {
		t, err := ParseTarget(name)
		if err != nil {
			return nil, fmt.Errorf("custom rule %q: %w", c.ID, err)
		}
		targets |= t
	}
	if targets == 0 {
		return nil, fmt.Errorf("custom rule %q: no targets", c.ID)
	}
	action := ActionBlock
	switch c.Action {
	case "", string(ActionBlock):
	case string(ActionLog):
		action = ActionLog
	default:
		return nil, fmt.Errorf("custom rule %q: unknown action %q", c.ID, c.Action)
	}
	return &Rule{
		ID:          c.ID,
		Category:    "custom",
		Description: c.Description,
		Targets:     targets,
		Action:      action,
		re:          re,
	}, nil
}

func (e *Engine) Rules() []Info {
	out := make([]Info, 0, len(e.rules))
	for _, r := range e.rules {
		out = append(out, Info{
			ID:          r.ID,
			Category:    r.Category,
			Description: r.Description,
			OWASP:       r.OWASP,
			Targets:     r.Targets.String(),
			Action:      r.Action,
		})
	}
	return out
}

func (e *Engine) Len() int {
	return len(e.rules)
}

func (e *Engine) Evaluate(in *Input) []Match {
	var matches []Match
	v := views{in: in}
	for _, r := range e.rules {
		if target, ok := r.evaluate(in, &v); ok {
			matches = append(matches, Match{
				RuleID:   r.ID,
				Category: r.Category,
				Target:   target,
				Action:   r.Action,
			})
		}
	}
	return matches
}

func (r *Rule) evaluate(in *Input, v *views) (Target, bool) {
	if r.Targets&TargetPath != 0 && r.test(in.Path) {
		return TargetPath, true
	}
	if r.Targets&TargetQuery != 0 {
		values := in.Query
		if r.sqlView {
			values = v.query()
		}
		if r.testAny(values) {
			return TargetQuery, true
		}
	}
	if r.Targets&TargetBody != 0 {
		values := in.Body
		if r.sqlView {
			values = v.body()
		}
		if r.testAny(values) {
			return TargetBody, true
		}
	}
	if r.Targets&TargetUserAgent != 0 && r.test(in.UserAgent) {
		return TargetUserAgent, true
	}
	if r.Targets&TargetHeaders != 0 && r.testAny(in.Headers) {
		return TargetHeaders, true
	}
	return 0, false
}

func (r *Rule) testAny(values []string) bool {
	for _, s := range values {
		if r.test(s) {
			return true
		}
	}
	return false
}

func (r *Rule) test(s string) bool {
	if s == "" {
		return false
	}
	if len(r.hints) > 0 && !containsAny(s, r.hints) {
		return false
	}
	return r.re.MatchString(s)
}

func containsAny(s string, needles []string) bool {
	for _, n := range needles {
		if strings.Contains(s, n) {
			return true
		}
	}
	return false
}

type views struct {
	in        *Input
	sqlQuery  []string
	sqlBody   []string
	queryDone bool
	bodyDone  bool
}

func (v *views) query() []string {
	if !v.queryDone {
		v.sqlQuery = sqlStripped(v.in.Query)
		v.queryDone = true
	}
	return v.sqlQuery
}

func (v *views) body() []string {
	if !v.bodyDone {
		v.sqlBody = sqlStripped(v.in.Body)
		v.bodyDone = true
	}
	return v.sqlBody
}

var (
	versionedComment = regexp.MustCompile(`/\*!\d*`)
	inlineComment    = regexp.MustCompile(`/\*.*?\*/`)
)

func sqlStripped(values []string) []string {
	var out []string
	for i, s := range values {
		if !strings.Contains(s, "/*") {
			if out != nil {
				out[i] = s
			}
			continue
		}
		if out == nil {
			out = make([]string, len(values))
			copy(out, values[:i])
		}
		out[i] = StripSQLComments(s)
	}
	if out == nil {
		return values
	}
	return out
}

func StripSQLComments(s string) string {
	s = versionedComment.ReplaceAllString(s, " ")
	s = inlineComment.ReplaceAllString(s, " ")
	return strings.ReplaceAll(s, "*/", " ")
}
