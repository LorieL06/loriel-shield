package rules

import (
	"regexp"
	"strings"
)

type spec struct {
	id          string
	category    string
	description string
	owasp       string
	targets     Target
	hints       []string
	sqlView     bool
	patterns    []string
}

var scannerNames = []string{"sqlmap", "nikto", "nmap", "masscan", "acunetix", "nessus", "openvas", "wpscan", "dirbuster", "gobuster", "feroxbuster", "ffuf", "nuclei", "zgrab", "hydra", "w3af", "arachni", "netsparker", "joomscan", "whatweb", "wfuzz", "jaeles"}

const shellCommands = `(cat|ls|id|whoami|uname|wget|curl|nc|ncat|netcat|bash|sh|zsh|python[23]?|perl|ruby|php|ping|nslookup|powershell|cmd|chmod|rm|sleep)`

var builtinSpecs = []spec{
	{
		id:          "SQLI-001",
		category:    "sqli",
		description: "UNION based SQL injection",
		owasp:       "A03:2021",
		targets:     TargetQuery | TargetBody,
		hints:       []string{"union"},
		sqlView:     true,
		patterns:    []string{`\bunion\b(\s+(all|distinct))?\s*\(?\s*select\b`},
	},
	{
		id:          "SQLI-002",
		category:    "sqli",
		description: "boolean tautology such as ' OR 1=1",
		owasp:       "A03:2021",
		targets:     TargetQuery | TargetBody,
		hints:       []string{"'", "\"", "\x60", ")", "or ", "and ", "or\n", "and\n"},
		sqlView:     true,
		patterns: []string{
			`['"\x60)]\s*(or|and|\|\||&&)\s*['"\x60(]?\s*[\w-]+\s*['"\x60]?\s*(=|<>|!=|<=>|\blike\b)\s*['"\x60]?\s*[\w-]+`,
			`\b(or|and)\s+\d+\s*(=|<>|!=)\s*\d+`,
			`['"\x60]\s*(or|and)\s+(true|false|not)\b`,
		},
	},
	{
		id:          "SQLI-003",
		category:    "sqli",
		description: "time based blind SQL injection",
		owasp:       "A03:2021",
		targets:     TargetQuery | TargetBody | TargetHeaders,
		hints:       []string{"sleep", "benchmark", "waitfor"},
		sqlView:     true,
		patterns: []string{
			`\b(sleep|pg_sleep|benchmark)\s*\(`,
			`\bwaitfor\s+delay\b`,
		},
	},
	{
		id:          "SQLI-004",
		category:    "sqli",
		description: "stacked query or comment terminator",
		owasp:       "A03:2021",
		targets:     TargetQuery | TargetBody,
		hints:       []string{";", "--", "#"},
		patterns: []string{
			`;\s*(drop|delete|insert|update|alter|truncate|create|exec|execute|shutdown|declare)\s`,
			`['"\x60]\s*\)*\s*(--|#)`,
		},
	},
	{
		id:          "SQLI-005",
		category:    "sqli",
		description: "database schema or file system probing",
		owasp:       "A03:2021",
		targets:     TargetQuery | TargetBody,
		hints:       []string{"information_schema", "load_file", "outfile", "dumpfile", "xp_cmdshell", "@@version", "sysobjects", "pg_catalog", "sqlite_master"},
		sqlView:     true,
		patterns: []string{
			`\binformation_schema\b`,
			`\bload_file\s*\(`,
			`\binto\s+(out|dump)file\b`,
			`\bxp_cmdshell\b`,
			`@@version\b`,
			`\b(sysobjects|pg_catalog|sqlite_master)\b`,
		},
	},
	{
		id:          "XSS-001",
		category:    "xss",
		description: "script tag",
		owasp:       "A03:2021",
		targets:     TargetQuery | TargetBody | TargetPath,
		hints:       []string{"script"},
		patterns:    []string{`<\s*/?\s*script\b`},
	},
	{
		id:          "XSS-002",
		category:    "xss",
		description: "inline event handler inside an html tag",
		owasp:       "A03:2021",
		targets:     TargetQuery | TargetBody | TargetPath,
		hints:       []string{"<"},
		patterns:    []string{`<[a-z][^>]*[\s/"'\x60]on[a-z]{3,}\s*=`},
	},
	{
		id:          "XSS-003",
		category:    "xss",
		description: "javascript, vbscript or data:text/html uri",
		owasp:       "A03:2021",
		targets:     TargetQuery | TargetBody,
		hints:       []string{":"},
		patterns: []string{
			`\b(javascript|vbscript|livescript)\s*:`,
			`\bdata\s*:\s*text/html\b`,
		},
	},
	{
		id:          "XSS-004",
		category:    "xss",
		description: "dom sink or dialog call used in payloads",
		owasp:       "A03:2021",
		targets:     TargetQuery | TargetBody,
		hints:       []string{"document.", "window.", "eval", "alert", "prompt", "fromcharcode"},
		patterns: []string{
			`\bdocument\s*\.\s*(cookie|domain|write)\b`,
			`\bwindow\s*\.\s*location\b`,
			`\b(eval|alert|prompt)\s*(\(|\x60)`,
			`\bstring\s*\.\s*fromcharcode\s*\(`,
		},
	},
	{
		id:          "XSS-005",
		category:    "xss",
		description: "dangerous html element",
		owasp:       "A03:2021",
		targets:     TargetQuery | TargetBody,
		hints:       []string{"<"},
		patterns:    []string{`<\s*(iframe|frame|frameset|object|embed|applet|base|meta|svg|math|xss)\b`},
	},
	{
		id:          "TRAV-001",
		category:    "traversal",
		description: "directory traversal sequence",
		owasp:       "A01:2021",
		targets:     TargetPath | TargetQuery | TargetBody,
		hints:       []string{".."},
		patterns:    []string{`(^|[/=])\.\.(/|;|$)`},
	},
	{
		id:          "TRAV-002",
		category:    "traversal",
		description: "well known system file",
		owasp:       "A01:2021",
		targets:     TargetPath | TargetQuery | TargetBody,
		hints:       []string{"/etc/", "/proc/", "c:/", "win.ini", "boot.ini"},
		patterns: []string{
			`/etc/(passwd|shadow|group|hosts|issue|sudoers)\b`,
			`/proc/(self|\d+)/`,
			`\bc:/(windows|winnt)\b`,
			`\b(win|boot)\.ini\b`,
		},
	},
	{
		id:          "CMDI-001",
		category:    "cmdi",
		description: "shell metacharacter followed by a command",
		owasp:       "A03:2021",
		targets:     TargetQuery | TargetBody,
		hints:       []string{";", "&", "|", "\x60", "$("},
		patterns: []string{
			`[;&|\x60]\s*` + shellCommands + `\b`,
			`\$\(\s*` + shellCommands + `\b`,
		},
	},
	{
		id:          "CMDI-002",
		category:    "cmdi",
		description: "newline injected before a command in a query parameter",
		owasp:       "A03:2021",
		targets:     TargetQuery,
		hints:       []string{"\n"},
		patterns:    []string{`\n\s*` + shellCommands + `\b`},
	},
	{
		id:          "CMDI-003",
		category:    "cmdi",
		description: "shell evasion, binary path or reverse shell",
		owasp:       "A03:2021",
		targets:     TargetQuery | TargetBody,
		hints:       []string{"ifs", "/bin/", "/dev/", "nc"},
		patterns: []string{
			`\$\{?ifs\}?`,
			`/bin/(ba|z|da|k)?sh\b`,
			`\b(nc|ncat|netcat)\b[^;|&]*\s-[ec]\b`,
			`/dev/(tcp|udp)/`,
		},
	},
	{
		id:          "JNDI-001",
		category:    "jndi",
		description: "log4shell style jndi lookup",
		owasp:       "A06:2021",
		targets:     targetAll,
		hints:       []string{"${"},
		patterns: []string{
			`\$\{\s*jndi\s*:`,
			`\$\{\s*(lower|upper|env|sys|base64|date)\s*:[^}]*\}`,
			`\$\{\s*::-`,
		},
	},
	{
		id:          "SSRF-001",
		category:    "ssrf",
		description: "cloud metadata address or dangerous url scheme in a parameter",
		owasp:       "A10:2021",
		targets:     TargetQuery | TargetBody,
		hints:       []string{"169.254.169.254", "metadata.google", "100.100.100.200", "fd00:ec2", "2852039166", "0xa9fea9fe", "://"},
		patterns: []string{
			`169\.254\.169\.254`,
			`metadata\.google\.internal`,
			`100\.100\.100\.200`,
			`fd00:ec2::254`,
			`\b2852039166\b`,
			`\b0xa9fea9fe\b`,
			`\b(file|gopher|dict|ldap|tftp)://`,
		},
	},
	{
		id:          "SCAN-001",
		category:    "scanner",
		description: "known vulnerability scanner user agent",
		owasp:       "A05:2021",
		targets:     TargetUserAgent,
		hints:       scannerNames,
		patterns:    []string{`\b(` + strings.Join(scannerNames, "|") + `)\b`},
	},
	{
		id:          "FILE-001",
		category:    "sensitive-file",
		description: "dotfile or vcs metadata probe",
		owasp:       "A05:2021",
		targets:     TargetPath,
		hints:       []string{"/."},
		patterns:    []string{`/\.(env|git|svn|hg|bzr|htaccess|htpasswd|ds_store|aws|ssh|npmrc|dockerenv|bash_history|idea|vscode)([./]|$)`},
	},
	{
		id:          "FILE-002",
		category:    "sensitive-file",
		description: "backup, dump or server info file probe",
		owasp:       "A05:2021",
		targets:     TargetPath,
		hints:       []string{".bak", ".old", ".orig", ".sw", ".sql", "wp-config", "phpinfo", "server-", "web.config", "id_rsa", "id_ed25519"},
		patterns: []string{
			`\.(bak|old|orig|swp|swo|sql|sqlite3?)$`,
			`(^|/)(wp-config\.php|phpinfo\.php|server-status|server-info|web\.config|id_rsa|id_ed25519)(/|$)`,
		},
	},
	{
		id:          "FILE-003",
		category:    "wordpress-probe",
		description: "wordpress path on a site that is not wordpress",
		owasp:       "A05:2021",
		targets:     TargetPath,
		hints:       []string{"wp-", "xmlrpc"},
		patterns:    []string{`(^|/)(wp-admin|wp-login\.php|wp-includes|wp-content|wp-json|xmlrpc\.php)(/|$)`},
	},
}

func Builtin() []*Rule {
	out := make([]*Rule, 0, len(builtinSpecs))
	for _, s := range builtinSpecs {
		out = append(out, &Rule{
			ID:          s.id,
			Category:    s.category,
			Description: s.description,
			OWASP:       s.owasp,
			Targets:     s.targets,
			Action:      ActionBlock,
			hints:       s.hints,
			sqlView:     s.sqlView,
			re:          compiledPatterns[s.id],
		})
	}
	return out
}

var compiledPatterns = compileSpecs(builtinSpecs)

func compileSpecs(specs []spec) map[string]*regexp.Regexp {
	out := make(map[string]*regexp.Regexp, len(specs))
	for _, s := range specs {
		out[s.id] = regexp.MustCompile("(?:" + strings.Join(s.patterns, ")|(?:") + ")")
	}
	return out
}
