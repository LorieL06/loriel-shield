package normalize

import "testing"

func TestText(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want string
	}{
		{"plain stays", "/api/users", "/api/users"},
		{"case folding", "/Admin/Login", "/admin/login"},
		{"single encoding", "%3Cscript%3E", "<script>"},
		{"double encoding", "%253Cscript%253E", "<script>"},
		{"triple encoding", "%25253Cscript%25253E", "<script>"},
		{"encoded dot dot", "/%2e%2e/%2e%2e/etc/passwd", "/../../etc/passwd"},
		{"double encoded dot dot", "/%252e%252e%252fetc%252fpasswd", "/../etc/passwd"},
		{"null byte removed", "/index.php%00.jpg", "/index.php.jpg"},
		{"raw null byte removed", "a\x00b", "ab"},
		{"backslash to slash", `..\..\windows\win.ini`, "../../windows/win.ini"},
		{"broken escape kept", "100%zz%41", "100%zza"},
		{"trailing percent", "50%", "50%"},
		{"iis unicode escape", "%u003Cscript%u003E", "<script>"},
		{"fullwidth chars", "\uFF1Cscript\uFF1E", "<script>"},
		{"html entities", "&lt;img src=x onerror=alert(1)&gt;", "<img src=x onerror=alert(1)>"},
		{"numeric entities", "&#60;svg&#62;", "<svg>"},
		{"whitespace collapse", "union \t\r  select", "union select"},
		{"newline kept", "a\nb", "a\nb"},
		{"plus is literal in path", "a+b", "a+b"},
		{"turkish dotted capital", "\u0130D", "id"},
		{"invalid utf8 replaced", "a\xffb", "a?b"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := Text(tt.in); got != tt.want {
				t.Fatalf("Text(%q) = %q, want %q", tt.in, got, tt.want)
			}
		})
	}
}

func TestQuery(t *testing.T) {
	tests := []struct {
		in   string
		want string
	}{
		{"1+OR+1%3D1", "1 or 1=1"},
		{"%2B1", "+1"},
		{"a%252Bb", "a+b"},
		{"UNION%20ALL%20SELECT", "union all select"},
	}
	for _, tt := range tests {
		if got := Query(tt.in); got != tt.want {
			t.Errorf("Query(%q) = %q, want %q", tt.in, got, tt.want)
		}
	}
}

func TestCleanPath(t *testing.T) {
	tests := []struct {
		in   string
		want string
	}{
		{"", "/"},
		{"admin", "/admin"},
		{"/admin/", "/admin"},
		{"//admin", "/admin"},
		{"/./admin", "/admin"},
		{"/public/../admin/x", "/admin/x"},
		{"/../../admin", "/admin"},
	}
	for _, tt := range tests {
		if got := CleanPath(tt.in); got != tt.want {
			t.Errorf("CleanPath(%q) = %q, want %q", tt.in, got, tt.want)
		}
	}
}

func TestNoAllocationForCleanInput(t *testing.T) {
	s := "/api/v1/products/42"
	allocs := testing.AllocsPerRun(100, func() {
		_ = Text(s)
	})
	if allocs != 0 {
		t.Fatalf("clean input allocated %v times", allocs)
	}
}

func BenchmarkTextClean(b *testing.B) {
	for b.Loop() {
		_ = Text("/api/v1/products/42?sort=price")
	}
}

func BenchmarkTextEncoded(b *testing.B) {
	for b.Loop() {
		_ = Text("%253Cscript%253Ealert(document.cookie)%253C%252Fscript%253E")
	}
}
