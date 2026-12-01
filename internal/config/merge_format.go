package config

import "strings"

// leadingComments returns the comment/blank lines at the top of a file, including
// the trailing blank line that separates them from the first key.
func leadingComments(prev []byte) string {
	var b strings.Builder
	for _, line := range strings.SplitAfter(string(prev), "\n") {
		t := strings.TrimSpace(line)
		if t != "" && !strings.HasPrefix(t, "#") {
			break
		}
		b.WriteString(strings.TrimRight(line, "\r\n") + "\n")
	}
	return b.String()
}

// spaceSections puts a blank line before each top-level section the YAML encoder
// would otherwise run together: a comment block that follows content, a key that
// opens a nested block, or any key that follows a nested block. Plain `key: value`
// lines that were adjacent stay adjacent, and a comment directly above a key stays
// attached to it.
func spaceSections(s string) string {
	lines := strings.Split(s, "\n")
	out := make([]string, 0, len(lines)+8)
	for i, l := range lines {
		topLevel := l != "" && l[0] != ' ' && l[0] != '-' && l[0] != '\t'
		if topLevel && i > 0 && len(out) > 0 {
			prev := out[len(out)-1]
			prevIndented := prev != "" && (prev[0] == ' ' || prev[0] == '-' || prev[0] == '\t')
			isComment := strings.HasPrefix(l, "#")
			opensBlock := !isComment && strings.HasSuffix(strings.TrimRight(l, " "), ":")
			if prev != "" && !strings.HasPrefix(prev, "#") && (prevIndented || isComment || opensBlock) {
				out = append(out, "")
			}
		}
		out = append(out, l)
	}
	return strings.Join(out, "\n")
}
