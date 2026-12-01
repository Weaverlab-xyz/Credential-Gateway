package config

import (
	"bytes"
	"fmt"

	"gopkg.in/yaml.v3"
)

// editable are the top-level sections the admin console may change. Every other
// part of the file (listeners, comments, ordering) is left exactly as written.
var editable = []string{"providers", "callers", "ccp_accounts"}

// MergeSections returns prev with only the console-editable sections updated
// from next. Comments, key order and unrelated settings are preserved (formatting
// is normalized by the YAML encoder, with blank lines kept between sections); within
// a section, items are matched by identity (name, or safe+object) and edited in
// place so their comments survive too. If prev is empty or not a mapping, next
// is simply marshaled.
func MergeSections(prev []byte, next *Config) ([]byte, error) {
	nb, err := yaml.Marshal(next)
	if err != nil {
		return nil, err
	}
	var newDoc yaml.Node
	if err := yaml.Unmarshal(nb, &newDoc); err != nil {
		return nil, err
	}
	// Refuse to edit a file that is not strictly valid YAML (for example one with
	// duplicate keys): the node API tolerates it, but re-encoding would not round-trip.
	var probe any
	if len(bytes.TrimSpace(prev)) > 0 {
		if err := yaml.Unmarshal(prev, &probe); err != nil {
			return nil, fmt.Errorf("existing config is not valid YAML, fix it first: %w", err)
		}
	}
	var oldDoc yaml.Node
	if len(bytes.TrimSpace(prev)) == 0 || yaml.Unmarshal(prev, &oldDoc) != nil ||
		oldDoc.Kind != yaml.DocumentNode || len(oldDoc.Content) == 0 || oldDoc.Content[0].Kind != yaml.MappingNode {
		return nb, nil
	}
	oldRoot, newRoot := oldDoc.Content[0], newDoc.Content[0]

	for _, sec := range editable {
		nv := get(newRoot, sec)
		if nv == nil {
			continue
		}
		ov := get(oldRoot, sec)
		switch {
		case ov == nil:
			if !isEmpty(nv) {
				oldRoot.Content = append(oldRoot.Content, scalarKey(sec), nv)
			}
		case isEmpty(nv):
			remove(oldRoot, sec)
		case ov.Kind == yaml.SequenceNode && nv.Kind == yaml.SequenceNode:
			mergeSeq(ov, nv)
		default:
			replaceKeepComments(ov, nv)
		}
	}
	// yaml.v3 re-emits a document-level header comment (one separated from the first
	// key by a blank line) with stray blank lines, so write it back verbatim.
	header := ""
	if oldDoc.HeadComment != "" {
		header = leadingComments(prev)
		oldDoc.HeadComment = ""
	}
	var out bytes.Buffer
	enc := yaml.NewEncoder(&out)
	enc.SetIndent(2)
	if err := enc.Encode(&oldDoc); err != nil {
		return nil, fmt.Errorf("encode merged config: %w", err)
	}
	return []byte(header + spaceSections(out.String())), nil
}

func scalarKey(k string) *yaml.Node { return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: k} }

func get(m *yaml.Node, key string) *yaml.Node {
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			return m.Content[i+1]
		}
	}
	return nil
}

func remove(m *yaml.Node, key string) {
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			m.Content = append(m.Content[:i], m.Content[i+2:]...)
			return
		}
	}
}

func isEmpty(n *yaml.Node) bool {
	return n.Kind == yaml.SequenceNode && len(n.Content) == 0 || n.Kind == yaml.ScalarNode && n.Tag == "!!null"
}

// identity of a list item, used to pair old and new entries.
func identity(n *yaml.Node) string {
	if n.Kind != yaml.MappingNode {
		return ""
	}
	if v := get(n, "name"); v != nil {
		return "name:" + v.Value
	}
	s, o := get(n, "safe"), get(n, "object")
	if s != nil && o != nil {
		return "acct:" + s.Value + "/" + o.Value
	}
	return ""
}

func mergeSeq(old, new *yaml.Node) {
	if len(new.Content) > 0 {
		old.Style &^= yaml.FlowStyle // `callers: []` becomes a readable block list once it has items
	}
	byID := map[string]*yaml.Node{}
	for _, it := range old.Content {
		if id := identity(it); id != "" {
			byID[id] = it
		}
	}
	out := make([]*yaml.Node, 0, len(new.Content))
	for _, nit := range new.Content {
		if oit, ok := byID[identity(nit)]; ok && identity(nit) != "" {
			mergeNode(oit, nit)
			out = append(out, oit)
		} else {
			out = append(out, nit)
		}
	}
	old.Content = out
}

// mergeNode updates old in place to equal new while keeping old's comments.
func mergeNode(old, new *yaml.Node) {
	if old.Kind != new.Kind {
		replaceKeepComments(old, new)
		return
	}
	switch old.Kind {
	case yaml.MappingNode:
		for i := 0; i+1 < len(old.Content); {
			if get(new, old.Content[i].Value) == nil {
				old.Content = append(old.Content[:i], old.Content[i+2:]...)
				continue
			}
			i += 2
		}
		for i := 0; i+1 < len(new.Content); i += 2 {
			k, nv := new.Content[i], new.Content[i+1]
			if ov := get(old, k.Value); ov != nil {
				mergeNode(ov, nv)
			} else {
				old.Content = append(old.Content, k, nv)
			}
		}
	case yaml.SequenceNode:
		// Scalar lists (cidrs, callers): same items keep their comments by position.
		for i := range new.Content {
			if i < len(old.Content) {
				mergeNode(old.Content[i], new.Content[i])
			} else {
				old.Content = append(old.Content, new.Content[i])
			}
		}
		if len(old.Content) > len(new.Content) {
			old.Content = old.Content[:len(new.Content)]
		}
	default:
		if old.Value != new.Value || old.Tag != new.Tag {
			old.Value, old.Tag, old.Style = new.Value, new.Tag, new.Style
		}
	}
}

func replaceKeepComments(old, new *yaml.Node) {
	head, line, foot := old.HeadComment, old.LineComment, old.FootComment
	*old = *new
	old.HeadComment, old.LineComment, old.FootComment = head, line, foot
}
