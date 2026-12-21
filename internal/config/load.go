package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"
	"unicode/utf8"

	"go.yaml.in/yaml/v4"
	"go.yaml.in/yaml/v4/plugin/loaderlimits"
)

const (
	DefaultPath = "/etc/tangguard/config.yaml"
	maxBytes    = 1 << 20
	maxDepth    = 8
)

func ReadFile(path string) (File, error) {
	in, err := os.Open(path)
	if err != nil {
		return File{}, invalid("file", "cannot open configuration")
	}
	defer in.Close()
	return Load(in)
}

// ReadDeployment reads the optional advertised origin after
// strict file validation. Offline config validate remains file-only.
func ReadDeployment(path string) (File, error) {
	f, err := ReadFile(path)
	if err != nil {
		return File{}, err
	}
	f.Recovery.PublicURL = os.Getenv(PublicURLEnv)
	if f.Recovery.PublicURL != "" {
		if err := f.Recovery.CheckPublicURL(f.Recovery.PublicURL); err != nil {
			return File{}, err
		}
	}
	return f, nil
}

var (
	directive = regexp.MustCompile(`(^|[\r\n\x{85}\x{2028}\x{2029}])%`)
	decimal   = regexp.MustCompile(`^(0|[1-9][0-9]*)$`)
)

// Load never passes through YAML errors: they can include input snippets.
func Load(in io.Reader) (File, error) {
	data, err := io.ReadAll(io.LimitReader(in, maxBytes+1))
	if err != nil {
		return File{}, invalid("file", "cannot read configuration")
	}
	if len(data) > maxBytes || !utf8.Valid(data) || bytes.IndexByte(data, 0) >= 0 {
		return File{}, invalid("file", "expected at most 1 MiB of UTF-8 without NUL")
	}
	data = bytes.TrimPrefix(data, []byte("\xef\xbb\xbf"))
	if directive.Match(data) {
		return File{}, invalid("file", "YAML directives are not supported")
	}
	var doc, extra yaml.Node
	limits := loaderlimits.New(loaderlimits.DepthValue(maxDepth), loaderlimits.AliasValue(0))
	// WithSingleDocument stops after the first document, hiding any trailing
	// input. Require actual EOF, reading only nodes even on the rejection path.
	loader, err := yaml.NewLoader(bytes.NewReader(data), yaml.WithPlugin(limits))
	if err != nil {
		return File{}, invalid("file", "cannot initialize YAML parser")
	}
	if err := loader.Load(&doc); err != nil {
		return File{}, yamlError(err, "expected a valid bounded YAML document")
	}
	if loader.Load(&extra) != io.EOF {
		return File{}, invalid("file", "unexpected content after the first document")
	}
	if doc.Kind != yaml.DocumentNode || len(doc.Content) != 1 || doc.Content[0].Kind != yaml.MappingNode {
		return File{}, invalid("file", "expected a YAML mapping")
	}
	root := doc.Content[0]
	if err := checkNode(root, "", 0); err != nil {
		return File{}, err
	}
	f := Defaults()
	// Keep the recovery mapping explicit; only a missing listener within it
	// defaults to :9090. An explicitly empty listen address remains invalid.
	for i := 0; i < len(root.Content); i += 2 {
		if root.Content[i].Value == "recovery" && root.Content[i+1].Kind == yaml.MappingNode {
			f.Recovery.Listen = ":9090"
			break
		}
	}
	if err := root.Load(&f, yaml.WithKnownFields(), yaml.WithUniqueKeys(false)); err != nil {
		return File{}, yamlError(err, "unknown field or invalid field type")
	}
	if err := f.Validate(); err != nil {
		return File{}, err
	}
	return f, nil
}

// Keep only the parser's numeric location, never its message or context.
func yamlError(err error, reason string) error {
	var problem *yaml.LoadError
	if errors.As(err, &problem) && problem.Mark.Line > 0 {
		return invalid(linePath(problem.Mark.Line), reason)
	}
	return invalid("file", reason)
}

func linePath(line int) string { return fmt.Sprintf("file:line %d", line) }

// Inspect nodes before decoding so duplicate keys, aliases and coercions
// cannot be hidden by map construction. Never follow an alias edge.
func checkNode(n *yaml.Node, field string, depth int) error {
	if n.Anchor != "" || n.Style&yaml.TaggedStyle != 0 || n.Tag == "!" || n.Kind == yaml.AliasNode {
		return invalid(linePath(n.Line), "anchors, aliases and explicit tags are not supported")
	}
	if n.Kind == yaml.ScalarNode {
		switch field {
		case "version", "max_recoveries":
			if n.Style == 0 && decimal.MatchString(n.Value) {
				return nil
			}
			return invalid(field, "expected a plain decimal integer")
		case "enabled":
			if n.Style == 0 && (n.Value == "true" || n.Value == "false") {
				return nil
			}
			return invalid(field, "expected true or false")
		}
		if n.ShortTag() != "!!str" || (n.Style == 0 && ambiguous(n.Value)) {
			return invalid(linePath(n.Line), "expected a string; quote ambiguous scalars")
		}
		return nil
	}
	if depth >= maxDepth {
		return invalid("file", "too many nested collections")
	}
	switch n.Kind {
	case yaml.MappingNode:
		seen := make(map[string]bool, len(n.Content)/2)
		for i := 0; i < len(n.Content); i += 2 {
			key := n.Content[i]
			if key.Kind != yaml.ScalarNode || key.Value == "<<" || seen[key.Value] {
				return invalid(linePath(key.Line), "expected unique string keys without merges")
			}
			if err := checkNode(key, "", depth+1); err != nil {
				return err
			}
			seen[key.Value] = true
			if depth == 1 && field == "recovery" && key.Value == "public_url" {
				return invalid("recovery.public_url", "no longer supported; remove this key and set TANGGUARD_PUBLIC_URL in instance.env or the daemon environment instead")
			}
			if err := checkNode(n.Content[i+1], key.Value, depth+1); err != nil {
				return err
			}
		}
	case yaml.SequenceNode:
		for _, item := range n.Content {
			if err := checkNode(item, "", depth+1); err != nil {
				return err
			}
		}
	default:
		return invalid("file", "unsupported YAML node")
	}
	return nil
}

func ambiguous(value string) bool {
	switch strings.ToLower(value) {
	case "", "y", "n", "yes", "no", "on", "off", "null", "~", "true", "false":
		return true
	}
	return false
}
