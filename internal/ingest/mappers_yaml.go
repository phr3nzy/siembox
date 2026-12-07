package ingest

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

// YAMLMapperSpec defines a declarative YAML rule for mapping arbitrary proprietary JSON/syslog
// log attributes into Siembox canonical semantic fields without recompiling Go.
type YAMLMapperSpec struct {
	Name  string `yaml:"name"`
	Match struct {
		SourceType string            `yaml:"sourcetype"`
		HasKeys    []string          `yaml:"has_keys"`
		Equals     map[string]string `yaml:"equals"`
	} `yaml:"match"`
	Service      string            `yaml:"service"`
	ServiceFrom  string            `yaml:"service_from"`
	HostFrom     string            `yaml:"host_from"`
	SeverityFrom string            `yaml:"severity_from"`
	SeverityMap  map[string]string `yaml:"severity_map"`
	BodyFrom     string            `yaml:"body_from"`
	MapFields    map[string]string `yaml:"map_fields"`
	StaticAttrs  map[string]string `yaml:"static_attrs"`
}

type yamlLogNormalizer struct {
	spec YAMLMapperSpec
}

func (n *yamlLogNormalizer) Name() string { return "yaml:" + n.spec.Name }

func (n *yamlLogNormalizer) Normalize(ctx *LogContext) bool {
	attrs := ctx.Attrs
	m := n.spec.Match
	if m.SourceType != "" && !strings.EqualFold(attrs["hec.sourcetype"], m.SourceType) {
		return false
	}
	for _, k := range m.HasKeys {
		if strings.TrimSpace(attrs[k]) == "" {
			return false
		}
	}
	for k, want := range m.Equals {
		if !strings.EqualFold(strings.TrimSpace(attrs[k]), strings.TrimSpace(want)) {
			return false
		}
	}

	for dst, src := range n.spec.MapFields {
		if v := strings.TrimSpace(attrs[src]); v != "" {
			ctx.setIfMissing(dst, v)
		}
	}
	for k, v := range n.spec.StaticAttrs {
		ctx.setIfMissing(k, v)
	}
	if n.spec.ServiceFrom != "" {
		ctx.setDefaultService(attrs[n.spec.ServiceFrom])
	}
	if n.spec.Service != "" {
		ctx.setDefaultService(n.spec.Service)
	}
	if n.spec.HostFrom != "" {
		ctx.setDefaultHost(attrs[n.spec.HostFrom])
	}
	if n.spec.SeverityFrom != "" {
		rawSev := strings.TrimSpace(attrs[n.spec.SeverityFrom])
		if mapped, ok := n.spec.SeverityMap[rawSev]; ok {
			ctx.setDefaultSeverity(mapped)
		} else if mapped, ok := n.spec.SeverityMap[strings.ToLower(rawSev)]; ok {
			ctx.setDefaultSeverity(mapped)
		} else {
			ctx.setDefaultSeverity(rawSev)
		}
	}
	if n.spec.BodyFrom != "" {
		ctx.setDefaultBody(attrs[n.spec.BodyFrom])
	}
	return true
}

// LoadLogMappersFromDir reads and compiles all *.yml / *.yaml log mapper specs in dir.
func LoadLogMappersFromDir(dir string) ([]LogNormalizer, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("ingest: read mappers dir %s: %w", dir, err)
	}
	var files []string
	for _, ent := range entries {
		if ent.IsDir() {
			continue
		}
		ext := strings.ToLower(filepath.Ext(ent.Name()))
		if ext == ".yml" || ext == ".yaml" {
			files = append(files, ent.Name())
		}
	}
	sort.Strings(files)

	out := make([]LogNormalizer, 0)
	for _, name := range files {
		raw, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			return nil, fmt.Errorf("ingest: read mapper %s: %w", name, err)
		}
		var spec YAMLMapperSpec
		if err := yaml.Unmarshal(raw, &spec); err != nil {
			return nil, fmt.Errorf("ingest: parse mapper %s: %w", name, err)
		}
		if strings.TrimSpace(spec.Name) == "" {
			return nil, fmt.Errorf("ingest: mapper %s missing required name", name)
		}
		if spec.Match.SourceType == "" && len(spec.Match.HasKeys) == 0 && len(spec.Match.Equals) == 0 {
			return nil, fmt.Errorf("ingest: mapper %s (%s) must define at least one match predicate", name, spec.Name)
		}
		out = append(out, &yamlLogNormalizer{spec: spec})
	}
	return out, nil
}
