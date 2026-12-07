package scans

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/phr3nzy/siembox/internal/model"
	"gopkg.in/yaml.v3"
)

// YAMLScanMapperSpec defines a declarative YAML rule for parsing custom proprietary JSON/NDJSON
// security scanner reports into Siembox ScanFindings without modifying Go source code.
type YAMLScanMapperSpec struct {
	Name             string   `yaml:"name"`
	Scanner          string   `yaml:"scanner"`
	DefaultReconcile *bool    `yaml:"default_reconcile"`
	ArtifactType     string   `yaml:"artifact_type"`
	Category         string   `yaml:"category"`
	MatchHasKeys     []string `yaml:"match_has_keys"`
	ItemsPath        string   `yaml:"items_path"`
	RuleIDPath       string   `yaml:"rule_id_path"`
	TitlePath        string   `yaml:"title_path"`
	DescriptionPath  string   `yaml:"description_path"`
	SeverityPath     string   `yaml:"severity_path"`
	FilePath         string   `yaml:"file_path"`
	LinePath         string   `yaml:"line_path"`
	PackagePath      string   `yaml:"package_path"`
	VersionPath      string   `yaml:"version_path"`
	FixedVersionPath string   `yaml:"fixed_version_path"`
	CVEPath          string   `yaml:"cve_path"`
	ResourcePath     string   `yaml:"resource_path"`
	SecretPath       string   `yaml:"secret_path"`
	RemediationPath  string   `yaml:"remediation_path"`
}

type yamlScanParser struct {
	spec YAMLScanParserSpecWrapper
}

type YAMLScanParserSpecWrapper = YAMLScanMapperSpec

func (p *yamlScanParser) Name() string { return strings.ToLower(strings.TrimSpace(p.spec.Name)) }

func (p *yamlScanParser) DefaultReconcile() bool {
	if p.spec.DefaultReconcile != nil {
		return *p.spec.DefaultReconcile
	}
	return true
}

func (p *yamlScanParser) Detect(probe map[string]json.RawMessage, trimmed []byte, hint string) bool {
	if hint != "" && strings.EqualFold(strings.TrimSpace(hint), p.Name()) {
		return true
	}
	if len(p.spec.MatchHasKeys) == 0 || len(probe) == 0 {
		return false
	}
	for _, k := range p.spec.MatchHasKeys {
		if !hasKeyFold(probe, k) {
			return false
		}
	}
	return true
}

func (p *yamlScanParser) Parse(meta model.ScanIngestMetadata, raw []byte, now time.Time) (model.ScanRun, []model.ScanFinding, error) {
	items, err := extractAnyItemsByPath(raw, p.spec.ItemsPath)
	if err != nil {
		return model.ScanRun{}, nil, fmt.Errorf("scans: parse yaml mapper %s: %w", p.spec.Name, err)
	}

	scannerName := firstNonEmpty(meta.Scanner, p.spec.Scanner, p.Name())
	cat := firstNonEmpty(p.spec.Category, model.FindingCategorySAST)
	artType := firstNonEmpty(p.spec.ArtifactType, "repo")
	run := model.ScanRun{
		Timestamp:    now.UnixNano(),
		Scanner:      scannerName,
		Format:       p.Name(),
		ArtifactType: artType,
	}

	out := make([]model.ScanFinding, 0)
	for _, item := range items {
		m, ok := item.(map[string]any)
		if !ok {
			continue
		}
		ruleID := firstNonEmpty(lookupStringPath(m, p.spec.RuleIDPath), "custom-rule")
		title := firstNonEmpty(lookupStringPath(m, p.spec.TitlePath), ruleID)
		desc := lookupStringPath(m, p.spec.DescriptionPath)
		sev := normalizeSeverity(lookupStringPath(m, p.spec.SeverityPath), 0)
		filePath := lookupStringPath(m, p.spec.FilePath)
		line, _ := strconv.Atoi(lookupStringPath(m, p.spec.LinePath))
		pkg := lookupStringPath(m, p.spec.PackagePath)
		ver := lookupStringPath(m, p.spec.VersionPath)
		fixed := lookupStringPath(m, p.spec.FixedVersionPath)
		cve := lookupStringPath(m, p.spec.CVEPath)
		resID := lookupStringPath(m, p.spec.ResourcePath)
		remed := lookupStringPath(m, p.spec.RemediationPath)
		if secret := lookupStringPath(m, p.spec.SecretPath); secret != "" {
			title = redactSecretFromText(title, secret)
			desc = redactSecretFromText(desc, secret)
		}

		fp := buildFingerprint(scannerName, cat, ruleID, filePath, pkg, cve, resID, strconv.Itoa(line))
		out = append(out, model.ScanFinding{
			Fingerprint:      fp,
			Scanner:          scannerName,
			Category:         cat,
			RuleID:           ruleID,
			Title:            truncateText(title, 280),
			Description:      truncateText(desc, 1200),
			Severity:         sev,
			FilePath:         filePath,
			StartLine:        line,
			EndLine:          line,
			Package:          pkg,
			InstalledVersion: ver,
			FixedVersion:     fixed,
			CVE:              cve,
			ResourceID:       resID,
			Remediation:      truncateText(remed, 1024),
		})
	}
	return run, out, nil
}

// LoadScanMappersFromDir reads and validates YAML scan mapper definitions in dir.
func LoadScanMappersFromDir(dir string) ([]ScanParser, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("scans: read scan mappers dir %s: %w", dir, err)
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

	out := make([]ScanParser, 0)
	for _, name := range files {
		raw, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			return nil, fmt.Errorf("scans: read mapper %s: %w", name, err)
		}
		var spec YAMLScanMapperSpec
		if err := yaml.Unmarshal(raw, &spec); err != nil {
			return nil, fmt.Errorf("scans: parse mapper %s: %w", name, err)
		}
		if strings.TrimSpace(spec.Name) == "" {
			return nil, fmt.Errorf("scans: scan mapper %s missing required name", name)
		}
		if len(spec.MatchHasKeys) == 0 && strings.TrimSpace(spec.Scanner) == "" {
			return nil, fmt.Errorf("scans: scan mapper %s (%s) must define match_has_keys or scanner", name, spec.Name)
		}
		out = append(out, &yamlScanParser{spec: spec})
	}
	return out, nil
}

func extractAnyItemsByPath(raw []byte, pathExpr string) ([]any, error) {
	recs, err := parseJSONRecords(raw)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(pathExpr) == "" {
		items := make([]any, 0)
		for _, rec := range recs {
			var v any
			if unmarshalErr := unmarshalJSONUseNumber(rec, &v); unmarshalErr == nil {
				items = append(items, v)
			}
		}
		return items, nil
	}
	var root any
	if err := unmarshalJSONUseNumber(raw, &root); err != nil {
		return nil, err
	}
	cur := lookupAnyPath(root, pathExpr)
	switch t := cur.(type) {
	case []any:
		return t, nil
	case map[string]any:
		return []any{t}, nil
	default:
		return nil, nil
	}
}

func unmarshalJSONUseNumber(raw []byte, dst any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	return dec.Decode(dst)
}

func lookupAnyPath(root any, pathExpr string) any {
	cur := root
	for _, seg := range strings.Split(strings.TrimSpace(pathExpr), ".") {
		if seg == "" {
			continue
		}
		m, ok := cur.(map[string]any)
		if !ok {
			return nil
		}
		cur = m[seg]
	}
	return cur
}

func lookupStringPath(m map[string]any, pathExpr string) string {
	if strings.TrimSpace(pathExpr) == "" {
		return ""
	}
	val := lookupAnyPath(m, pathExpr)
	if val == nil {
		return ""
	}
	return strings.TrimSpace(fmt.Sprintf("%v", val))
}
