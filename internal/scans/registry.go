package scans

import (
	"bytes"
	"encoding/json"
	"strings"
	"sync/atomic"
	"time"

	"github.com/phr3nzy/siembox/internal/model"
)

// ScanParser parses one scanner report format into normalized ScanRun + ScanFindings.
type ScanParser interface {
	Name() string
	DefaultReconcile() bool
	Detect(probe map[string]json.RawMessage, trimmed []byte, hint string) bool
	Parse(meta model.ScanIngestMetadata, raw []byte, now time.Time) (model.ScanRun, []model.ScanFinding, error)
}

type builtinScanParser struct {
	name             string
	defaultReconcile bool
	detectFn         func(probe map[string]json.RawMessage, trimmed []byte, hint string) bool
	parseFn          func(meta model.ScanIngestMetadata, raw []byte, now time.Time) (model.ScanRun, []model.ScanFinding, error)
}

func (p builtinScanParser) Name() string             { return p.name }
func (p builtinScanParser) DefaultReconcile() bool   { return p.defaultReconcile }
func (p builtinScanParser) Detect(probe map[string]json.RawMessage, trimmed []byte, hint string) bool {
	if p.detectFn == nil {
		return false
	}
	return p.detectFn(probe, trimmed, hint)
}
func (p builtinScanParser) Parse(meta model.ScanIngestMetadata, raw []byte, now time.Time) (model.ScanRun, []model.ScanFinding, error) {
	return p.parseFn(meta, raw, now)
}

var (
	builtinScanParsers = []ScanParser{
		// 1. Standard envelopes & schemas
		builtinScanParser{name: FormatGeneric, defaultReconcile: false, detectFn: detectGeneric, parseFn: parseGeneric},
		builtinScanParser{name: FormatCycloneDX, defaultReconcile: true, detectFn: detectCycloneDX, parseFn: parseCycloneDX},
		builtinScanParser{name: FormatGitLab, defaultReconcile: true, detectFn: detectGitLab, parseFn: parseGitLab},
		builtinScanParser{name: FormatSARIF, defaultReconcile: true, detectFn: detectSARIF, parseFn: parseSARIF},

		// 2. Cloud CSPM / Unified security findings
		builtinScanParser{name: FormatASFF, defaultReconcile: false, detectFn: detectASFF, parseFn: parseASFF},
		builtinScanParser{name: FormatProwler, defaultReconcile: false, detectFn: detectProwler, parseFn: parseProwler},
		builtinScanParser{name: FormatOCSF, defaultReconcile: false, detectFn: detectOCSF, parseFn: parseOCSF},
		builtinScanParser{name: FormatGCPSCC, defaultReconcile: false, detectFn: detectGCPSCC, parseFn: parseGCPSCC},
		builtinScanParser{name: FormatAzureDefender, defaultReconcile: false, detectFn: detectAzureDefender, parseFn: parseAzureDefender},

		// 3. Dedicated open & commercial scanners
		builtinScanParser{name: FormatZAP, defaultReconcile: false, detectFn: detectZAP, parseFn: parseZAP},
		builtinScanParser{name: FormatBurp, defaultReconcile: false, detectFn: detectBurp, parseFn: parseBurp},
		builtinScanParser{name: FormatNuclei, defaultReconcile: false, detectFn: detectNuclei, parseFn: parseNuclei},
		builtinScanParser{name: FormatCheckov, defaultReconcile: true, detectFn: detectCheckov, parseFn: parseCheckov},
		builtinScanParser{name: FormatKICS, defaultReconcile: true, detectFn: detectKICS, parseFn: parseKICS},
		builtinScanParser{name: FormatKubescape, defaultReconcile: false, detectFn: detectKubescape, parseFn: parseKubescape},
		builtinScanParser{name: FormatGrype, defaultReconcile: true, detectFn: detectGrype, parseFn: parseGrype},
		builtinScanParser{name: FormatOSV, defaultReconcile: true, detectFn: detectOSV, parseFn: parseOSV},
		builtinScanParser{name: FormatTruffleHog, defaultReconcile: true, detectFn: detectTruffleHog, parseFn: parseTruffleHog},
		builtinScanParser{name: FormatSnyk, defaultReconcile: true, detectFn: detectSnyk, parseFn: parseSnyk},
		builtinScanParser{name: FormatWiz, defaultReconcile: false, detectFn: detectWiz, parseFn: parseWiz},
		builtinScanParser{name: FormatSonarQube, defaultReconcile: true, detectFn: detectSonarQube, parseFn: parseSonarQube},
		builtinScanParser{name: FormatTenable, defaultReconcile: false, detectFn: detectTenable, parseFn: parseTenable},
		builtinScanParser{name: FormatCrowdStrike, defaultReconcile: false, detectFn: detectCrowdStrike, parseFn: parseCrowdStrike},
		builtinScanParser{name: FormatTrivy, defaultReconcile: true, detectFn: detectTrivy, parseFn: parseTrivy},
		builtinScanParser{name: FormatSemgrep, defaultReconcile: true, detectFn: detectSemgrep, parseFn: parseSemgrep},
		builtinScanParser{name: FormatGitleaks, defaultReconcile: true, detectFn: detectGitleaks, parseFn: parseGitleaks},
	}
	customScanParsers atomic.Pointer[[]ScanParser]
)

// SetCustomScanParsers atomically installs custom YAML scan parsers evaluated ahead of fallbacks.
func SetCustomScanParsers(parsers []ScanParser) {
	cp := make([]ScanParser, len(parsers))
	copy(cp, parsers)
	customScanParsers.Store(&cp)
}

// SupportedFormats returns all registered built-in and custom scan format names.
func SupportedFormats() []string {
	var names []string
	if customPtr := customScanParsers.Load(); customPtr != nil {
		for _, p := range *customPtr {
			names = append(names, p.Name())
		}
	}
	for _, p := range builtinScanParsers {
		names = append(names, p.Name())
	}
	return names
}

func findScanParserByName(format string) (ScanParser, bool) {
	f := strings.ToLower(strings.TrimSpace(format))
	if f == "securityhub" {
		f = FormatASFF
	}
	if customPtr := customScanParsers.Load(); customPtr != nil {
		for _, p := range *customPtr {
			if strings.EqualFold(p.Name(), f) {
				return p, true
			}
		}
	}
	for _, p := range builtinScanParsers {
		if p.Name() == f {
			return p, true
		}
	}
	return nil, false
}

func detectScanParser(trimmed []byte, scannerHint string) (ScanParser, bool) {
	hint := strings.ToLower(strings.TrimSpace(scannerHint))
	probe := probeFirstJSONObject(trimmed)

	// Custom YAML parsers can claim proprietary schemas before generic fallbacks.
	if customPtr := customScanParsers.Load(); customPtr != nil {
		for _, p := range *customPtr {
			if p.Detect(probe, trimmed, hint) {
				return p, true
			}
		}
	}

	// Fast hint override for ambiguous top-level arrays or custom OCSF exports.
	if strings.Contains(hint, "ocsf") && hasKeyFold(probe, "class_uid") {
		if p, ok := findScanParserByName(FormatOCSF); ok {
			return p, true
		}
	}

	for _, p := range builtinScanParsers {
		if p.Detect(probe, trimmed, hint) {
			return p, true
		}
	}

	// Scanner hint fallback when payload structure was minimal.
	for _, p := range builtinScanParsers {
		if hint != "" && strings.Contains(hint, p.Name()) {
			return p, true
		}
	}
	if strings.Contains(hint, "securityhub") {
		return findScanParserByName(FormatASFF)
	}
	if len(trimmed) > 0 && trimmed[0] == '[' {
		return findScanParserByName(FormatGitleaks)
	}
	return nil, false
}

func probeFirstJSONObject(trimmed []byte) map[string]json.RawMessage {
	if len(trimmed) == 0 {
		return nil
	}
	if trimmed[0] == '[' {
		var arr []json.RawMessage
		if json.Unmarshal(trimmed, &arr) == nil && len(arr) > 0 {
			var obj map[string]json.RawMessage
			if json.Unmarshal(arr[0], &obj) == nil {
				return obj
			}
		}
		return nil
	}
	if trimmed[0] == '{' {
		var obj map[string]json.RawMessage
		if json.Unmarshal(trimmed, &obj) == nil {
			return obj
		}
		// Fallback to first NDJSON object line.
		if idx := bytes.IndexByte(trimmed, '\n'); idx > 0 {
			line := bytes.TrimSpace(trimmed[:idx])
			if json.Unmarshal(line, &obj) == nil {
				return obj
			}
		}
	}
	return nil
}

// --- Detection Predicates for Existing 9 Formats ---

func detectASFF(probe map[string]json.RawMessage, _ []byte, hint string) bool {
	if len(probe) == 0 {
		return strings.Contains(hint, "asff") || strings.Contains(hint, "securityhub")
	}
	return hasKeyFold(probe, "Findings") || (hasKeyFold(probe, "AwsAccountId") && hasKeyFold(probe, "GeneratorId"))
}

func detectZAP(probe map[string]json.RawMessage, _ []byte, _ string) bool {
	return hasKeyFold(probe, "site") && (hasKeyFold(probe, "@version") || hasKeyFold(probe, "@programName"))
}

func detectNuclei(probe map[string]json.RawMessage, _ []byte, hint string) bool {
	if len(probe) == 0 {
		return strings.Contains(hint, "nuclei")
	}
	return hasKeyFold(probe, "template-id") || hasKeyFold(probe, "matched-at")
}

func detectCheckov(probe map[string]json.RawMessage, _ []byte, _ string) bool {
	if hasKeyFold(probe, "check_type") {
		return true
	}
	if rawRes, ok := probe["results"]; ok {
		b := bytes.TrimSpace(rawRes)
		if len(b) > 0 && b[0] == '{' {
			var resObj map[string]json.RawMessage
			if json.Unmarshal(b, &resObj) == nil && hasKeyFold(resObj, "failed_checks") {
				return true
			}
		}
	}
	return false
}

func detectProwler(probe map[string]json.RawMessage, _ []byte, hint string) bool {
	if strings.Contains(hint, "ocsf") && !strings.Contains(hint, "prowler") {
		return false
	}
	if hasKeyFold(probe, "CheckID") && (hasKeyFold(probe, "Status") || hasKeyFold(probe, "StatusExtended")) {
		return true
	}
	if hasKeyFold(probe, "finding_info") && (hasKeyFold(probe, "status_code") || hasKeyFold(probe, "unmapped")) {
		if rawUnmapped, ok := getKeyFold(probe, "unmapped"); ok {
			var u map[string]json.RawMessage
			if json.Unmarshal(rawUnmapped, &u) == nil && hasKeyFold(u, "check_id") {
				return true
			}
		}
		if strings.Contains(hint, "prowler") {
			return true
		}
		// Keep legacy compatibility for Prowler OCSF payloads carrying metadata.product.name="Prowler" or status_code without OCSF class_uid override.
		if !hasKeyFold(probe, "class_uid") {
			return true
		}
		if rawMeta, ok := getKeyFold(probe, "metadata"); ok && bytes.Contains(bytes.ToLower(rawMeta), []byte("prowler")) {
			return true
		}
	}
	return false
}

func detectSARIF(probe map[string]json.RawMessage, _ []byte, _ string) bool {
	if hasKeyFold(probe, "$schema") && hasKeyFold(probe, "runs") {
		return true
	}
	if hasKeyFold(probe, "runs") && hasKeyFold(probe, "version") {
		var ver string
		if rawV, ok := getKeyFold(probe, "version"); ok {
			_ = json.Unmarshal(rawV, &ver)
		}
		return strings.HasPrefix(ver, "2.1") || hasKeyFold(probe, "runs")
	}
	return false
}

func detectTrivy(probe map[string]json.RawMessage, _ []byte, _ string) bool {
	if hasKeyFold(probe, "SchemaVersion") || hasKeyFold(probe, "ArtifactType") {
		return true
	}
	if hasKeyFold(probe, "Results") {
		_, exactLower := probe["results"]
		return !exactLower
	}
	return false
}

func detectSemgrep(probe map[string]json.RawMessage, _ []byte, _ string) bool {
	_, exactLower := probe["results"]
	return exactLower && !hasKeyFold(probe, "summary") && !hasKeyFold(probe, "controls")
}

func detectGitleaks(probe map[string]json.RawMessage, trimmed []byte, hint string) bool {
	if hasKeyFold(probe, "RuleID") && hasKeyFold(probe, "Secret") && hasKeyFold(probe, "Match") {
		return true
	}
	if len(trimmed) > 0 && trimmed[0] == '[' && strings.Contains(hint, "gitleaks") {
		return true
	}
	return false
}
