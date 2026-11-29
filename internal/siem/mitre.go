package siem

import (
	"sort"
	"strings"

	"github.com/phr3nzy/siembox/internal/model"
)

// MITRETacticDef describes a canonical MITRE ATT&CK Enterprise tactic.
type MITRETacticDef struct {
	ID   string `json:"id"`
	Slug string `json:"slug"`
	Name string `json:"name"`
}

// MITRETechniqueDef describes a known MITRE ATT&CK Enterprise technique or sub-technique.
type MITRETechniqueDef struct {
	ID     string
	Name   string
	Tactic string // canonical tactic slug
}

// MITRETechniqueCoverage summarizes rule and live signal coverage for one ATT&CK technique.
type MITRETechniqueCoverage struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Tactic      string   `json:"tactic"`
	RuleCount   int      `json:"rule_count"`
	RuleIDs     []string `json:"rule_ids,omitempty"`
	SignalCount int      `json:"signal_count"`
}

// MITRETacticCoverage summarizes rule and signal coverage for one ATT&CK tactic column.
type MITRETacticCoverage struct {
	ID              string                   `json:"id"`
	Slug            string                   `json:"slug"`
	Name            string                   `json:"name"`
	ActiveRuleCount int                      `json:"active_rule_count"`
	SignalCount     int                      `json:"signal_count"`
	Techniques      []MITRETechniqueCoverage `json:"techniques"`
}

// MITRECoverage represents the full tenant MITRE ATT&CK Enterprise coverage matrix.
type MITRECoverage struct {
	TenantID          string                `json:"tenant_id"`
	TotalActiveRules  int                   `json:"total_active_rules"`
	CoveredTactics    int                   `json:"covered_tactics"`
	CoveredTechniques int                   `json:"covered_techniques"`
	TotalSignalCount  int                   `json:"total_signal_count"`
	Tactics           []MITRETacticCoverage `json:"tactics"`
}

var enterpriseTactics = []MITRETacticDef{
	{ID: "TA0043", Slug: "reconnaissance", Name: "Reconnaissance"},
	{ID: "TA0042", Slug: "resource_development", Name: "Resource Development"},
	{ID: "TA0001", Slug: "initial_access", Name: "Initial Access"},
	{ID: "TA0002", Slug: "execution", Name: "Execution"},
	{ID: "TA0003", Slug: "persistence", Name: "Persistence"},
	{ID: "TA0004", Slug: "privilege_escalation", Name: "Privilege Escalation"},
	{ID: "TA0005", Slug: "defense_evasion", Name: "Defense Evasion"},
	{ID: "TA0006", Slug: "credential_access", Name: "Credential Access"},
	{ID: "TA0007", Slug: "discovery", Name: "Discovery"},
	{ID: "TA0008", Slug: "lateral_movement", Name: "Lateral Movement"},
	{ID: "TA0009", Slug: "collection", Name: "Collection"},
	{ID: "TA0011", Slug: "command_and_control", Name: "Command and Control"},
	{ID: "TA0010", Slug: "exfiltration", Name: "Exfiltration"},
	{ID: "TA0040", Slug: "impact", Name: "Impact"},
}

var tacticBySlug = func() map[string]MITRETacticDef {
	m := make(map[string]MITRETacticDef, len(enterpriseTactics))
	for _, t := range enterpriseTactics {
		m[t.Slug] = t
	}
	return m
}()

var knownTechniques = map[string]MITRETechniqueDef{
	"T1595":     {ID: "T1595", Name: "Active Scanning", Tactic: "reconnaissance"},
	"T1595.002": {ID: "T1595.002", Name: "Vulnerability Scanning", Tactic: "reconnaissance"},
	"T1592":     {ID: "T1592", Name: "Gather Victim Host Information", Tactic: "reconnaissance"},
	"T1587":     {ID: "T1587", Name: "Develop Capabilities", Tactic: "resource_development"},
	"T1608":     {ID: "T1608", Name: "Stage Capabilities", Tactic: "resource_development"},
	"T1190":     {ID: "T1190", Name: "Exploit Public-Facing Application", Tactic: "initial_access"},
	"T1195":     {ID: "T1195", Name: "Supply Chain Compromise", Tactic: "initial_access"},
	"T1195.002": {ID: "T1195.002", Name: "Compromise Software Supply Chain", Tactic: "initial_access"},
	"T1078":     {ID: "T1078", Name: "Valid Accounts", Tactic: "initial_access"},
	"T1078.004": {ID: "T1078.004", Name: "Valid Accounts: Cloud Accounts", Tactic: "initial_access"},
	"T1059":     {ID: "T1059", Name: "Command and Scripting Interpreter", Tactic: "execution"},
	"T1059.004": {ID: "T1059.004", Name: "Unix Shell", Tactic: "execution"},
	"T1059.007": {ID: "T1059.007", Name: "JavaScript", Tactic: "execution"},
	"T1053":     {ID: "T1053", Name: "Scheduled Task/Job", Tactic: "persistence"},
	"T1053.003": {ID: "T1053.003", Name: "Cron", Tactic: "persistence"},
	"T1525":     {ID: "T1525", Name: "Implant Internal Image", Tactic: "persistence"},
	"T1543":     {ID: "T1543", Name: "Create or Modify System Process", Tactic: "persistence"},
	"T1543.002": {ID: "T1543.002", Name: "Systemd Service", Tactic: "persistence"},
	"T1574":     {ID: "T1574", Name: "Hijack Execution Flow", Tactic: "persistence"},
	"T1574.006": {ID: "T1574.006", Name: "Dynamic Linker Hijacking", Tactic: "persistence"},
	"T1098":     {ID: "T1098", Name: "Account Manipulation", Tactic: "persistence"},
	"T1098.001": {ID: "T1098.001", Name: "Additional Cloud Credentials", Tactic: "persistence"},
	"T1548":     {ID: "T1548", Name: "Abuse Elevation Control Mechanism", Tactic: "privilege_escalation"},
	"T1548.003": {ID: "T1548.003", Name: "Sudo and Sudo Caching", Tactic: "privilege_escalation"},
	"T1611":     {ID: "T1611", Name: "Escape to Host", Tactic: "privilege_escalation"},
	"T1014":     {ID: "T1014", Name: "Rootkit", Tactic: "defense_evasion"},
	"T1070":     {ID: "T1070", Name: "Indicator Removal", Tactic: "defense_evasion"},
	"T1070.002": {ID: "T1070.002", Name: "Clear Linux or Mac System Logs", Tactic: "defense_evasion"},
	"T1562":     {ID: "T1562", Name: "Impair Defenses", Tactic: "defense_evasion"},
	"T1562.001": {ID: "T1562.001", Name: "Disable or Modify Tools", Tactic: "defense_evasion"},
	"T1562.007": {ID: "T1562.007", Name: "Disable or Modify Cloud Firewall", Tactic: "defense_evasion"},
	"T1562.008": {ID: "T1562.008", Name: "Disable or Modify Cloud Logs", Tactic: "defense_evasion"},
	"T1550":     {ID: "T1550", Name: "Use Alternate Authentication Material", Tactic: "defense_evasion"},
	"T1550.001": {ID: "T1550.001", Name: "Application Access Token", Tactic: "credential_access"},
	"T1110":     {ID: "T1110", Name: "Brute Force", Tactic: "credential_access"},
	"T1110.001": {ID: "T1110.001", Name: "Password Guessing", Tactic: "credential_access"},
	"T1110.004": {ID: "T1110.004", Name: "Credential Stuffing", Tactic: "credential_access"},
	"T1003":     {ID: "T1003", Name: "OS Credential Dumping", Tactic: "credential_access"},
	"T1003.008": {ID: "T1003.008", Name: "/etc/passwd and /etc/shadow", Tactic: "credential_access"},
	"T1552":     {ID: "T1552", Name: "Unsecured Credentials", Tactic: "credential_access"},
	"T1552.001": {ID: "T1552.001", Name: "Credentials In Files", Tactic: "credential_access"},
	"T1552.005": {ID: "T1552.005", Name: "Cloud Instance Metadata API", Tactic: "credential_access"},
	"T1552.007": {ID: "T1552.007", Name: "Container API", Tactic: "credential_access"},
	"T1555":     {ID: "T1555", Name: "Credentials from Password Stores", Tactic: "credential_access"},
	"T1557":     {ID: "T1557", Name: "Adversary-in-the-Middle", Tactic: "credential_access"},
	"T1046":     {ID: "T1046", Name: "Network Service Discovery", Tactic: "discovery"},
	"T1021":     {ID: "T1021", Name: "Remote Services", Tactic: "lateral_movement"},
	"T1021.004": {ID: "T1021.004", Name: "SSH", Tactic: "lateral_movement"},
	"T1005":     {ID: "T1005", Name: "Data from Local System", Tactic: "collection"},
	"T1530":     {ID: "T1530", Name: "Data from Cloud Storage", Tactic: "collection"},
	"T1071":     {ID: "T1071", Name: "Application Layer Protocol", Tactic: "command_and_control"},
	"T1071.001": {ID: "T1071.001", Name: "Web Protocols", Tactic: "command_and_control"},
	"T1071.004": {ID: "T1071.004", Name: "DNS", Tactic: "command_and_control"},
	"T1572":     {ID: "T1572", Name: "Protocol Tunneling", Tactic: "command_and_control"},
	"T1573":     {ID: "T1573", Name: "Encrypted Channel", Tactic: "command_and_control"},
	"T1041":     {ID: "T1041", Name: "Exfiltration Over C2 Channel", Tactic: "exfiltration"},
	"T1048":     {ID: "T1048", Name: "Exfiltration Over Alternative Protocol", Tactic: "exfiltration"},
	"T1048.003": {ID: "T1048.003", Name: "Exfiltration Over Unencrypted Non-C2 Protocol", Tactic: "exfiltration"},
	"T1485":     {ID: "T1485", Name: "Data Destruction", Tactic: "impact"},
	"T1486":     {ID: "T1486", Name: "Data Encrypted for Impact", Tactic: "impact"},
	"T1490":     {ID: "T1490", Name: "Inhibit System Recovery", Tactic: "impact"},
	"T1496":     {ID: "T1496", Name: "Resource Hijacking", Tactic: "impact"},
	"T1498":     {ID: "T1498", Name: "Network Denial of Service", Tactic: "impact"},
	"T1499":     {ID: "T1499", Name: "Endpoint Denial of Service", Tactic: "impact"},
	"T1529":     {ID: "T1529", Name: "System Shutdown/Reboot", Tactic: "impact"},
	"T1657":     {ID: "T1657", Name: "Financial Theft", Tactic: "impact"},
}

func lookupTechnique(id string) MITRETechniqueDef {
	upper := strings.ToUpper(strings.TrimSpace(id))
	if def, ok := knownTechniques[upper]; ok {
		return def
	}
	if dot := strings.IndexByte(upper, '.'); dot > 0 {
		if parent, ok := knownTechniques[upper[:dot]]; ok {
			return MITRETechniqueDef{
				ID:     upper,
				Name:   parent.Name + " (" + upper + ")",
				Tactic: parent.Tactic,
			}
		}
	}
	return MITRETechniqueDef{
		ID:     upper,
		Name:   upper,
		Tactic: "execution",
	}
}

func parseMITRETags(tags []string) ([]string, []string) {
	seenTactic := make(map[string]bool)
	seenTech := make(map[string]bool)
	var tactics []string
	var techniques []string

	for _, raw := range tags {
		tag := strings.ToLower(strings.TrimSpace(raw))
		if !strings.HasPrefix(tag, "attack.") {
			continue
		}
		rest := strings.TrimPrefix(tag, "attack.")
		restNorm := strings.ReplaceAll(rest, "-", "_")
		if _, ok := tacticBySlug[restNorm]; ok {
			if !seenTactic[restNorm] {
				seenTactic[restNorm] = true
				tactics = append(tactics, restNorm)
			}
			continue
		}
		if len(rest) >= 5 && rest[0] == 't' && rest[1] >= '0' && rest[1] <= '9' {
			techID := strings.ToUpper(rest)
			if !seenTech[techID] {
				seenTech[techID] = true
				techniques = append(techniques, techID)
			}
		}
	}

	if len(tactics) == 0 && len(techniques) > 0 {
		for _, techID := range techniques {
			def := lookupTechnique(techID)
			if def.Tactic != "" && !seenTactic[def.Tactic] {
				seenTactic[def.Tactic] = true
				tactics = append(tactics, def.Tactic)
			}
		}
	}
	return tactics, techniques
}

func buildMITRECoverage(tenantID string, activeRules []*CompiledRule, signals []model.SecuritySignal) *MITRECoverage {
	tacticRules := make(map[string]map[string]bool)
	tacticSignals := make(map[string]int)
	techRules := make(map[string][]string)
	techSignals := make(map[string]int)
	techPrimaryTactic := make(map[string]string)

	for _, r := range activeRules {
		for _, tac := range r.MITRETactics {
			if tacticRules[tac] == nil {
				tacticRules[tac] = make(map[string]bool)
			}
			tacticRules[tac][r.ID] = true
		}
		for _, tech := range r.MITRETechniques {
			techRules[tech] = appendUniqueStr(techRules[tech], r.ID)
			def := lookupTechnique(tech)
			assigned := def.Tactic
			if assigned == "" && len(r.MITRETactics) > 0 {
				assigned = r.MITRETactics[0]
			}
			if len(r.MITRETactics) > 0 {
				// Prefer explicit tactic on rule if knownTechniques default wasn't among rule's tactics
				found := false
				for _, rt := range r.MITRETactics {
					if rt == assigned {
						found = true
						break
					}
				}
				if !found {
					assigned = r.MITRETactics[0]
				}
			}
			if techPrimaryTactic[tech] == "" {
				techPrimaryTactic[tech] = assigned
			}
			if tacticRules[assigned] == nil {
				tacticRules[assigned] = make(map[string]bool)
			}
			tacticRules[assigned][r.ID] = true
		}
	}

	for _, sig := range signals {
		for _, tac := range sig.MITRETactics {
			tacticSignals[tac]++
		}
		for _, tech := range sig.MITRETechniques {
			techSignals[tech]++
			if techPrimaryTactic[tech] == "" {
				def := lookupTechnique(tech)
				techPrimaryTactic[tech] = def.Tactic
			}
		}
	}

	allTechsByTactic := make(map[string][]string)
	seenTech := make(map[string]bool)
	for tech, tac := range techPrimaryTactic {
		seenTech[tech] = true
		allTechsByTactic[tac] = append(allTechsByTactic[tac], tech)
	}
	for tech, def := range knownTechniques {
		if !seenTech[tech] {
			allTechsByTactic[def.Tactic] = append(allTechsByTactic[def.Tactic], tech)
		}
	}

	out := &MITRECoverage{
		TenantID:         tenantID,
		TotalActiveRules: len(activeRules),
		TotalSignalCount: len(signals),
		Tactics:          make([]MITRETacticCoverage, 0, len(enterpriseTactics)),
	}

	coveredTechSet := make(map[string]bool)
	for _, tacDef := range enterpriseTactics {
		techIDs := allTechsByTactic[tacDef.Slug]
		sort.Strings(techIDs)

		cells := make([]MITRETechniqueCoverage, 0, len(techIDs))
		for _, tid := range techIDs {
			def := lookupTechnique(tid)
			rIDs := techRules[tid]
			sort.Strings(rIDs)
			if len(rIDs) > 0 {
				coveredTechSet[tid] = true
			}
			cells = append(cells, MITRETechniqueCoverage{
				ID:          tid,
				Name:        def.Name,
				Tactic:      tacDef.Slug,
				RuleCount:   len(rIDs),
				RuleIDs:     rIDs,
				SignalCount: techSignals[tid],
			})
		}

		ruleCount := len(tacticRules[tacDef.Slug])
		if ruleCount > 0 {
			out.CoveredTactics++
		}
		out.Tactics = append(out.Tactics, MITRETacticCoverage{
			ID:              tacDef.ID,
			Slug:            tacDef.Slug,
			Name:            tacDef.Name,
			ActiveRuleCount: ruleCount,
			SignalCount:     tacticSignals[tacDef.Slug],
			Techniques:      cells,
		})
	}
	out.CoveredTechniques = len(coveredTechSet)
	return out
}

func appendUniqueStr(dst []string, val string) []string {
	for _, existing := range dst {
		if existing == val {
			return dst
		}
	}
	return append(dst, val)
}
