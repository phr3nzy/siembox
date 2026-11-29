package siem

import (
	"math"
	"strings"
	"time"
)

const (
	entityRiskHalfLifeHours = 24.0
	maxEntityRiskScore      = 100.0
	maxRecentRulesPerEntity = 10
)

// SeverityWeight returns the additive entity risk score delta for a signal severity.
func SeverityWeight(severity string) float64 {
	switch strings.ToLower(strings.TrimSpace(severity)) {
	case "low", "informational", "info":
		return 10.0
	case "medium":
		return 25.0
	case "high":
		return 50.0
	case "critical", "crit":
		return 80.0
	default:
		return 25.0
	}
}

// DecayScore applies exponential 24-hour half-life decay: score * 0.5^(elapsedHours/24), clamped to [0, 100].
func DecayScore(score float64, fromTSNano, nowTSNano int64) float64 {
	if score <= 0 || math.IsNaN(score) {
		return 0
	}
	decayed := score
	if nowTSNano > fromTSNano && fromTSNano > 0 {
		elapsedHours := float64(nowTSNano-fromTSNano) / float64(time.Hour)
		decayed = score * math.Pow(0.5, elapsedHours/entityRiskHalfLifeHours)
	}
	if decayed < 0.001 {
		return 0
	}
	if decayed > maxEntityRiskScore {
		return maxEntityRiskScore
	}
	return decayed
}

func inferSignalEntity(rule *CompiledRule, ev eventAccessor, attrs map[string]string) (string, string) {
	if rule != nil && rule.Correlation.EntityField != "" {
		if t, id := classifyEntityField(rule.Correlation.EntityField, ev.firstFieldValue(rule.Correlation.EntityField)); id != "" {
			return t, id
		}
	}
	if rule != nil {
		for _, f := range rule.Correlation.GroupBy {
			if t, id := classifyEntityField(f, firstNonEmpty(ev.firstFieldValue(f), attrs[f])); t != "" && id != "" {
				return t, id
			}
		}
	}

	if u := firstNonEmpty(ev.firstFieldValue("user.name"), attrs["user.name"], attrs["user"]); u != "" {
		return "user", u
	}
	if ip := firstNonEmpty(ev.firstFieldValue("src_ip"), attrs["src_ip"]); ip != "" {
		return "ip", ip
	}
	if h := firstNonEmpty(ev.host(), attrs["host"]); h != "" {
		return "host", h
	}
	if svc := firstNonEmpty(ev.service(), attrs["service"]); svc != "" {
		return "service", svc
	}
	return "", ""
}

func classifyEntityField(field, val string) (string, string) {
	val = strings.TrimSpace(val)
	if val == "" {
		return "", ""
	}
	switch strings.TrimPrefix(strings.ToLower(strings.TrimSpace(field)), "attrs.") {
	case "user", "user.name", "username", "suser", "duser":
		return "user", val
	case "src_ip", "dst_ip", "client.address", "source.ip", "ip":
		return "ip", val
	case "host", "host.name", "hostname":
		return "host", val
	case "service", "service.name":
		return "service", val
	default:
		return "", ""
	}
}

func prependRecentRule(existing []string, ruleID string) []string {
	out := make([]string, 0, len(existing)+1)
	out = append(out, ruleID)
	for _, r := range existing {
		if r != ruleID && r != "" {
			out = append(out, r)
		}
		if len(out) >= maxRecentRulesPerEntity {
			break
		}
	}
	return out
}
