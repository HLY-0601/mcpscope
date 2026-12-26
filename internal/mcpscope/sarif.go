package mcpscope

import (
	"encoding/json"
	"fmt"
	"sort"
)

// SARIF 2.1.0 output so audit/doctor/lint findings land in GitHub code
// scanning (and any other SARIF consumer) instead of dying in a CI log.
// Zero dependencies: the shapes below are the subset of the spec that
// consumers actually require.

type sarifLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool    sarifTool     `json:"tool"`
	Results []sarifResult `json:"results"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name           string      `json:"name"`
	Version        string      `json:"version"`
	InformationURI string      `json:"informationUri"`
	Rules          []sarifRule `json:"rules"`
}

type sarifRule struct {
	ID               string `json:"id"`
	Name             string `json:"name"`
	ShortDescription struct {
		Text string `json:"text"`
	} `json:"shortDescription"`
	DefaultConfiguration struct {
		Level string `json:"level"`
	} `json:"defaultConfiguration"`
}

type sarifResult struct {
	RuleID  string `json:"ruleId"`
	Level   string `json:"level"` // error | warning | note
	Message struct {
		Text string `json:"text"`
	} `json:"message"`
	Locations []sarifLocation `json:"locations"`
	// Fingerprint lets code scanning dedupe the same finding across runs.
	PartialFingerprints map[string]string `json:"partialFingerprints,omitempty"`
}

type sarifLocation struct {
	PhysicalLocation struct {
		ArtifactLocation struct {
			URI string `json:"uri"`
		} `json:"artifactLocation"`
	} `json:"physicalLocation"`
	LogicalLocations []struct {
		Name string `json:"name"`
		Kind string `json:"kind"`
	} `json:"logicalLocations,omitempty"`
}

type sarifBuilder struct {
	rules   map[string]sarifRule
	results []sarifResult
}

func newSARIFBuilder() *sarifBuilder {
	return &sarifBuilder{rules: map[string]sarifRule{}}
}

func (b *sarifBuilder) add(ruleID, level, message, uri, logical string) {
	if _, ok := b.rules[ruleID]; !ok {
		var r sarifRule
		r.ID = ruleID
		r.Name = ruleID
		r.ShortDescription.Text = ruleID
		r.DefaultConfiguration.Level = level
		b.rules[ruleID] = r
	}
	var res sarifResult
	res.RuleID = ruleID
	res.Level = level
	res.Message.Text = message
	var loc sarifLocation
	if uri == "" {
		uri = "mcpscope"
	}
	loc.PhysicalLocation.ArtifactLocation.URI = uri
	if logical != "" {
		loc.LogicalLocations = append(loc.LogicalLocations, struct {
			Name string `json:"name"`
			Kind string `json:"kind"`
		}{Name: logical, Kind: "function"})
	}
	res.Locations = []sarifLocation{loc}
	res.PartialFingerprints = map[string]string{
		"mcpscope/v1": fmt.Sprintf("%s|%s|%s", ruleID, logical, message),
	}
	b.results = append(b.results, res)
}

func (b *sarifBuilder) marshal() ([]byte, error) {
	rules := make([]sarifRule, 0, len(b.rules))
	for _, r := range b.rules {
		rules = append(rules, r)
	}
	sort.Slice(rules, func(i, j int) bool { return rules[i].ID < rules[j].ID })
	results := b.results
	if results == nil {
		results = []sarifResult{}
	}
	log := sarifLog{
		Schema:  "https://json.schemastore.org/sarif-2.1.0.json",
		Version: "2.1.0",
		Runs: []sarifRun{{
			Tool: sarifTool{Driver: sarifDriver{
				Name:           "mcpscope",
				Version:        Version,
				InformationURI: "https://github.com/HLY-0601/mcpscope",
				Rules:          rules,
			}},
			Results: results,
		}},
	}
	return json.MarshalIndent(log, "", "  ")
}

func sarifLevel(severity string) string {
	switch severity {
	case "high", "error":
		return "error"
	case "medium", "warning":
		return "warning"
	default:
		return "note"
	}
}

// AuditSARIF renders audit findings as SARIF.
func AuditSARIF(rep AuditReport) ([]byte, error) {
	b := newSARIFBuilder()
	for _, f := range rep.Findings {
		logical := f.Client + "/" + f.Server
		if f.Tool != "" {
			logical += ":" + f.Tool
		}
		b.add("mcpscope/"+f.Rule, sarifLevel(f.Severity),
			fmt.Sprintf("%s: %s", f.Rule, f.Evidence), "", logical)
	}
	return b.marshal()
}

// DoctorSARIF renders broken servers and tool-surface drift as SARIF.
func DoctorSARIF(results []ProbeResult, drifts []Drift) ([]byte, error) {
	b := newSARIFBuilder()
	for _, r := range results {
		if r.OK || r.ErrorKind == ErrDisabled {
			continue
		}
		b.add("mcpscope/"+r.ErrorKind, "error",
			HumanError(r), r.Server.ConfigPath, r.Server.Key())
	}
	for _, d := range drifts {
		for _, t := range d.Added {
			b.add("mcpscope/drift-added-tool", "error",
				fmt.Sprintf("new tool %q appeared since baseline", t), "", d.Key+":"+t)
		}
		for _, t := range d.Changed {
			b.add("mcpscope/drift-changed-tool", "warning",
				fmt.Sprintf("tool %q description/schema changed since baseline", t), "", d.Key+":"+t)
		}
		for _, t := range d.Removed {
			b.add("mcpscope/drift-removed-tool", "note",
				fmt.Sprintf("tool %q disappeared since baseline", t), "", d.Key+":"+t)
		}
	}
	return b.marshal()
}

// LintSARIF renders config lint issues (and scan parse errors) as SARIF.
func LintSARIF(issues []LintIssue, scanErrs []ScanError) ([]byte, error) {
	b := newSARIFBuilder()
	for _, e := range scanErrs {
		b.add("mcpscope/config-parse-error", "error",
			fmt.Sprintf("config does not parse: %s", e.Error), e.Path, e.Client)
	}
	for _, is := range issues {
		b.add("mcpscope/config-lint", sarifLevel(is.Severity), is.Message, "", is.Server)
	}
	return b.marshal()
}
