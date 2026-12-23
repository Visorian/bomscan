// Package coverage describes how much of an image an inventory covers.
package coverage

import (
	"errors"
	"strings"
)

// Renaming or removing a code breaks readers. docs/engine.md lists them.
const (
	// UnsupportedEcosystem is a gap in the packages of one ecosystem.
	UnsupportedEcosystem = "unsupported-ecosystem"
	// UnsupportedClassifier is a gap in the binaries of one product.
	UnsupportedClassifier = "unsupported-classifier"
)

// Report states whether an inventory is complete, as far as its cataloger can
// tell. No report means unknown.
type Report struct {
	Complete bool  `json:"complete"`
	Gaps     []Gap `json:"gaps,omitempty"`
}

// Gap is one kind of package that the image has and the inventory lacks.
type Gap struct {
	Code       string `json:"code"`
	Ecosystem  string `json:"ecosystem,omitempty"`
	Classifier string `json:"classifier,omitempty"`
}

// Classifier prefixes the reason of a marker that a binary classifier set.
const Classifier = "binary-classifier:"

// Of returns the report for the reasons why a cataloger cannot cover an image.
func Of(reasons []string) Report {
	report := Report{Complete: len(reasons) == 0}
	for _, reason := range reasons {
		gap := Gap{Code: UnsupportedEcosystem, Ecosystem: reason}
		if name, ok := strings.CutPrefix(reason, Classifier); ok {
			gap = Gap{Code: UnsupportedClassifier, Classifier: name}
		}
		report.Gaps = append(report.Gaps, gap)
	}
	return report
}

// Check rejects a report that contradicts itself.
func (r Report) Check() error {
	if r.Complete && len(r.Gaps) > 0 {
		return errors.New("complete coverage cannot have gaps")
	}
	for _, gap := range r.Gaps {
		if gap.Code == "" {
			return errors.New("coverage gap needs a code")
		}
	}
	return nil
}
