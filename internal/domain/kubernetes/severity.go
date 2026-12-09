// Copyright 2026 Florian Krutzler
// SPDX-License-Identifier: Apache-2.0

package kubernetes

type Severity int

const (
	SeverityHarmless Severity = iota
	SeverityRelevant
)

//
// encapsulates severity of a kubernetes rule.
//

func (s Severity) String() string {
	switch s {
	case SeverityRelevant:
		return "RELEVANT"
	default:
		return "HARMLESS"
	}
}
