// STATUS: DIAMANT VGT SUPREME
package evaluator

import (
	"context"
	"errors"
	"fmt"

	"github.com/visiongaiatechnology/gedefense/windows/internal/amsi"
)

// chainEvaluator runs independent detection layers in a fixed order and merges
// their decisions. Any block wins: a detection must never be suppressed by a
// failing or slower sibling layer. Errors are joined and returned so the broker
// can report the failure honestly while still failing open when nothing blocked.
type chainEvaluator struct {
	layers []amsi.Evaluator
}

// Chain combines evaluators. Nil entries are rejected at call time and skipped
// in the decision path; an empty chain produces an allow decision.
func Chain(layers ...amsi.Evaluator) amsi.Evaluator {
	filtered := make([]amsi.Evaluator, 0, len(layers))
	for _, layer := range layers {
		if layer != nil {
			filtered = append(filtered, layer)
		}
	}
	return &chainEvaluator{layers: filtered}
}

// Evaluate implements amsi.Evaluator.
func (chain *chainEvaluator) Evaluate(ctx context.Context, request amsi.Request) (amsi.Decision, error) {
	if chain == nil {
		return amsi.Decision{}, errors.New("evaluator: nil chain")
	}
	if ctx == nil {
		return amsi.Decision{}, errors.New("evaluator: nil context")
	}
	if err := ctx.Err(); err != nil {
		return amsi.Decision{}, err
	}
	combined := amsi.Decision{}
	var failures []error
	for index, layer := range chain.layers {
		if layer == nil {
			continue
		}
		if err := ctx.Err(); err != nil {
			failures = append(failures, fmt.Errorf("layer %d: %w", index, err))
			break
		}
		decision, err := layer.Evaluate(ctx, request)
		if err != nil {
			failures = append(failures, fmt.Errorf("layer %d: %w", index, err))
			continue
		}
		if !decision.Block {
			continue
		}
		combined = mergeBlock(combined, decision)
	}
	return combined, errors.Join(failures...)
}

func mergeBlock(combined, decision amsi.Decision) amsi.Decision {
	if !combined.Block {
		combined.Block = true
		combined.Reason = decision.Reason
		combined.Signals = boundedAppend(combined.Signals, decision.Signals, maxSignalCount)
		combined.Categories = boundedAppend(combined.Categories, decision.Categories, maxCategoryCount)
		combined.ConfidenceBasis = decision.ConfidenceBasis
		return combined
	}
	if decision.ConfidenceBasis > combined.ConfidenceBasis {
		combined.ConfidenceBasis = decision.ConfidenceBasis
	}
	combined.Signals = boundedAppend(combined.Signals, decision.Signals, maxSignalCount)
	combined.Categories = boundedAppend(combined.Categories, decision.Categories, maxCategoryCount)
	return combined
}

func boundedAppend(existing, additions []string, maximum int) []string {
	result := existing
	if len(result) >= maximum {
		return result
	}
	for _, addition := range additions {
		if len(result) >= maximum {
			return result
		}
		duplicate := false
		for _, value := range result {
			if value == addition {
				duplicate = true
				break
			}
		}
		if duplicate {
			continue
		}
		result = append(result, addition)
	}
	return result
}
