package build

import (
	"context"
	"io"
	"strings"
	"testing"

	"github.com/Visorian/bomscan/engine/internal/recipe"
	"github.com/moby/buildkit/frontend/dockerfile/instructions"
	"github.com/moby/buildkit/frontend/dockerfile/shell"
)

func (e *engine) step(ctx context.Context, lex *shell.Lex, s state, command instructions.Command) (state, bool, error) {
	return e.stepWithSlice(ctx, lex, s, command, false, "", nil, true)
}

func TestStopSignalStepRecordsConfigAndValidatesExpansion(t *testing.T) {
	dockerfile := `FROM scratch AS base
STOPSIGNAL "SIGTERM"
ARG SIG=SIGINT
STOPSIGNAL $SIG
`
	parsed, err := recipe.Parse(strings.NewReader(dockerfile))
	if err != nil {
		t.Fatal(err)
	}
	e := &engine{
		recipe: parsed,
		global: map[string]string{},
		log:    &syncWriter{w: io.Discard},
	}
	lex := shell.NewLex(parsed.EscapeToken)
	s := state{Args: make(map[string]string), Key: "base-key"}

	// First command: quoted literal STOPSIGNAL "SIGTERM".
	s, missed, err := e.step(context.Background(), lex, s, parsed.Stages[0].Commands[0])
	if err != nil {
		t.Fatalf("quoted STOPSIGNAL step failed: %v", err)
	}
	if missed {
		t.Fatal("metadata-only STOPSIGNAL reported a snapshot miss")
	}
	if s.Config.StopSignal != "SIGTERM" {
		t.Fatalf("s.Config.StopSignal = %q, want SIGTERM", s.Config.StopSignal)
	}
	// Second + third commands: ARG SIG=SIGINT; STOPSIGNAL $SIG.
	s, _, err = e.step(context.Background(), lex, s, parsed.Stages[0].Commands[1])
	if err != nil {
		t.Fatal(err)
	}
	beforeStopKey := s.Key
	s, _, err = e.step(context.Background(), lex, s, parsed.Stages[0].Commands[2])
	if err != nil {
		t.Fatalf("expanded STOPSIGNAL step failed: %v", err)
	}
	if s.Config.StopSignal != "SIGINT" {
		t.Fatalf("s.Config.StopSignal = %q, want SIGINT", s.Config.StopSignal)
	}
	if s.Key == beforeStopKey {
		t.Fatal("changing STOPSIGNAL did not update snapshot state key")
	}

	// Unset ARG expanding to empty string must be rejected.
	emptyRecipe, err := recipe.Parse(strings.NewReader("FROM scratch\nARG UNSET_SIG\nSTOPSIGNAL $UNSET_SIG\n"))
	if err != nil {
		t.Fatal(err)
	}
	eEmpty := &engine{
		recipe: emptyRecipe,
		global: map[string]string{},
		log:    &syncWriter{w: io.Discard},
	}
	sEmpty := state{Args: make(map[string]string), Key: "base-key"}
	sEmpty, _, err = eEmpty.step(context.Background(), shell.NewLex(emptyRecipe.EscapeToken), sEmpty, emptyRecipe.Stages[0].Commands[0])
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := eEmpty.step(context.Background(), shell.NewLex(emptyRecipe.EscapeToken), sEmpty, emptyRecipe.Stages[0].Commands[1]); err == nil || !strings.Contains(err.Error(), "invalid signal") {
		t.Fatalf("expected invalid signal error for empty expanded ARG, got %v", err)
	}
}
