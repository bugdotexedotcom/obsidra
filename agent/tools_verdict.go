package agent

import (
	"context"
	"encoding/json"

	actool "obsidra-sdk/tool"
	"obsidra/db"
)

// setSurfaceVerdict lets the planner close an explored surface so spending stops
// drifting into it (task 499 spent 188 intents after its last finding with no such
// state). Reopening is an explicit new verdict, never an implicit re-probe.
func (t *ToolSet) setSurfaceVerdict() actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: "set_surface_verdict",
		Description: "Record the closure state of one explored surface: verified (a finding proved it), " +
			"not_confirmed (tested adequately, nothing found), out_of_budget (stopped by budget/time), " +
			"blocked (needs credentials/access). Closed surfaces appear in graph_overview and must not " +
			"receive new intents unless the access state changed or new evidence appears. Returns the " +
			"previous verdict so transitions are explicit.",
		Schema: obj(map[string]any{
			"surface": str(`Surface identifier, e.g. "host/path-prefix" (lowercase).`),
			"verdict": map[string]any{
				"type":        "string",
				"enum":        []string{db.VerdictVerified, db.VerdictNotConfirmed, db.VerdictOutOfBudget, db.VerdictBlocked},
				"description": "Closure verdict.",
			},
			"note": str("Short evidence/reason kept with the verdict."),
		}, "surface", "verdict"),
		ReadOnly: func(json.RawMessage) bool { return false },
		Run: func(_ context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			if t.as == nil || t.taskID <= 0 {
				return actool.Errorf("set_surface_verdict is not available outside a task run"), nil
			}
			var args struct {
				Surface string `json:"surface"`
				Verdict string `json:"verdict"`
				Note    string `json:"note"`
			}
			if err := json.Unmarshal(in, &args); err != nil {
				return actool.Errorf("invalid arguments: " + err.Error()), nil
			}
			prev, changed, err := t.as.SetSurfaceVerdict(t.taskID, args.Surface, args.Verdict, args.Note)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			out, _ := json.Marshal(map[string]any{"surface": args.Surface, "verdict": args.Verdict, "changed": changed, "previous": prev})
			return actool.Text(string(out)), nil
		},
	})
}
