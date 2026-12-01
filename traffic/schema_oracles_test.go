package traffic

import (
	"context"
	"testing"
	"time"
)

// The oracle reader must turn real 422 schema complaints into (route, field) pairs and
// ignore successes, non-JSON bodies, and error shapes that name no field.
func TestCapturedSchemaOraclesExtractsRequiredFields(t *testing.T) {
	tr, _ := openTraffic(t)
	defer tr.Close()

	tr.record(newFlow("api.scope.test", "POST", "/group/appointments/transfers",
		[]byte(`{"appointment_id":"app_1"}`),
		[]byte(`{"error":"field_required","field":"transfer_authorisation"}`),
		withRespType("application/json"), withStatus(422)))
	tr.record(newFlow("api.scope.test", "POST", "/group/appointments/transfers",
		[]byte(`{"appointment_id":"app_1","branch_id":"br_1"}`),
		[]byte(`{"error":"validation_failed","field":"transfer_authorisation"}`),
		withRespType("application/json"), withStatus(422)))
	tr.record(newFlow("api.scope.test", "GET", "/ok", nil,
		[]byte(`{"field":"not_an_error"}`), withRespType("application/json"), withStatus(200)))
	tr.record(newFlow("api.scope.test", "GET", "/page", nil,
		[]byte(`<html>field</html>`), withRespType("text/html"), withStatus(422)))

	oracles, err := tr.CapturedSchemaOracles(context.Background(), time.Now().Add(-time.Hour), 100)
	if err != nil {
		t.Fatal(err)
	}
	if len(oracles) != 2 {
		t.Fatalf("oracles = %+v, want 2 (field_required + validation_failed)", oracles)
	}
	kinds := map[string]string{}
	for _, o := range oracles {
		kinds[o.OracleKind] = o.Field
		if o.Host != "api.scope.test" || o.Method != "POST" || o.URLTemplate == "" {
			t.Fatalf("oracle missing route identity: %+v", o)
		}
	}
	if kinds["field_required"] != "transfer_authorisation" || kinds["validation_failed"] != "transfer_authorisation" {
		t.Fatalf("fields not extracted: %+v", kinds)
	}
}
