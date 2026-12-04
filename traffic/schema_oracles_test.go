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

func TestCapturedSchemaOraclesGzipAndNewestLastSeen(t *testing.T) {
	tr, _ := openTraffic(t)
	defer tr.Close()

	gz := gzipBytesForTest(t, []byte(`{"error":"field_required","field":"binding_digest"}`))
	olderTS := time.Now().Add(-10 * time.Minute).Unix()
	newerTS := time.Now().Add(-1 * time.Minute).Unix()

	for _, row := range []struct {
		id string
		ts int64
	}{
		{"oracle-old", olderTS},
		{"oracle-new", newerTS},
	} {
		if _, err := tr.DB().Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path)
VALUES(?,?,?,?,?,?,?,?,?,?,?)`, row.id, row.ts, "oracle.gzip.test", "POST", "/v1/bind", "https://oracle.gzip.test/v1/bind", 422, "application/json", 0, len(gz), ""); err != nil {
			t.Fatal(err)
		}
		if _, err := tr.DB().Exec(`INSERT INTO exchange_bodies(id,req_head,req_body,resp_head,resp_body)
VALUES(?,?,?,?,?)`, row.id, "POST /v1/bind HTTP/1.1\nHost: oracle.gzip.test\n", nil,
			"HTTP 422\nContent-Type: application/json\nContent-Encoding: gzip\n", gz); err != nil {
			t.Fatal(err)
		}
	}

	oracles, err := tr.CapturedSchemaOracles(context.Background(), time.Now().Add(-time.Hour), 100)
	if err != nil {
		t.Fatal(err)
	}
	if len(oracles) != 1 || oracles[0].Field != "binding_digest" || oracles[0].OracleKind != "field_required" {
		t.Fatalf("oracles = %+v, want 1 binding_digest field_required", oracles)
	}
	if oracles[0].LastSeen.Unix() != newerTS {
		t.Fatalf("LastSeen = %d, want newest %d (older was %d)", oracles[0].LastSeen.Unix(), newerTS, olderTS)
	}
}
