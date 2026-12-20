package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestReport(t *testing.T) {
	d := t.TempDir()
	turns := filepath.Join(d, "t")
	out := filepath.Join(d, "o")
	os.WriteFile(turns, []byte(`{"task_id":"a","Status":200}
{"task_id":"b","Stall":true}
{"task_id":"c"}
{"task_id":"b"}
{"task_id":"d"}`), 0600)
	os.WriteFile(out, []byte(`{"task_id":"a","validator_version":"1","verdict":"fail"}
{"task_id":"b","validator_version":"1","verdict":"pass","target_ok":true,"tests_ok":true}
{"task_id":"c","validator_version":"1","verdict":"pass","target_ok":true,"tests_ok":true}`), 0600)
	var b bytes.Buffer
	if err := report(turns, out, &b); err != nil {
		t.Fatal(err)
	}
	var got map[string]float64
	if json.Unmarshal(b.Bytes(), &got) != nil || got["silent_wrong_rate"] != 0.5 || got["coverage"] != 0.75 || got["unknown"] != 1 {
		t.Fatal(b.String())
	}
	os.WriteFile(out, []byte(`{"task_id":"a","validator_version":"1","verdict":"pass"}`), 0600)
	if report(turns, out, &b) == nil {
		t.Fatal("accepted unverified pass")
	}
}
