package main

import (
	"bytes"
	"encoding/json"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestDashboardEmbeddedNoExternalAssets(t *testing.T) {
	b, err := assets.ReadFile("ui.html")
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	for _, want := range []string{`id="kpi"`, `id="compare"`, `id="speed"`, `id="guard"`, "/events", "/receipts", "/policy"} {
		if !strings.Contains(s, want) {
			t.Errorf("ui.html missing %q", want)
		}
	}
	for _, bad := range []string{"http://", "https://", "//cdn", "<script src", "<link "} {
		if strings.Contains(s, bad) {
			t.Errorf("ui.html must not load external assets: found %q", bad)
		}
	}
}

func TestPolicyEndpoint(t *testing.T) {
	dir := t.TempDir()
	pp := filepath.Join(dir, "policy.yaml")
	g := &server{states: map[string]*state{}, path: filepath.Join(dir, "turns.jsonl"), policy: policy{2, 2}, policyPath: pp}
	get := func() map[string]any {
		w := httptest.NewRecorder()
		g.ServeHTTP(w, httptest.NewRequest("GET", "/policy", nil))
		if w.Code != 200 {
			t.Fatalf("status %d", w.Code)
		}
		var v map[string]any
		if err := json.Unmarshal(w.Body.Bytes(), &v); err != nil {
			t.Fatal(err)
		}
		return v
	}
	v := get()
	if v["evolved"] != false {
		t.Fatalf("evolved before policy file exists: %v", v)
	}
	base := v["baseline"].(map[string]any)
	if base["Reads"] != float64(2) || base["Failures"] != float64(2) {
		t.Fatalf("baseline = %v", base)
	}
	os.WriteFile(pp, []byte(`{"Selected":{"Reads":3,"Failures":2},"Pareto":[{"Policy":{"Reads":3,"Failures":2}}],"train_pairs":159,"holdout_pairs":39,"method":"test"}`), 0600)
	g.policy = policy{3, 2}
	v = get()
	if v["evolved"] != true {
		t.Fatalf("evolved after policy file exists: %v", v)
	}
	sel := v["selected"].(map[string]any)
	if sel["Reads"] != float64(3) || sel["Failures"] != float64(2) {
		t.Fatalf("selected = %v", sel)
	}
	if v["train_pairs"] != float64(159) || v["holdout_pairs"] != float64(39) {
		t.Fatalf("pairs = %v %v", v["train_pairs"], v["holdout_pairs"])
	}
}

func TestDashboardEndpointsEmptyState(t *testing.T) {
	dir := t.TempDir()
	g := &server{states: map[string]*state{}, path: filepath.Join(dir, "absent.jsonl"), policy: policy{2, 2}, policyPath: filepath.Join(dir, "policy.yaml")}
	for _, p := range []string{"/", "/events", "/receipts", "/policy"} {
		w := httptest.NewRecorder()
		g.ServeHTTP(w, httptest.NewRequest("GET", p, nil))
		if w.Code != 200 {
			t.Fatalf("GET %s = %d", p, w.Code)
		}
	}
	w := httptest.NewRecorder()
	g.ServeHTTP(w, httptest.NewRequest("GET", "/receipts", nil))
	if !strings.Contains(w.Body.String(), `"enabled":false`) {
		t.Fatalf("receipts without guard: %s", w.Body.String())
	}
}

// TestDashboardRendersWithNode runs the embedded dashboard script in a VM
// with mocked fetch responses: once with a mock JSONL log and once with empty
// data, to confirm the UI renders both without throwing.
func TestDashboardRendersWithNode(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not installed; JS render check skipped")
	}
	ui, err := assets.ReadFile("ui.html")
	if err != nil {
		t.Fatal(err)
	}
	start := bytes.Index(ui, []byte("<script>"))
	end := bytes.LastIndex(ui, []byte("</script>"))
	if start < 0 || end < start {
		t.Fatal("script block not found")
	}
	script := string(ui[start+len("<script>") : end])

	const harness = `
const vm=require('vm'),fs=require('fs');
const script=fs.readFileSync(process.argv[2],'utf8');
const mock=JSON.parse(fs.readFileSync(process.argv[3],'utf8'));
function el(){return {innerHTML:'',textContent:''}}
const els={'#live':el(),'#kpi':el(),'#compare':el(),'#speed':el(),'#guard':el()};
const ctx={
 document:{querySelector:s=>els[s]||el()},
 fetch:async u=>({text:async()=>mock.events,json:async()=>(String(u).includes('receipts')?mock.receipts:mock.policy)}),
 console,
 setInterval:()=>0,
};
vm.createContext(ctx);
vm.runInContext(script+'\n;globalThis.__refresh=refresh;',ctx);
(async()=>{
 await ctx.__refresh();
 process.stdout.write(JSON.stringify({live:els['#live'].textContent,kpi:els['#kpi'].innerHTML,compare:els['#compare'].innerHTML,speed:els['#speed'].innerHTML,guard:els['#guard'].innerHTML}));
})().catch(e=>{console.error(e&&e.stack||e);process.exit(1)});
`
	dir := t.TempDir()
	harnessPath := filepath.Join(dir, "harness.js")
	scriptPath := filepath.Join(dir, "ui.js")
	if err := os.WriteFile(harnessPath, []byte(harness), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(scriptPath, []byte(script), 0600); err != nil {
		t.Fatal(err)
	}
	run := func(mock map[string]any) map[string]string {
		b, _ := json.Marshal(mock)
		mp := filepath.Join(dir, "mock.json")
		if err := os.WriteFile(mp, b, 0600); err != nil {
			t.Fatal(err)
		}
		out, err := exec.Command(node, harnessPath, scriptPath, mp).Output()
		if err != nil {
			t.Fatalf("node harness: %v\n%s", err, out)
		}
		var got map[string]string
		if err := json.Unmarshal(out, &got); err != nil {
			t.Fatalf("harness output: %v\n%s", err, out)
		}
		return got
	}

	events := strings.Join([]string{
		`{"Session":"s","Turn":0,"LCP":1,"Tokens":1000,"Cost":0.01,"Status":200,"TTFT":120}`,
		`{"Session":"s","Turn":1,"LCP":0.9,"Tokens":600,"Cost":0.006,"Status":200,"TTFT":80,"saved_tokens":400,"Summaries":1,"Large":1,"side_tokens":50,"SideCost":0.0001,"saved_usd":0.004}`,
		`{"Session":"s","Turn":2,"blocked":true,"block_reason":"freeze_guard","violations":["frozen_path_write:Edit(tests/x_test.go)"],"Status":403}`,
	}, "\n")
	got := run(map[string]any{
		"events": events,
		"receipts": map[string]any{
			"enabled": true, "chain": "ok", "count": 2, "head": "abc123def456",
			"recent": []any{map[string]any{"verdict": "READY_FOR_ASTRA_AUDIT", "because": "frozen tree intact"}},
		},
		"policy": map[string]any{
			"evolved": true, "baseline": map[string]any{"Reads": 2, "Failures": 2},
			"selected": map[string]any{"Reads": 3, "Failures": 2},
			"pareto":   []any{map[string]any{}, map[string]any{}}, "train_pairs": 159, "holdout_pairs": 39,
		},
	})
	if !strings.Contains(got["live"], "3 turns logged") {
		t.Errorf("live = %q", got["live"])
	}
	for _, want := range []string{"90.0%", "400", "20.0%", "VERIFIED", "FreezeGuard 1"} {
		if !strings.Contains(got["kpi"], want) {
			t.Errorf("kpi missing %q: %s", want, got["kpi"])
		}
	}
	for _, want := range []string{"2,000", "1,600", "20.0%", "+1", "gatezero evolve applied"} {
		if !strings.Contains(got["compare"], want) {
			t.Errorf("compare missing %q: %s", want, got["compare"])
		}
	}
	for _, want := range []string{"READY_FOR_ASTRA_AUDIT", "frozen_path_write", "freeze_guard"} {
		if !strings.Contains(got["guard"], want) {
			t.Errorf("guard missing %q: %s", want, got["guard"])
		}
	}

	// Empty initial state: must render without throwing.
	empty := run(map[string]any{"events": "", "receipts": map[string]any{"enabled": false}, "policy": map[string]any{}})
	if !strings.Contains(empty["kpi"], "—") || !strings.Contains(empty["kpi"], "guard off") {
		t.Errorf("empty kpi: %s", empty["kpi"])
	}
	if !strings.Contains(empty["compare"], "0 tok") {
		t.Errorf("empty compare: %s", empty["compare"])
	}
}
