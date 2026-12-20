"""Run the compiled binary against a local SSE upstream, without provider credentials."""
import http.server as http, json, os, pathlib, shutil, socket, subprocess, threading, time, urllib.request, tempfile, sys
root=pathlib.Path(__file__).resolve().parent
# Hint injection needs a retrieval engine: set GATEZERO_CLI or put aengine_cli.py on PATH.
has_engine=bool(os.environ.get('GATEZERO_CLI') or shutil.which('aengine_cli.py'))
received=[]
class Up(http.BaseHTTPRequestHandler):
    def do_POST(self):
        received.append(json.loads(self.rfile.read(int(self.headers['Content-Length']))))
        self.send_response(503 if len(received)<=2 else 200)
        self.send_header('Content-Type','text/event-stream')
        self.end_headers()
        time.sleep(.05)
        self.wfile.write(b'data: {"choices":[{"delta":{"content":"A"}}]}\n\n')
        self.wfile.flush()
        time.sleep(.1)
        self.wfile.write(b'data: [DONE]\n\n')
with http.ThreadingHTTPServer(('127.0.0.1',0),Up) as up,tempfile.TemporaryDirectory() as d:
    threading.Thread(target=up.serve_forever,daemon=True).start()
    with socket.socket() as sock:
        sock.bind(('127.0.0.1',0))
        addr='127.0.0.1:'+str(sock.getsockname()[1])
    env=dict(os.environ,OPENAI_BASE_URL='http://127.0.0.1:'+str(up.server_port),GATEZERO_WAIT='85s')
    env.pop('GATEZERO_ENGINE',None)
    p=subprocess.Popen([root/'gatezero.exe','serve','-addr',addr],cwd=d,env=env)
    try:
        url='http://'+addr
        for _ in range(100):
            try:
                assert b'EffRank' in urllib.request.urlopen(url).read()
                break
            except OSError:time.sleep(.05)
        for i in range(4):
            payload=json.dumps(dict(model='local',stream=True,messages=[dict(role='user',content='Analogy Engine v5 検索の改善')])).encode()
            try:r=urllib.request.urlopen(urllib.request.Request(url+'/v1/chat/completions',payload,{'Content-Type':'application/json','X-GateZero-Task':'gz-smoke-'+str(p.pid)}),timeout=100)
            except urllib.error.HTTPError as exc:r=exc
            assert r.status==(503 if i<2 else 200)
            assert r.read().endswith(b'data: [DONE]\n\n')
        rows=list(map(json.loads,urllib.request.urlopen(url+'/events').read().splitlines()))
        assert len(rows)==4 and all(x['TTFT']>0 for x in rows)
        print([(r['Status'],r['Stall'],r['Injected'],r['One'],r['Loop'],r['TTFT']) for r in rows])
        if has_engine:
            assert [len(x['messages']) for x in received]==[1,1,2,1]
            assert rows[2]['Injected'] and rows[2]['Loop']>0
            assert rows[2]['run_id'] and rows[2]['hint_chunks']
        else:
            print('retrieval engine not configured (set GATEZERO_CLI); hint injection checks skipped')
        (root/'smoke.jsonl').write_bytes((pathlib.Path(d)/'turns.jsonl').read_bytes())
    finally:
        p.terminate()
        p.wait()
        up.shutdown()
