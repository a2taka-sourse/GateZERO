"""Exercise the evolve CLI in an isolated directory. No production policy is installed."""
import json,pathlib,subprocess,tempfile,socket,time,urllib.request
exe=pathlib.Path(__file__).resolve().parent/'gatezero.exe'
with tempfile.TemporaryDirectory() as tmp:
    d=pathlib.Path(tmp)
    with (d/'turns.jsonl').open('w') as f:
        for i in range(200):
            r=i%5
            print(json.dumps(dict(Session='test',Turn=i,Status=200,Reads=r,Stall=r>=2,Cost=.002*r,TTFT=40+r)),file=f)
    subprocess.run([exe,'evolve'],cwd=d,check=True)
    x=json.loads((d/'policy.yaml').read_text())
    assert x['train_pairs']==159 and x['holdout_pairs']==39
    assert all(c['Holdout']['Stalls']>0 for c in x['Pareto'])
    print(x['Selected'], x['Pareto'][0])
    with socket.socket() as s:
        s.bind(('127.0.0.1',0))
        addr='127.0.0.1:'+str(s.getsockname()[1])
    p=subprocess.Popen([exe,'serve','-addr',addr],cwd=d)
    try:
        for _ in range(100):
            try:
                assert b'EffRank' in urllib.request.urlopen('http://'+addr).read()
                break
            except OSError:time.sleep(.05)
        else:raise RuntimeError("dashboard unavailable")
    finally:
        p.terminate()
        p.wait()