"""Specification regression: closure eligibility is independent of risk weight.
Run: python3 stage-1/check_planner.py (from result).
"""
import json, os, subprocess, tempfile, time, urllib.request
from pathlib import Path

def main():
 with tempfile.TemporaryDirectory() as tmp:
  # Bind an ephemeral port without importing or altering service implementation.
  import socket
  with socket.socket() as sock:
   sock.bind(('127.0.0.1',0)); port=sock.getsockname()[1]
  process=subprocess.Popen(['python3',str(Path(__file__).with_name('server.py'))],env=dict(os.environ,PORT=str(port),STATE_FILE=tmp+'/state.db'))
  op=urllib.request.build_opener(urllib.request.ProxyHandler({})); serial=0
  def call(path,body=None,token=None):
   nonlocal serial
   serial+=1; headers={'Content-Type':'application/json','Idempotency-Key':str(serial)}
   if token: headers['Authorization']='Bearer '+token
   request=urllib.request.Request(f'http://127.0.0.1:{port}'+path,data=json.dumps(body).encode() if body is not None else None,headers=headers)
   with op.open(request,timeout=2) as r:return json.loads(r.read() or 'null')
  try:
   for _ in range(100):
    try:call('/health');break
    except OSError:time.sleep(.02)
   for severity,slots,window,fix,expected in [(0,1,0,'2.0.0',True),(90,1,0,'2.0.0',True),(0,0,0,'2.0.0',False),(0,1,1,'2.0.0',False),(0,1,0,None,False)]:
    call('/_test/reset',dict(teams=[dict(team_id='t',token='t')],deployments=[dict(deployment_id='d',team_id='t',criticality=1,windows=[window])],feed_token='f',scanner_token='s',ops_token='o'))
    for v in ['1.0.0','2.0.0']:call('/releases',dict(package='p',version=v,day=0),'f')
    call('/advisories',dict(advisory_id='a',package='p',ranges=[dict(introduced=None,fixed=fix)],severity=severity,likelihood=1,day=0),'f')
    call('/deployments/d/scans',dict(day=0,packages=[dict(package='p',version='1.0.0')]),'s')
    upgrades=call('/plans',dict(day=0,slots=slots),'o')['plan']['upgrades']
    assert upgrades==([dict(deployment_id='d',package='p',version='2.0.0')] if expected else []),upgrades
    assert call('/deployments/d',token='o')['deployment']['packages'][0]['version']=='1.0.0'
   print('PASS: zero/positive severity, zero slots, closed window, no fixing release, scan nonmutation')
  finally:process.terminate();process.wait()
if __name__=='__main__':main()
