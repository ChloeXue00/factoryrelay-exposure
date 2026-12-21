import subprocess,os,socket,time,json,http.client,pathlib
root=pathlib.Path(__file__).resolve().parents[1]
sock=socket.socket();sock.bind(('127.0.0.1',0));port=sock.getsockname()[1];sock.close()
p=subprocess.Popen(['python3',str(root/'stage-1/server.py')],env=dict(os.environ,PORT=str(port),STATE_FILE=str(root/'stage-1/builder-pagination.db')))
evidence=[]
def call(path,body=None,token='o'):
 c=http.client.HTTPConnection('127.0.0.1',port,timeout=3)
 c.request('POST' if body is not None else 'GET',path,None if body is None else json.dumps(body),{'Authorization':'Bearer '+token,'Idempotency-Key':str(len(evidence))})
 r=c.getresponse(); raw=r.read(); value=json.loads(raw) if raw else None;evidence.append(dict(path=path,status=r.status,response=value));return value
try:
 for _ in range(100):
  try:call('/health');break
  except OSError:time.sleep(.02)
 call('/_test/reset',dict(teams=[dict(team_id='t',token='t')],deployments=[dict(deployment_id=d,team_id='t',criticality=1,windows=[0]) for d in ['d','d-','d.','d0','d:','d_']],feed_token='f',scanner_token='s',ops_token='o'))
 for v in ['1.0.0','2.0.0']:call('/releases',dict(package='p',version=v,day=0),'f')
 call('/advisories',dict(advisory_id='a',package='p',ranges=[dict(introduced=None,fixed='2.0.0')],severity=0,likelihood=1,day=0),'f')
 for d in ['d','d-','d.','d0','d:','d_']:call('/deployments/'+d+'/scans',dict(day=0,packages=[dict(package='p',version='1.0.0')]),'s')
 plan=call('/plans',dict(day=0,slots=2))
 assert len(plan['plan']['upgrades'])==2
 ex=call('/exposures?limit=1');print('Zero severity closure PASS; first exposure expected d, actual',ex['exposures'][0]['deployment_id'])
 assert ex['exposures'][0]['deployment_id']=='d'
 seen=[];cursor=None
 while True:
  page=call('/exposures?limit=1'+('&after='+cursor if cursor else ''))
  seen.extend(e['deployment_id'] for e in page['exposures'])
  if not page['has_more']:break
  e=page['exposures'][-1];cursor=e['deployment_id']+'/'+e['advisory_id']
 assert seen==['d','d-','d.','d0','d:','d_'],seen
 assert call('/exposures?limit=1&after=d-/a')['exposures'][0]['deployment_id']=='d.'
 print('PASS complete pagination, prefix and punctuation ID order')
finally:
 p.terminate();p.wait();(root/'stage-1/builder-pagination-evidence.json').write_text(json.dumps(evidence,indent=2))
