import os,json,sqlite3,threading,re,copy,hashlib
from http.server import ThreadingHTTPServer,BaseHTTPRequestHandler
from urllib.parse import urlsplit,parse_qs
lock=threading.Lock()
c=sqlite3.connect(os.getenv('STATE_FILE','/data/state.db'),check_same_thread=False)
c.execute('pragma journal_mode=WAL');c.execute('pragma synchronous=FULL');c.execute('create table if not exists state(v text)')
def empty():return dict(day=0,tokens={},used=[],teams={},deployments={},releases={},advisories={},exposures={},plans={},keys={})
r=c.execute('select v from state').fetchone();s=json.loads(r[0]) if r else empty()
def save():
 c.execute('delete from state');c.execute('insert into state values(?)',(json.dumps(s),));c.commit()
class Error(Exception):
 def __init__(self,status=422,code='validation_failed'):self.status=status;self.code=code
def check(ok,status=422,code='validation_failed'):
 if not ok:raise Error(status,code)
def obj(b,req,opt=()):check(isinstance(b,dict) and set(req)<=set(b) and set(b)<=set(req)|set(opt))
def num(v,lo=0,hi=10**100):check(type(v)==int and lo<=v<=hi)
def name(v,package=False):check(isinstance(v,str) and re.fullmatch('[a-z0-9][a-z0-9-]{0,63}' if package else '[A-Za-z0-9_.:-]{1,64}',v))
def ver(v):
 check(isinstance(v,str) and re.fullmatch(r'(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})',v));return tuple(map(int,v.split('.')))
def windows(v):
 check(isinstance(v,list) and len(v)>0)
 for x in v:num(x,0,6)
 check(len(v)==len(set(v)))
def inside(v,a):return any((r['introduced']==None or ver(v)>=ver(r['introduced'])) and (r['fixed']==None or ver(v)<ver(r['fixed'])) for r in a['ranges'])
def sync(day):
 es={}
 for did,d in s['deployments'].items():
  for aid,a in s['advisories'].items():
   v=next((p['version'] for p in d['packages'] if p['package']==a['package']),None)
   if v!=None and inside(v,a):
    k=did+'/'+aid;old=s['exposures'].get(k);opened=old['opened_day'] if old else day
    es[k]=dict(deployment_id=did,advisory_id=aid,package=a['package'],version=v,opened_day=opened,fix_by=old['fix_by'] if old else opened+(7 if a['severity']>=90 else 30 if a['severity']>=70 else 90 if a['severity']>=40 else 180))
 s['exposures']=es
def weight(e,day):
 a=s['advisories'][e['advisory_id']];return s['deployments'][e['deployment_id']]['criticality']*a['severity']*(10 if a['exploited_day']!=None and a['exploited_day']<=day else 1)*(5 if day>e['fix_by'] else 1)
def expose(e):return dict(e,exploited=s['advisories'][e['advisory_id']]['exploited_day']!=None,overdue=s['day']>e['fix_by'])
class H(BaseHTTPRequestHandler):
 def log_message(self,*a):pass
 def do_GET(self):self.run()
 def do_POST(self):self.run()
 def body(self):
  try:return json.loads(self.rfile.read(int(self.headers.get('Content-Length',0))))
  except:raise Error()
 def run(self):
  with lock:
   try:status,b=self.dispatch()
   except Error as e:status,b=e.status,dict(error=dict(code=e.code,message=e.code))
   except (TypeError,ValueError,KeyError,IndexError):status,b=422,dict(error=dict(code='validation_failed',message='Invalid input'))
   data=json.dumps(b).encode() if b!=None else b'';self.send_response(status);self.send_header('Content-Type','application/json');self.send_header('Content-Length',str(len(data)));self.end_headers();self.wfile.write(data)
 def dispatch(self):
  global s
  u=urlsplit(self.path);p=u.path;z=p.strip('/').split('/');post=self.command=='POST'
  if p=='/health':return 200,{'status':'ok'}
  if p=='/_test/export':return 200,{'format':'exposure-v1','state':s,'digest':hashlib.sha256(json.dumps(s,sort_keys=True).encode()).hexdigest()}
  if p=='/_test/import':
   b=self.body();obj(b,['format','state','digest']);check(b['digest']==hashlib.sha256(json.dumps(b['state'],sort_keys=True).encode()).hexdigest());check(b['format']=='exposure-v1' and isinstance(b['state'],dict) and set(b['state'])==set(empty()));s=b['state'];save();return 204,None
  if p=='/_test/reset':
   b=self.body();obj(b,['teams','deployments','feed_token','scanner_token','ops_token']);n=empty();check(isinstance(b['teams'],list) and isinstance(b['deployments'],list))
   vals=[b[r+'_token'] for r in ['feed','scanner','ops']]
   for role,t in zip(['feed','scanner','ops'],vals):check(isinstance(t,str) and bool(t));n['tokens'][t]=role
   for t in b['teams']:
    obj(t,['team_id','token']);name(t['team_id']);check(t['team_id'] not in n['teams']);check(isinstance(t['token'],str) and bool(t['token']));vals.append(t['token']);n['teams'][t['team_id']]=True;n['tokens'][t['token']]='team:'+t['team_id']
   check(len(vals)==len(set(vals)));n['used']=vals
   for d in b['deployments']:
    obj(d,['deployment_id','team_id','criticality','windows']);name(d['deployment_id']);name(d['team_id']);num(d['criticality'],1,5);windows(d['windows']);check(d['team_id'] in n['teams'] and d['deployment_id'] not in n['deployments']);n['deployments'][d['deployment_id']]=dict(d,packages=[],last_scan_day=None)
   s=n;save();return 204,None
  auth=self.headers.get('Authorization','');caller=s['tokens'].get(auth[7:]) if auth.startswith('Bearer ') else None;check(caller!=None,401,'unauthenticated')
  role='ops' if p in ['/tokens','/plans','/summary'] or z[-1]=='changes' else 'scanner' if z[-1]=='scans' else 'feed' if post and z[0] in ['releases','advisories'] else 'read'
  check(caller==role if role!='read' else caller=='ops' or caller.startswith('team:') and z[0]!='advisories',403,'forbidden')
  if z[0]=='deployments' and len(z)>1:
   check(z[1] in s['deployments'],404,'not_found');d=s['deployments'][z[1]];check(not caller.startswith('team:') or d['team_id']==caller[5:],404,'not_found')
  if z[0]=='advisories' and len(z)>1:check(z[1] in s['advisories'],404,'not_found')
  if not post:
   if z[0]=='deployments':return 200,{'deployment':d}
   if z[0]=='advisories':return 200,{'advisory':s['advisories'][z[1]]}
   es=list(s['exposures'].values())
   if p=='/summary':return 200,dict(day=s['day'],open_exposures=len(es),overdue=sum(s['day']>e['fix_by'] for e in es),exploited_open=sum(expose(e)['exploited'] for e in es),risk=sum(weight(e,s['day']) for e in es))
   if p=='/exposures':
    q=parse_qs(u.query,keep_blank_values=True);lim=q.get('limit',['100'])[0];check(bool(re.fullmatch('[0-9]+',lim)));lim=int(lim);num(lim,1,500);after=q.get('after',[None])[0];did=q.get('deployment_id',[None])[0]
    if after!=None:
     a=after.split('/');check(len(a)==2)
     for x in a:name(x)
    if did!=None:check(did in s['deployments'] and (caller=='ops' or s['deployments'][did]['team_id']==caller[5:]),404,'not_found')
    es=[expose(e) for k,e in sorted(s['exposures'].items(),key=lambda item:(item[1]['deployment_id'],item[1]['advisory_id'])) if (after==None or tuple(k.split('/'))>tuple(after.split('/'))) and (did==None or e['deployment_id']==did) and (caller=='ops' or s['deployments'][e['deployment_id']]['team_id']==caller[5:])];return 200,dict(exposures=es[:lim],has_more=len(es)>lim)
   raise Error(404,'not_found')
  b=self.body()
  if p=='/releases':obj(b,['package','version','day']);name(b['package'],True);ver(b['version'])
  elif p=='/advisories':
   obj(b,['advisory_id','package','ranges','severity','likelihood','day']);name(b['advisory_id']);name(b['package'],True);num(b['severity'],0,100);num(b['likelihood'],0,1000);check(isinstance(b['ranges'],list) and 1<=len(b['ranges'])<=10)
   for r in b['ranges']:
    obj(r,['introduced','fixed'])
    for v in r.values():
     if v!=None:ver(v)
    check(r['introduced']==None or r['fixed']==None or ver(r['introduced'])<ver(r['fixed']))
  elif z[-1]=='exploited':obj(b,['day'])
  elif z[-1]=='scans':
   obj(b,['day','packages']);check(isinstance(b['packages'],list));names=[]
   for x in b['packages']:obj(x,['package','version']);name(x['package'],True);ver(x['version']);names.append(x['package'])
   check(len(names)==len(set(names)))
  elif z[-1]=='changes':
   obj(b,['day'],['criticality','windows']);check(len(b)>1)
   if 'criticality' in b:num(b['criticality'],1,5)
   if 'windows' in b:windows(b['windows'])
  elif p=='/plans':obj(b,['day','slots']);num(b['slots'],0,1000)
  elif p=='/tokens':
   obj(b,['day','token'],['role','team_id']);check(('role' in b)!=('team_id' in b));check(isinstance(b['token'],str) and bool(b['token']))
   if 'role' in b:check(b['role'] in ['feed','scanner'])
   else:name(b['team_id'])
  else:raise Error(404,'not_found')
  num(b['day']);key=self.headers.get('Idempotency-Key','');check(1<=len(key)<=200);k=caller+'|'+key;sig=json.dumps([p,b],sort_keys=True);old=s['keys'].get(k)
  if old:check(old[0]==sig,409,'idempotency_key_reuse');return old[1],old[2]
  try:
   check(b['day']>=s['day'],409,'stale_time');status,out=self.change(p,z,b);s['day']=b['day'];sync(b['day'])
  except Error as e:status,out=e.status,dict(error=dict(code=e.code,message=e.code))
  s['keys'][k]=[sig,status,copy.deepcopy(out)];save();return status,out
 def change(self,p,z,b):
  if p=='/releases':
   check(b['version'] not in s['releases'].get(b['package'],{}),409,'already_released');s['releases'].setdefault(b['package'],{})[b['version']]=b['day'];return 201,{'release':b}
  if p=='/advisories':
   check(b['advisory_id'] not in s['advisories'],409,'already_exists');a={k:v for k,v in b.items() if k!='day'};a.update(published_day=b['day'],exploited_day=None);s['advisories'][b['advisory_id']]=a;return 201,{'advisory':copy.deepcopy(a)}
  if z[-1]=='exploited':
   a=s['advisories'][z[1]];check(a['exploited_day']==None,409,'already_exploited');a['exploited_day']=b['day'];return 200,{'advisory':copy.deepcopy(a)}
  if z[-1] in ['scans','changes']:
   d=s['deployments'][z[1]]
   if z[-1]=='scans':
    check(all(x['version'] in s['releases'].get(x['package'],{}) for x in b['packages']),409,'unknown_release');d['packages']=sorted(b['packages'],key=lambda x:x['package']);d['last_scan_day']=b['day']
   else:d.update({k:v for k,v in b.items() if k!='day'})
   return 200,{'deployment':copy.deepcopy(d)}
  if p=='/tokens':
   check('team_id' not in b or b['team_id'] in s['teams'],404,'not_found');check(b['token'] not in s['used'],409,'token_taken');who='team:'+b['team_id'] if 'team_id' in b else b['role'];s['tokens']={k:v for k,v in s['tokens'].items() if v!=who};s['tokens'][b['token']]=who;s['used'].append(b['token']);return 200,{'token':{k:v for k,v in b.items() if k!='token'}}
  if p=='/plans':
   check(str(b['day']) not in s['plans'],409,'already_planned');groups={}
   for e in s['exposures'].values():
    if b['day']%7 in s['deployments'][e['deployment_id']]['windows']:groups.setdefault((e['deployment_id'],e['package']),[]).append(e)
   choices=[]
   for (did,pkg),es in groups.items():
    options=[]
    for v in s['releases'].get(pkg,{}):
     if ver(v)>ver(es[0]['version']):
      closed=[e for e in es if not inside(v,s['advisories'][e['advisory_id']])]
      # Eligibility depends on closure, even when severity and weight are zero.
      if closed:
       score=sum(weight(e,b['day']) for e in closed)
       options.append((-score,ver(v),v))
    if options:
     score,_,v=min(options);choices.append((score,did,pkg,v))
   ups=[dict(deployment_id=d,package=pkg,version=v) for _,d,pkg,v in sorted(choices)[:b['slots']]];plan=dict(b,upgrades=ups);s['plans'][str(b['day'])]=plan;return 201,{'plan':copy.deepcopy(plan)}
ThreadingHTTPServer(('0.0.0.0',int(os.getenv('PORT','8080'))),H).serve_forever()
