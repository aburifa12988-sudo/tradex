import os, secrets, time, hashlib, hmac, threading
from urllib.parse import urlencode, parse_qs
from datetime import datetime, timedelta
from zoneinfo import ZoneInfo
import requests
from fastapi import FastAPI, Request, HTTPException
from fastapi.responses import HTMLResponse, RedirectResponse, JSONResponse, FileResponse
from pathlib import Path
app=FastAPI(docs_url=None,redoc_url=None,openapi_url=None)
ROOT=Path(__file__).parent
COOKIE='__Host-tradex_owner'
TTL=8*3600
sessions={}; lock=threading.RLock(); attempts=[]
MARKETS={'NIFTY 50':'NSE:NIFTY 50','SENSEX':'BSE:SENSEX','BANK NIFTY':'NSE:NIFTY BANK','BANKEX':'BSE:BANKEX'}
def cfg():
    c={k:os.getenv(k,'').strip() for k in ['OWNER_PASSWORD','OWNER_CLIENT_ID','KITE_API_KEY','KITE_API_SECRET','BACKEND_URL']}
    c['BACKEND_URL']=c['BACKEND_URL'].rstrip('/')
    if not all(c.values()) or len(c['OWNER_PASSWORD'])<24 or not c['BACKEND_URL'].startswith('https://'):
        raise HTTPException(503,'Server configuration incomplete.')
    return c
@app.middleware('http')
async def headers(req,call_next):
    response=await call_next(req)
    for k,v in {'Cache-Control':'no-store','Referrer-Policy':'no-referrer','X-Content-Type-Options':'nosniff','X-Frame-Options':'DENY','Content-Security-Policy':"default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self' https://kite.zerodha.com; object-src 'none'"}.items():response.headers[k]=v
    return response

def session(req):
    sid=req.cookies.get(COOKIE,'')
    with lock:
        for k in list(sessions):
            if sessions[k]['expires']<=time.time():sessions.pop(k,None)
        s=sessions.get(sid)
    return sid,s

def origin(req,c):
    if req.headers.get('origin')!=c['BACKEND_URL']:raise HTTPException(403,'Invalid origin.')

def redirect(path='/'):
    return RedirectResponse(path,status_code=303)

def owner(req, linked=False):
    c=cfg(); sid,s=session(req)
    if not s or (linked and not s.get('token')):raise HTTPException(401,'Unlock and connect your own Kite account first.')
    return c,sid,s

def kite(c,path,token=None,form=None):
    headers={'X-Kite-Version':'3'}
    if token:headers['Authorization']='token '+c['KITE_API_KEY']+':'+token
    try:
        r=requests.request('POST' if form is not None else 'GET','https://api.kite.trade'+path,headers=headers,data=form,timeout=12,allow_redirects=False)
        if r.status_code in (401,403):raise HTTPException(401,'Kite session expired or permission denied. Reconnect.')
        if r.status_code!=200:raise HTTPException(502,'Kite request failed; check subscription and session.')
        d=r.json()
        if d.get('status')!='success':raise HTTPException(502,'Kite returned an error.')
        return d['data']
    except (requests.RequestException,ValueError,KeyError):raise HTTPException(502,'Kite temporarily unavailable.')

@app.get('/health')
def health():return {'ok':True}
@app.get('/')
def home():return FileResponse(ROOT/'index.html')
@app.get('/site.css')
def css():return FileResponse(ROOT/'site.css',media_type='text/css')
@app.get('/site.js')
def js():return FileResponse(ROOT/'site.js',media_type='application/javascript')
@app.post('/unlock')
async def unlock(req:Request):
    c=cfg(); origin(req,c); data=await req.body()
    if len(data)>2048:raise HTTPException(400,'Invalid input.')
    pw=parse_qs(data.decode('utf-8',errors='replace')).get('password',[''])[0]
    with lock:
        now=time.time(); attempts[:]=[t for t in attempts if t>now-60]
        if len(attempts)>=8:raise HTTPException(429,'Too many attempts. Try later.')
        attempts.append(now)
        if not hmac.compare_digest(pw.encode(),c['OWNER_PASSWORD'].encode()):raise HTTPException(401,'Incorrect owner password.')
        old=req.cookies.get(COOKIE,''); sessions.pop(old,None)
        sid=secrets.token_urlsafe(32); sessions.clear(); sessions[sid]={'expires':now+TTL}
    res=redirect(); res.set_cookie(COOKIE,sid,max_age=TTL,httponly=True,secure=True,samesite='lax',path='/');return res
@app.get('/api/status')
def status(req:Request):
    cfg(); _,s=session(req);return {'unlocked':bool(s),'linked':bool(s and s.get('token'))}
@app.post('/connect')
def connect(req:Request):
    c,_,s=owner(req);origin(req,c)
    state=secrets.token_urlsafe(32)
    with lock:s['state']=state;s['state_expires']=time.time()+600
    return redirect('https://kite.zerodha.com/connect/login?'+urlencode({'v':'3','api_key':c['KITE_API_KEY'],'redirect_params':urlencode({'state':state})}))
@app.get('/kite/callback')
def callback(req:Request,request_token:str='',state:str='',status:str=''):
    c,_,s=owner(req)
    with lock:
        expected=s.pop('state',''); expires=s.pop('state_expires',0)
    if not expected or expires<time.time() or not hmac.compare_digest(state,expected) or status!='success' or not request_token or len(request_token)>512:raise HTTPException(400,'Login expired or invalid. Return to dashboard and reconnect.')
    checksum=hashlib.sha256((c['KITE_API_KEY']+request_token+c['KITE_API_SECRET']).encode()).hexdigest()
    d=kite(c,'/session/token',form={'api_key':c['KITE_API_KEY'],'request_token':request_token,'checksum':checksum})
    if d.get('user_id','').upper()!=c['OWNER_CLIENT_ID'].upper() or not d.get('access_token'):raise HTTPException(403,'Only the configured owner account can connect.')
    with lock:s['token']=d['access_token']
    return redirect()
@app.post('/logout')
def logout(req:Request):
    c,sid,s=owner(req);origin(req,c)
    with lock:sessions.pop(sid,None)
    r=redirect();r.delete_cookie(COOKIE,path='/',secure=True,httponly=True,samesite='lax');return r
@app.get('/api/account')
def account(req:Request):
    c,_,s=owner(req,True);token=s['token']
    p=kite(c,'/user/profile',token)
    if p.get('user_id','').upper()!=c['OWNER_CLIENT_ID'].upper():raise HTTPException(403,'Account mismatch.')
    fields=lambda rows,keys:[{k:r.get(k) for k in keys} for r in rows[:500]]
    return {'profile':{k:p.get(k) for k in ('user_id','user_name','broker','exchanges')},'funds':{k:v.get('net') for k,v in kite(c,'/user/margins',token).items() if isinstance(v,dict)},'holdings':fields(kite(c,'/portfolio/holdings',token),('tradingsymbol','quantity','average_price','last_price','pnl')),'positions':fields(kite(c,'/portfolio/positions',token).get('net',[]),('tradingsymbol','quantity','average_price','last_price','pnl')),'orders':fields(kite(c,'/orders',token),('tradingsymbol','transaction_type','quantity','filled_quantity','status','average_price'))}
@app.get('/api/chart')
def chart(req:Request,market:str='NIFTY 50',interval:str='5minute'):
    c,_,s=owner(req,True)
    if market not in MARKETS or interval not in ('minute','5minute','15minute','day'):raise HTTPException(400,'Invalid market or interval.')
    symbol=MARKETS[market]; token=s['token']; q=kite(c,'/quote?'+urlencode({'i':symbol}),token).get(symbol)
    if not q or not q.get('instrument_token'):raise HTTPException(502,'Quote unavailable.')
    now=datetime.now(ZoneInfo('Asia/Kolkata')); start=now-timedelta(days=40 if interval=='day' else 7)
    path='/instruments/historical/'+str(int(q['instrument_token']))+'/'+interval+'?'+urlencode({'from':start.strftime('%Y-%m-%d %H:%M:%S'),'to':now.strftime('%Y-%m-%d %H:%M:%S')})
    candles=kite(c,path,token).get('candles',[])[-100:]
    return {'market':market,'price':q.get('last_price'),'timestamp':q.get('timestamp'),'candles':candles}
