import os, sqlite3, secrets, hashlib, hmac, json, ipaddress, threading
from datetime import datetime, timezone, timedelta
from pathlib import Path
from fastapi import FastAPI, Request, HTTPException, Response
from fastapi.responses import FileResponse
from pydantic import BaseModel
from cryptography.fernet import Fernet

ROOT=Path(__file__).resolve().parent.parent
DATA=Path(os.getenv('THRESH_DATA_DIR',ROOT/'data'))
DATA.mkdir(exist_ok=True)
DB=DATA/'thresh.db'
KEYFILE=DATA/'demo.key'
if not os.getenv('THRESH_VAULT_KEY') and not KEYFILE.exists():
    KEYFILE.write_bytes(Fernet.generate_key())
KEY=os.getenv('THRESH_VAULT_KEY','').encode() or KEYFILE.read_bytes()
vault=Fernet(KEY)
HMAC_KEY=hashlib.sha256(KEY+b'lookup').digest()
MODE=os.getenv('THRESH_MODE','demo')
OFFICE=os.getenv('THRESH_OFFICE_CIDRS','127.0.0.0/8,::1/128')
DEVICE_KEY=os.getenv('THRESH_DEMO_DEVICE','demo-office-device')
app=FastAPI(title='THRESH',version='0.1.0')

def now(): return datetime.now(timezone.utc).isoformat()
def db():
    c=sqlite3.connect(DB,timeout=10); c.row_factory=sqlite3.Row; c.execute('PRAGMA foreign_keys=ON'); return c
def digest(s): return hashlib.sha256(s.encode()).hexdigest()
def password(s,salt=None):
    salt=salt or secrets.token_hex(16)
    return salt+':'+hashlib.scrypt(s.encode(),salt=bytes.fromhex(salt),n=2**14,r=8,p=1).hex()
def verify_password(s,stored): return hmac.compare_digest(password(s,stored.split(':')[0]),stored)
def lookup(s): return hmac.new(HMAC_KEY,s.encode(),hashlib.sha256).hexdigest()
def normalize_phone(s):
    digits=''.join(c for c in s if c.isdigit())
    if len(digits)==10: digits='91'+digits
    if not 10<=len(digits)<=15: raise HTTPException(400,'Invalid phone number')
    return '+'+digits

def init():
    with db() as c:
        c.executescript('''
        CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY,name TEXT,role TEXT,password TEXT,active INTEGER DEFAULT 1);
        CREATE TABLE IF NOT EXISTS devices(id INTEGER PRIMARY KEY,name TEXT,secret_hash TEXT UNIQUE,active INTEGER DEFAULT 1);
        CREATE TABLE IF NOT EXISTS sessions(id TEXT PRIMARY KEY,user_id INTEGER,device_id INTEGER,expires TEXT);
        CREATE TABLE IF NOT EXISTS students(id INTEGER PRIMARY KEY,name TEXT,course TEXT,stage TEXT,owner INTEGER REFERENCES users(id),created TEXT);
        CREATE TABLE IF NOT EXISTS contacts(student_id INTEGER PRIMARY KEY REFERENCES students(id),phone BLOB,email BLOB,phone_lookup TEXT,email_lookup TEXT);
        CREATE TABLE IF NOT EXISTS events(id INTEGER PRIMARY KEY,student_id INTEGER REFERENCES students(id),channel TEXT,direction TEXT,content TEXT,created TEXT);
        CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY,actor INTEGER,device INTEGER,action TEXT,resource TEXT,decision TEXT,reason TEXT,created TEXT,previous_hash TEXT,event_hash TEXT);
        ''')
        if c.execute('SELECT COUNT(*) FROM users').fetchone()[0]: return
        for i,(name,role) in enumerate([('Mira Sen','counsellor'),('Arjun Rao','lead'),('Nila Das','manager'),('Dev Shah','security')],1):
            c.execute('INSERT INTO users(id,name,role,password) VALUES(?,?,?,?)',(i,name,role,password('thresh-demo')))
        c.execute('INSERT INTO devices(id,name,secret_hash) VALUES(1,?,?)',('Demo office workstation',digest(DEVICE_KEY)))
        people=[('Aarav Sharma','BBA','Counselling',1,'9876543210','aarav@example.test'),('Diya Menon','B.Tech','New',1,'9876543211','diya@example.test'),('Kabir Shah','MBA','Contacted',2,'9876543212','kabir@example.test')]
        for i,(name,course,stage,owner,phone,email) in enumerate(people,1):
            c.execute('INSERT INTO students VALUES(?,?,?,?,?,?)',(i,name,course,stage,owner,now()))
            c.execute('INSERT INTO contacts VALUES(?,?,?,?,?)',(i,vault.encrypt(normalize_phone(phone).encode()),vault.encrypt(email.encode()),lookup(normalize_phone(phone)),lookup(email.lower())))
        for row in [(1,'web','inbound','Interested in BBA admission.'),(1,'whatsapp','inbound','Can I get scholarship details?'),(1,'call','outbound','Discussed course options.'),(2,'email','inbound','Please share eligibility requirements.'),(3,'walk-in','inbound','Visited reception for counselling.')]:
            c.execute('INSERT INTO events(student_id,channel,direction,content,created) VALUES(?,?,?,?,?)',(*row,now()))

init()

def network_ok(request):
    try:
        addr=ipaddress.ip_address(request.client.host)
        return any(addr in ipaddress.ip_network(n.strip()) for n in OFFICE.split(','))
    except (ValueError,AttributeError): return False

def audit(c,actor,device,action,resource,decision,reason):
    prev=c.execute('SELECT event_hash FROM audit ORDER BY id DESC LIMIT 1').fetchone()
    prev=prev[0] if prev else '0'*64
    stamp=now(); fields=[actor,device,action,resource,decision,reason,stamp]
    raw=json.dumps([prev,*fields],separators=(',',':'),ensure_ascii=False)
    eh=digest(raw)
    c.execute('INSERT INTO audit(actor,device,action,resource,decision,reason,created,previous_hash,event_hash) VALUES(?,?,?,?,?,?,?,?,?)',(*fields,prev,eh))

def context(request,c):
    if not network_ok(request): raise HTTPException(403,'Outside approved office network')
    sid=request.cookies.get('thresh_session'); dev=request.cookies.get('thresh_device')
    if not sid or not dev: raise HTTPException(401,'Sign in required')
    row=c.execute('''SELECT u.id,u.name,u.role,u.active,d.id device,d.active device_active,s.expires,d.secret_hash FROM sessions s JOIN users u ON u.id=s.user_id JOIN devices d ON d.id=s.device_id WHERE s.id=?''',(digest(sid),)).fetchone()
    if not row or row['expires']<now() or not row['active'] or not row['device_active'] or not hmac.compare_digest(digest(dev),row['secret_hash']):
        raise HTTPException(401,'Invalid or revoked session/device')
    return row

def allowed(ctx,student):
    return ctx['role'] in ('lead','manager') or (ctx['role']=='counsellor' and student['owner']==ctx['id'])

def get_student(c,sid):
    s=c.execute('SELECT * FROM students WHERE id=?',(sid,)).fetchone()
    if not s: raise HTTPException(404,'Student not found')
    return s

def mask_phone(s): return s[:6]+'•'*(len(s)-8)+s[-2:]
def mask_email(s):
    a,b=s.split('@',1); return a[0]+'•'*max(3,len(a)-1)+'@'+b

def student_response(c,s):
    con=c.execute('SELECT phone,email FROM contacts WHERE student_id=?',(s['id'],)).fetchone()
    return {**dict(s),'phone':mask_phone(vault.decrypt(con['phone']).decode()),'email':mask_email(vault.decrypt(con['email']).decode())}

def guarded(request,action,sid=None):
    c=db()
    try:
        c.execute('BEGIN IMMEDIATE'); ctx=context(request,c)
        s=get_student(c,sid) if sid else None
        ok=allowed(ctx,s) if s else True
        audit(c,ctx['id'],ctx['device'],action,str(sid) if sid else None,'ALLOW' if ok else 'DENY','policy passed' if ok else 'record not assigned')
        c.commit()
        if not ok: raise HTTPException(403,'Record not assigned to your account')
        return c,ctx,s
    except:
        c.close(); raise

class Login(BaseModel):
    user_id:int
    password:str
    device_key:str

@app.get('/api/status')
def status(): return {'product':'THRESH','mode':MODE,'office_network':OFFICE,'channels':['call','whatsapp','sms','email','web','video','walk-in']}

@app.post('/api/login')
def login(body:Login,request:Request,response:Response):
    if not network_ok(request): raise HTTPException(403,'Outside approved office network')
    with db() as c:
        c.execute('BEGIN IMMEDIATE')
        u=c.execute('SELECT * FROM users WHERE id=?',(body.user_id,)).fetchone()
        d=c.execute('SELECT * FROM devices WHERE secret_hash=? AND active=1',(digest(body.device_key),)).fetchone()
        if not u or not u['active'] or not verify_password(body.password,u['password']) or not d:
            audit(c,u['id'] if u else None,d['id'] if d else None,'LOGIN',None,'DENY','invalid credentials or device'); c.commit()
            raise HTTPException(401,'Invalid credentials or device')
        token=secrets.token_urlsafe(32)
        c.execute('INSERT INTO sessions VALUES(?,?,?,?)',(digest(token),u['id'],d['id'],(datetime.now(timezone.utc)+timedelta(hours=8)).isoformat()))
        audit(c,u['id'],d['id'],'LOGIN',None,'ALLOW','policy passed'); c.commit()
        for name,value in [('thresh_session',token),('thresh_device',body.device_key)]:
            response.set_cookie(name,value,httponly=True,samesite='strict',secure=MODE!='demo',max_age=28800)
        return {'name':u['name'],'role':u['role']}

@app.post('/api/logout')
def logout(request:Request,response:Response):
    with db() as c:
        c.execute('DELETE FROM sessions WHERE id=?',(digest(request.cookies.get('thresh_session','')),))
    response.delete_cookie('thresh_session'); response.delete_cookie('thresh_device'); return {'ok':True}

@app.get('/api/me')
def me(request:Request):
    with db() as c:
        x=context(request,c); return {'name':x['name'],'role':x['role']}

@app.get('/api/students')
def students(request:Request):
    c,ctx,_=guarded(request,'LIST_STUDENTS')
    try:
        rows=c.execute('SELECT * FROM students ORDER BY id LIMIT 100').fetchall()
        return [student_response(c,s) for s in rows if allowed(ctx,s)]
    finally:c.close()

@app.get('/api/students/{sid}')
def student(sid:int,request:Request):
    c,ctx,s=guarded(request,'VIEW_STUDENT',sid)
    try:
        return {'student':student_response(c,s),'events':[dict(x) for x in c.execute('SELECT * FROM events WHERE student_id=? ORDER BY id DESC LIMIT 100',(sid,))]}
    finally:c.close()

class Event(BaseModel):
    channel:str
    direction:str
    content:str

CHANNELS={'call','whatsapp','sms','email','web','video','walk-in'}
@app.post('/api/students/{sid}/events')
def event(sid:int,body:Event,request:Request):
    if body.channel not in CHANNELS or body.direction not in ('inbound','outbound') or not body.content.strip() or len(body.content)>2000: raise HTTPException(400,'Invalid event')
    import re
    if re.search(r'(?<!\d)(?:\+?\d[\s-]?){10,15}(?!\d)|[\w.+-]+@[\w.-]+\.[A-Za-z]{2,}',body.content): raise HTTPException(400,'Contact information cannot be entered in general notes')
    c,ctx,s=guarded(request,'ADD_EVENT',sid)
    try:
        c.execute('INSERT INTO events(student_id,channel,direction,content,created) VALUES(?,?,?,?,?)',(sid,body.channel,body.direction,body.content.strip(),now())); c.commit()
        return {'ok':True,'simulated':True}
    finally:c.close()

@app.post('/api/students/{sid}/relay/{channel}')
def relay(sid:int,channel:str,request:Request):
    if channel not in CHANNELS: raise HTTPException(400,'Unsupported channel')
    c,ctx,s=guarded(request,'RELAY_'+channel.upper(),sid)
    try:
        c.execute('INSERT INTO events(student_id,channel,direction,content,created) VALUES(?,?,?,?,?)',(sid,channel,'outbound','Simulated protected '+channel+' action',now())); c.commit()
        return {'ok':True,'message':'Simulated '+channel+' action authorised. No message was sent.'}
    finally:c.close()

@app.get('/api/audit')
def audit_list(request:Request):
    c,ctx,_=guarded(request,'VIEW_AUDIT')
    try:
        if ctx['role']!='security': raise HTTPException(403,'Security role required')
        return [dict(x) for x in c.execute('SELECT id,actor,action,resource,decision,reason,created FROM audit ORDER BY id DESC LIMIT 100')]
    finally:c.close()

@app.get('/api/audit/verify')
def audit_verify(request:Request):
    c,ctx,_=guarded(request,'VERIFY_AUDIT')
    try:
        if ctx['role']!='security': raise HTTPException(403,'Security role required')
        prev='0'*64; count=0
        for x in c.execute('SELECT * FROM audit ORDER BY id'):
            fields=[x[k] for k in ('actor','device','action','resource','decision','reason','created')]
            expected=digest(json.dumps([prev,*fields],separators=(',',':'),ensure_ascii=False))
            if x['previous_hash']!=prev or not hmac.compare_digest(expected,x['event_hash']): return {'valid':False,'event':x['id']}
            prev=x['event_hash'];count+=1
        return {'valid':True,'events':count,'external_anchor':False}
    finally:c.close()

@app.get('/api/export')
def export(request:Request):
    c,ctx,_=guarded(request,'EXPORT_ATTEMPT')
    try:
        c.execute('BEGIN IMMEDIATE'); audit(c,ctx['id'],ctx['device'],'BULK_EXPORT',None,'DENY','bulk export disabled');c.commit()
    finally:c.close()
    raise HTTPException(403,'Bulk export is disabled')

@app.get('/')
def index(): return FileResponse(ROOT/'frontend'/'index.html')

from backend import upgrade
