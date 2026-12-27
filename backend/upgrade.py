from fastapi import Request, HTTPException
from pydantic import BaseModel, Field
from backend.app import app, db, guarded, allowed, get_student, student_response, now, audit, vault, normalize_phone, lookup, password
import re
STAGES=['New','Contacted','Counselling','Application started','Documents pending','Admitted','Lost']
class Lead(BaseModel):
    name:str=Field(min_length=2,max_length=80)
    course:str
    phone:str
    email:str
class Move(BaseModel):
    stage:str

def eligible(c,course):
    return c.execute("SELECT u.id,u.name,COUNT(s.id) workload FROM users u LEFT JOIN students s ON s.owner=u.id AND s.stage NOT IN ('Admitted','Lost') WHERE u.role='counsellor' AND u.active=1 GROUP BY u.id ORDER BY workload,u.id").fetchall()
@app.post('/api/flow/leads')
def create_lead(body:Lead,request:Request):
    if body.course not in ['BBA','B.Tech','MBA']: raise HTTPException(400,'Unsupported programme')
    if not re.fullmatch(r'[A-Za-z][A-Za-z .\-]{1,79}',body.name.strip()): raise HTTPException(400,'Invalid synthetic name')
    if not re.fullmatch(r'[\w.+-]+@[\w.-]+\.test',body.email): raise HTTPException(400,'Use a synthetic .test email')
    phone=normalize_phone(body.phone); email=body.email.lower()
    c,ctx,_=guarded(request,'CREATE_LEAD')
    try:
        if ctx['role'] not in ('counsellor','lead','manager'): raise HTTPException(403,'Admissions role required')
        c.execute('BEGIN IMMEDIATE')
        if c.execute('SELECT 1 FROM contacts WHERE phone_lookup=? OR email_lookup=?',(lookup(phone),lookup(email))).fetchone(): raise HTTPException(409,'Duplicate contact')
        owner=eligible(c,body.course)[0]
        cur=c.execute('INSERT INTO students(name,course,stage,owner,created) VALUES(?,?,?,?,?)',(body.name.strip(),body.course,'New',owner['id'],now())); sid=cur.lastrowid
        c.execute('INSERT INTO contacts VALUES(?,?,?,?,?)',(sid,vault.encrypt(phone.encode()),vault.encrypt(email.encode()),lookup(phone),lookup(email)))
        c.execute('INSERT INTO events(student_id,channel,direction,content,created) VALUES(?,?,?,?,?)',(sid,'web','inbound','Synthetic enquiry created. Assigned to '+owner['name']+' by lowest active workload.',now()))
        audit(c,ctx['id'],ctx['device'],'ALLOCATE_LEAD',str(sid),'ALLOW','lowest active workload; tie by user ID');c.commit()
        return {'id':sid,'owner':owner['name'],'workload_before':owner['workload']}
    except: c.rollback();raise
    finally:c.close()
@app.patch('/api/flow/leads/{sid}')
def move(sid:int,body:Move,request:Request):
    if body.stage not in STAGES: raise HTTPException(400,'Invalid stage')
    c,ctx,s=guarded(request,'UPDATE_STAGE',sid)
    try:
        if ctx['role']=='security': raise HTTPException(403,'Admissions role required')
        c.execute('BEGIN IMMEDIATE'); old=c.execute('SELECT stage FROM students WHERE id=?',(sid,)).fetchone()['stage']
        c.execute('UPDATE students SET stage=? WHERE id=?',(body.stage,sid))
        c.execute('INSERT INTO events(student_id,channel,direction,content,created) VALUES(?,?,?,?,?)',(sid,'web','outbound',f'Stage changed: {old} → {body.stage}',now()))
        audit(c,ctx['id'],ctx['device'],'UPDATE_STAGE',str(sid),'ALLOW',f'{old} → {body.stage}');c.commit();return {'ok':True}
    finally:c.close()
@app.get('/api/lens/{sid}')
def lens(sid:int,request:Request):
    c,ctx,s=guarded(request,'VIEW_LENS',sid)
    try:
        ev=c.execute('SELECT channel,content,created FROM events WHERE student_id=? ORDER BY id DESC LIMIT 8',(sid,)).fetchall()
        score=min(100,10+min(len(ev),5)*5+({'New':0,'Contacted':15,'Counselling':30,'Application started':45,'Documents pending':50,'Admitted':50,'Lost':0}.get(s['stage'],0))+min(sum(x['channel'] in ('call','whatsapp','email') for x in ev),3)*5)
        action={'New':'Initiate first counselling contact.','Contacted':'Schedule a counselling discussion.','Counselling':'Resolve outstanding programme questions and follow up.','Application started':'Check application progress.','Documents pending':'Follow up on missing documents.','Admitted':'Complete enrolment handover.','Lost':'Close follow-up unless reactivated.'}.get(s['stage'],'Review record.')
        return {'score':score,'action':action,'summary':f"{s['name']} is in {s['stage']} for {s['course']}. {len(ev)} recent recorded interactions available.",'signals':[f'{len(ev)} recent interactions',f'Stage: {s["stage"]}','Channel activity contributes up to 15 points'],'sources':[dict(x) for x in ev[:3]],'model':'Deterministic rules; no external AI model'}
    finally:c.close()
@app.get('/api/pulse')
def pulse(request:Request):
    c,ctx,_=guarded(request,'VIEW_PULSE')
    try:
        if ctx['role'] not in ('lead','manager'): raise HTTPException(403,'Manager or team lead required')
        rows=c.execute('SELECT stage,COUNT(*) n FROM students GROUP BY stage').fetchall(); counts={r['stage']:r['n'] for r in rows}; total=sum(counts.values()); enrolled=counts.get('Admitted',0)
        return {'total':total,'enrolled':enrolled,'conversion':round(enrolled/total*100,1) if total else 0,'stages':[{'name':x,'count':counts.get(x,0)} for x in STAGES],'workload':[dict(r) for r in eligible(c,'')]}
    finally:c.close()
