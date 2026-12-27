from fastapi.testclient import TestClient
from backend.app import app

def client(user=1,device='demo-office-device'):
    c=TestClient(app,client=("127.0.0.1",50000))
    r=c.post('/api/login',json={'user_id':user,'password':'thresh-demo','device_key':device})
    assert r.status_code==200,r.text
    return c

def test_masking_and_ownership():
    c=client()
    r=c.get('/api/students/1');assert r.status_code==200
    assert '9876543210' not in r.text and 'aarav@example.test' not in r.text
    assert c.get('/api/students/3').status_code==403

def test_export_denied():
    c=client();assert c.get('/api/export').status_code==403

def test_security_separation():
    c=client(4);assert c.get('/api/students/1').status_code==403
    assert c.get('/api/audit/verify').json()['valid'] is True

def test_invalid_device():
    c=TestClient(app,client=("127.0.0.1",50000));r=c.post('/api/login',json={'user_id':1,'password':'thresh-demo','device_key':'wrong'})
    assert r.status_code==401

def test_seven_channels():
    c=client()
    for channel in ['call','whatsapp','sms','email','web','video','walk-in']:
        assert c.post('/api/students/1/events',json={'channel':channel,'direction':'inbound','content':'Synthetic test'}).status_code==200
    assert c.post('/api/students/1/events',json={'channel':'fax','direction':'inbound','content':'x'}).status_code==400

def test_pii_note_blocked():
    c=client();assert c.post('/api/students/1/events',json={'channel':'web','direction':'inbound','content':'Call 9876543210'}).status_code==400


def test_outside_network():
    c=TestClient(app,client=("203.0.113.9",50000))
    assert c.post('/api/login',json={'user_id':1,'password':'thresh-demo','device_key':'demo-office-device'}).status_code==403

def test_flow_lens_pulse():
    c=client(3)
    assert c.get('/api/pulse').status_code==200
    assert c.get('/api/lens/1').status_code==200
    assert c.patch('/api/flow/leads/1',json={'stage':'Contacted'}).status_code==200
    assert c.get('/api/students/1').json()['student']['stage']=='Contacted'
    assert c.get('/api/lens/1').json()['score']>=10
    assert client(1).get('/api/pulse').status_code==403

def test_create_validation():
    c=client(); assert c.post('/api/flow/leads',json={'name':'Test Student','course':'BBA','phone':'9000000099','email':'teststudent@example.test'}).status_code in (200,409)
    assert c.post('/api/flow/leads',json={'name':'Test Student','course':'BBA','phone':'9000000098','email':'real@example.com'}).status_code==400
