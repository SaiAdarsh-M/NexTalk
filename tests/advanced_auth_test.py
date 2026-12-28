"""Synthetic recovery / TOTP regression. No live credentials or email provider needed."""
import base64, hashlib, hmac, http.client, json, os, secrets, socket, struct, subprocess, tempfile, time
from pathlib import Path

def totp(secret, step):
    digest=hmac.digest(base64.b32decode(secret),struct.pack('>Q',step),'sha1')
    offset=digest[-1]&15
    return f'{(int.from_bytes(digest[offset:offset+4],"big")&0x7fffffff)%1000000:06d}'

with socket.socket() as sock:
    sock.bind(('127.0.0.1',0));port=sock.getsockname()[1]
origin='http://localhost:3000';password='Synthetic test password 1';new='demo43'
def request(method,path,body=None,cookie=None):
    headers={'Origin':origin}
    if cookie:headers['Cookie']=cookie
    if body is not None:headers['Content-Type']='application/json';body=json.dumps(body)
    conn=http.client.HTTPConnection('127.0.0.1',port,timeout=10);conn.request(method,path,body,headers)
    res=conn.getresponse();status=res.status;heads=dict(res.getheaders());content=res.read();conn.close();return status,heads,content

def expect(code,*args,**kwargs):
    status,heads,data=request(*args,**kwargs);assert status==code,(args[1],status,code);return heads,data

def login(otp=None,pw=password):
    body={'username':'recover-test','password':pw}
    if otp:body['otp']=otp
    h,_=expect(200,'POST','/login',body);return h['Set-Cookie'].split(';',1)[0]

with tempfile.TemporaryDirectory() as tmp:
    env=dict(os.environ,FRONTEND_ORIGIN=origin,AUTH_INSECURE_LOCAL_DEV='1',AUTH_CROSS_SITE='0',DB_PATH=str(Path(tmp)/'auth.db'),PORT=str(port),AUTH_MFA_KEY=secrets.token_hex(32))
    for key in ('GMAIL_SENDER','GMAIL_CLIENT_ID','GMAIL_CLIENT_SECRET','GMAIL_REFRESH_TOKEN'):env.pop(key,None)
    p=subprocess.Popen([os.environ.get('NEXTALK_SERVER','./server')],env=env,stdout=subprocess.DEVNULL,stderr=subprocess.PIPE)
    try:
        for _ in range(100):
            if p.poll() is not None:raise RuntimeError('Server startup failed')
            try:expect(200,'GET','/healthz');break
            except OSError:time.sleep(.1)
        else:raise AssertionError('No readiness')
        expect(201,'POST','/register',{'username':'recover-test','password':password})
        expect(401,'POST','/recovery/generate',{'password':password})
        old=login()
        expect(403,'POST','/recovery/generate',{'password':'wrong'},old)
        _,raw=expect(200,'POST','/recovery/generate',{'password':password},old);first=json.loads(raw)['recoveryCode']
        _,raw=expect(200,'POST','/recovery/generate',{'password':password},old);recovery=json.loads(raw)['recoveryCode'];assert first!=recovery
        _,raw=expect(200,'POST','/mfa/start',{'password':password},old);seed=json.loads(raw)['secret']
        step=int(time.time())//30
        expect(204,'POST','/mfa/enable',{'password':password,'otp':totp(seed,step-1)},old)
        expect(401,'GET','/me',cookie=old)
        expect(401,'POST','/login',{'username':'recover-test','password':password})
        session=login(totp(seed,step))
        expect(401,'POST','/login',{'username':'recover-test','password':password,'otp':totp(seed,step)})
        expect(403,'POST','/changePassword',{'oldPassword':password,'newPassword':new},session)
        expect(401,'POST','/recovery/reset',{'username':'recover-test','newPassword':new,'recoveryCode':first})
        expect(400,'POST','/recovery/reset',{'username':'recover-test','newPassword':'12345','recoveryCode':recovery})
        expect(204,'POST','/recovery/reset',{'username':'recover-test','newPassword':new,'recoveryCode':recovery})
        expect(401,'GET','/me',cookie=session)
        expect(401,'POST','/recovery/reset',{'username':'recover-test','newPassword':password,'recoveryCode':recovery})
        recovered=login(pw=new);_,data=expect(200,'GET','/me',cookie=recovered);state=json.loads(data);assert not state['mfaEnabled'] and not state['recoveryConfigured']
        expect(503,'POST','/email/reset/request',{'username':'recover-test','email':'recovery@example.invalid'})
        expect(404,'POST','/email/status',{'receipt':secrets.token_hex(32)})
        expect(204,'POST','/deleteAccount',{'password':new},recovered)
        print('PASS: recovery rotation, MFA enrollment, replay rejection, recovery consumption and session revocation')
    finally:p.terminate();p.wait(timeout=10)
