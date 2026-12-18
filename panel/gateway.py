import os, http.client
from fastapi import FastAPI, Request, Response
from starlette.concurrency import run_in_threadpool
app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
host = os.environ['SERVER_IP'] + ':8443'

def proxy(method, path, headers, body):
    conn = http.client.HTTPConnection('127.0.0.1',8765,timeout=65)
    try:
        conn.request(method,path,body,headers)
        r=conn.getresponse()
        response=Response(r.read(),status_code=r.status)
        for k,v in r.getheaders():
            if k.lower() in ('connection','transfer-encoding','content-length','server','date'):
                continue
            if k.lower()=='set-cookie':
                v=v.replace('vpn_panel_session=', '__Host-vpn_panel_session=',1)+'; Secure'
            response.headers.append(k,v)
        return response
    finally:
        conn.close()

@app.api_route('/{path:path}',methods=['GET','POST'])
async def forward(request:Request,path:str):
    if request.headers.get('host')!=host:
        return Response(status_code=403)
    if path not in ('','login','action','security'):
        return Response(status_code=404)
    if request.method=='POST' and request.headers.get('origin')!='https://'+host:
        return Response(status_code=403)
    data=bytearray()
    async for part in request.stream():
        if len(data)+len(part)>8192:
            return Response(status_code=413)
        data.extend(part)
    headers={'Host':'127.0.0.1','Content-Type':request.headers.get('content-type','')}
    token=request.cookies.get('__Host-vpn_panel_session','')
    if token and all(c.isascii() and (c.isalnum() or c in '+/._=-') for c in token):
        headers['Cookie']='vpn_panel_session='+token
    return await run_in_threadpool(proxy,request.method,'/'+path,headers,bytes(data))
