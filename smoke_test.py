"""Self-contained MCP stdio smoke test. Does not require network or third-party libraries."""
from __future__ import annotations
import json
import os
from pathlib import Path
import subprocess
import sys

ROOT=Path(__file__).resolve().parent
messages=[
 {'jsonrpc':'2.0','id':1,'method':'initialize','params':{'protocolVersion':'2025-11-25','capabilities':{},'clientInfo':{'name':'local-smoke-test','version':'1'}}},
 {'jsonrpc':'2.0','method':'notifications/initialized'},
 {'jsonrpc':'2.0','id':2,'method':'tools/list','params':{}},
 {'jsonrpc':'2.0','id':3,'method':'tools/call','params':{'name':'server_health','arguments':{}}},
 {'jsonrpc':'2.0','id':4,'method':'tools/call','params':{'name':'audit_local_solidity','arguments':{'relative_path':'ToyCounter.sol'}}},
]
env={**os.environ,'CHAIN_RESEARCH_ROOT':str(ROOT/'examples')}
p=subprocess.run([sys.executable,str(ROOT/'mcp_server.py')],input='\n'.join(json.dumps(x) for x in messages)+'\n',text=True,
                 capture_output=True,timeout=12,env=env)
if p.returncode:
    raise SystemExit(f'MCP subprocess failed (code {p.returncode}): {p.stderr[:500]}')
answers=[json.loads(x) for x in p.stdout.splitlines()]
if [m.get('id') for m in answers]!=[1,2,3,4]:raise SystemExit('Unexpected MCP response sequence')
if any('error' in m or m.get('result',{}).get('isError') for m in answers):
    raise SystemExit('MCP tool returned error')
print('MCP handshake: PASS')
print('Tool discovery: PASS ('+str(len(answers[1]['result']['tools']))+' tools)')
print('Health: PASS')
print('Local Solidity audit: PASS ('+str(answers[3]['result']['structuredContent']['summary']['files'])+' file)')
print('Live-chain RPC verification: NOT RUN (requires configured RPC and network)')
