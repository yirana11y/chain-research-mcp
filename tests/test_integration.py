import json
import os
import sys
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))

class FakeRPC(BaseHTTPRequestHandler):
    seen=[]
    chain_hex='0x38'
    def do_POST(self):
        length=int(self.headers.get('Content-Length','0'))
        data=json.loads(self.rfile.read(length))
        type(self).seen.append(data)
        responses={'eth_chainId':self.chain_hex,'eth_blockNumber':'0x100','eth_getBalance':'0x2386f26fc10000'}
        result=responses.get(data['method'],'0x')
        payload=json.dumps({'jsonrpc':'2.0','id':data['id'],'result':result}).encode()
        self.send_response(200)
        self.send_header('Content-Type','application/json')
        self.send_header('Content-Length',str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)
    def log_message(self,*args):pass

class TestHttpIntegration(unittest.TestCase):
    def setUp(self):
        FakeRPC.seen=[]
        self.server=HTTPServer(('127.0.0.1',0),FakeRPC)
        self.thread=threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.env={'CHAIN_RPC_BSC':f'http://127.0.0.1:{self.server.server_port}', 'CHAIN_RESEARCH_ALLOW_LOCAL_RPC':'1'}
    def tearDown(self):
        self.server.shutdown()
        self.thread.join(timeout=2)
        self.server.server_close()
    def test_live_http_json_rpc_chain_head_and_balance(self):
        from chain_core import JsonRpcTransport, ChainResearch
        transport=JsonRpcTransport('bsc',env=self.env)
        c=ChainResearch('bsc',transport=transport)
        head=c.chain_head()
        self.assertEqual(head['latest_block'],256)
        self.assertTrue(head['matches_configured_chain'])
        addr='0x'+'12'*20
        b=c.native_balance(addr)
        self.assertEqual(b['balance_wei'],str(10**16))
        names=[x['method'] for x in FakeRPC.seen]
        self.assertEqual(names.count('eth_chainId'),2)
        self.assertFalse(any(name.startswith('eth_send') for name in names))
    def test_transport_does_not_support_broadcast_even_when_called_directly(self):
        from chain_core import JsonRpcTransport
        transport=JsonRpcTransport('bsc',env=self.env)
        with self.assertRaises(ValueError):
            transport('eth_sendRawTransaction',['0x00'])
        self.assertEqual(FakeRPC.seen,[])

    def test_rpc_rejects_chain_mismatch(self):
        from chain_core import JsonRpcTransport, ChainRPCError
        FakeRPC.chain_hex='0x1'
        try:
            transport=JsonRpcTransport('bsc',env=self.env)
            with self.assertRaisesRegex(ChainRPCError,'chain ID differs'):
                transport('eth_blockNumber',[])
        finally:
            FakeRPC.chain_hex='0x38'

class TestKnowledge(unittest.TestCase):
    def test_knowledge_lookup_returns_catalog_but_does_not_execute_skills(self):
        from mcp_server import dispatch
        o=dispatch('knowledge_lookup',{'query':'slither'})
        self.assertGreaterEqual(o['matches'],1)
        self.assertTrue(all('source_url' in x for x in o['items']))
        self.assertFalse(o['executes_skill_code'])
    def test_knowledge_lookup_rejects_empty_query(self):
        from mcp_server import dispatch
        with self.assertRaises(ValueError): dispatch('knowledge_lookup',{'query':'   '})
