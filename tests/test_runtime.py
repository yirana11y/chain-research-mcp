import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

class TestRpcAndTools(unittest.TestCase):
    def setUp(self):
        self.addr_a = '0x' + '11' * 20
        self.addr_b = '0x' + '22' * 20
        self.pair_a = '0x' + 'aa' * 20
        self.pair_b = '0x' + 'bb' * 20
        self.calls = []
        self.responses = {}

    def transport(self, method, params):
        self.calls.append((method, params))
        key = (method, params[0].get('to','').lower() if params and isinstance(params[0],dict) else '',
               params[0].get('data','')[:10] if params and isinstance(params[0],dict) else '')
        if key in self.responses: return self.responses[key]
        if method in self.responses: return self.responses[method]
        raise ValueError('missing fixture for '+str(key))

    def test_input_validation_rejects_non_address_and_unapproved_chain(self):
        from chain_core import validate_address, get_rpc_url
        with self.assertRaises(ValueError): validate_address('123')
        with self.assertRaises(ValueError): get_rpc_url('localhost', {})
        with self.assertRaises(ValueError): get_rpc_url('bsc', {'CHAIN_RPC_BSC':'http://evil.example'})
        self.assertEqual(get_rpc_url('bsc', {'CHAIN_RPC_BSC':'https://example.org/'}),'https://example.org/')

    def test_read_view_decodes_balance_uint_and_rejects_arbitrary_function(self):
        from chain_core import ChainResearch
        c = ChainResearch('bsc', transport=self.transport)
        self.responses[('eth_call',self.addr_a,'0x70a08231')]='0x'+(12345).to_bytes(32,'big').hex()
        r=c.view(self.addr_a, 'balanceOf', self.addr_b)
        self.assertEqual(r['value'], '12345')
        with self.assertRaises(ValueError): c.view(self.addr_a,'arbitrary(bytes)','0xdead')

    def test_read_view_decodes_dynamic_string_and_rejects_bad_payload(self):
        from chain_core import ChainResearch, abi_string
        c=ChainResearch('base',transport=self.transport)
        self.responses[('eth_call',self.addr_a,'0x95d89b41')]=abi_string('TEST')
        self.assertEqual(c.view(self.addr_a,'symbol')['value'],'TEST')
        self.responses[('eth_call',self.addr_a,'0x95d89b41')]='0xdead'
        with self.assertRaises(ValueError): c.view(self.addr_a,'symbol')

    def test_contract_overview_reports_code_and_metadata_without_claiming_vuln(self):
        from chain_core import ChainResearch
        self.responses['eth_getCode']='0x6001600055'
        self.responses[('eth_call',self.addr_a,'0x313ce567')]='0x'+(18).to_bytes(32,'big').hex()
        c=ChainResearch('bsc',transport=self.transport)
        r=c.contract_overview(self.addr_a)
        self.assertTrue(r['is_contract'])
        self.assertEqual(r['runtime_code_bytes'], 5)
        self.assertEqual(r['metadata']['decimals'], '18')
        self.assertIn('not a security audit',r['limitations'][0].lower())

    def test_v2_two_pool_quote_fixed_block_reads_only_and_conserves_quote(self):
        from chain_core import ChainResearch
        def abi(*nums):return '0x'+''.join(n.to_bytes(32,'big').hex() for n in nums)
        selector_map={'0x0dfe1681':self.addr_a,'0xd21220a7':self.addr_b}
        prices={self.pair_a:(100_000_000, 200_000_000), self.pair_b:(100_000_000,300_000_000)}
        def f(method,params):
            self.calls.append((method,params))
            if method=='eth_blockNumber': return hex(987)
            if method=='eth_call':
                q=params[0]; s=q['data'][:10]; to=q['to']
                if s in selector_map:return '0x'+selector_map[s][2:].rjust(64,'0')
                if s=='0x0902f1ac':return abi(*prices[to], 50)
            raise ValueError((method,params))
        c=ChainResearch('bsc',transport=f)
        out=c.compare_v2_pairs(self.pair_a,self.pair_b,self.addr_a,'1000',fee_a_bps=30,fee_b_bps=30)
        self.assertEqual(out['block_number'],987)
        self.assertTrue(int(out['gross_profit_raw'])>0)
        self.assertIsInstance(out['gross_profit_raw'], str)
        self.assertEqual(out['gross_profit_token'],self.addr_a)
        self.assertTrue(all(p[1]=='0x3db' for m,p in self.calls if m=='eth_call'))
        self.assertIn('not executable',out['limitations'][0].lower())
        self.assertTrue(all(m in ('eth_blockNumber','eth_call') for m,p in self.calls))

    def test_native_balance_is_precisely_formatted(self):
        from chain_core import ChainResearch
        self.responses['eth_getBalance']=hex(1234567890123456789)
        c=ChainResearch('bsc',transport=self.transport)
        r=c.native_balance(self.addr_a)
        self.assertEqual(r['balance_native'],'1.234567890123456789')

    def test_local_audit_cannot_escape_workspace(self):
        from chain_core import audit_workspace
        with tempfile.TemporaryDirectory() as tmp:
            base=Path(tmp); (base/'ok.sol').write_text('pragma solidity ^0.8.20; contract X {}')
            self.assertEqual(audit_workspace(base,'ok.sol')['summary']['files'],1)
            with self.assertRaises(ValueError): audit_workspace(base,'../private.sol')
            with self.assertRaises(ValueError): audit_workspace(base, str(Path(__file__).resolve()))

class TestMcpProtocol(unittest.TestCase):
    def test_stdio_initialize_list_and_tool_roundtrip(self):
        requests=[
            {'jsonrpc':'2.0','id':1,'method':'initialize','params':{'protocolVersion':'2025-11-25','capabilities':{},'clientInfo':{'name':'test','version':'1.0'}}},
            {'jsonrpc':'2.0','method':'notifications/initialized'},
            {'jsonrpc':'2.0','id':2,'method':'tools/list','params':{}},
            {'jsonrpc':'2.0','id':3,'method':'tools/call','params':{'name':'server_health','arguments':{}}},
            {'jsonrpc':'2.0','id':4,'method':'tools/call','params':{'name':'not_available','arguments':{}}},
        ]
        p=subprocess.run([sys.executable,str(ROOT/'mcp_server.py')],
                          input='\n'.join(json.dumps(x) for x in requests)+'\n',text=True,capture_output=True,timeout=10,
                          env={**os.environ,'CHAIN_RESEARCH_ROOT':str(ROOT/'examples')})
        self.assertEqual(p.returncode,0,p.stderr)
        rs=[json.loads(x) for x in p.stdout.splitlines()]
        self.assertEqual(len(rs),4)
        self.assertEqual(rs[0]['result']['capabilities']['tools']['listChanged'],False)
        names=[x['name'] for x in rs[1]['result']['tools']]
        self.assertIn('contract_overview',names)
        self.assertTrue(rs[2]['result']['structuredContent']['read_only'])
        self.assertTrue(rs[3]['result']['isError'])
        self.assertEqual([r['id'] for r in rs],[1,2,3,4])

if __name__=='__main__':unittest.main()
