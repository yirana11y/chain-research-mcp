"""Minimal, dependency-free MCP 2025-11-25 stdio server for bounded chain research.

Every stdout line is a JSON-RPC 2.0 message. Logging belongs on stderr only.
No HTTP listener, shell execution, private key access, signing, or transaction submission.
"""
from __future__ import annotations
import json
import os
import sys
from pathlib import Path
from chain_core import ChainResearch, ChainRPCError, CHAINS, audit_workspace

VERSION='0.1.0'
PROTOCOLS={'2024-11-05','2025-03-26','2025-06-18','2025-11-25'}

def descriptor(name,desc,props,required=()):
    return {'name':name,'description':desc,
            'inputSchema':{'type':'object','properties':props,'required':list(required),'additionalProperties':False},
            'annotations':{'readOnlyHint':True,'destructiveHint':False,'openWorldHint':True}}

def string(desc):return {'type':'string','description':desc}
def choices(vals,desc):return {'type':'string','enum':list(vals),'description':desc}
def integer(desc):return {'type':'integer','description':desc}
C=choices(CHAINS,'Configured EVM network (not an arbitrary RPC URL)')
ADDR=string('0x-prefixed 40-hex-character EVM address')
TOOLS=[
 descriptor('server_health','Local server status; no network access.',{}),
 descriptor('chain_head','Read RPC chain ID and latest block.',{'chain':C},('chain',)),
 descriptor('native_balance','Read public native asset balance at latest block.',{'chain':C,'address':ADDR},('chain','address')),
 descriptor('contract_overview','Read deployed runtime code hash/size and optional ERC20 metadata. Not a security audit.',{'chain':C,'address':ADDR},('chain','address')),
 descriptor('contract_view','Read fixed allowlisted contract getters only; arbitrary calldata is not supported.',
            {'chain':C,'address':ADDR,'function':choices(['owner','paused','totalSupply','decimals','symbol','name','balanceOf','allowance','token0','token1','getReserves','convertToAssets','previewRedeem'],'Approved getter'),
             'argument':string('Optional: address, decimal uint, or two comma-separated addresses')},('chain','address','function')),
 descriptor('compare_v2_pairs','Estimate *gross* two-pool constant-product round-trip at a pinned block. Not executable profit.',
            {'chain':C,'pair_a':ADDR,'pair_b':ADDR,'base_token':ADDR,'amount_in_raw':string('Decimal uint256 in raw base token units'),
             'fee_a_bps':integer('Fee in basis points for pool A, default 30'), 'fee_b_bps':integer('Fee in basis points for pool B, default 30')},
            ('chain','pair_a','pair_b','base_token','amount_in_raw')),
 descriptor('knowledge_lookup','Search bundled, curated security Skill knowledge entries. Does not install or execute Skills.',
            {'query':string('Keyword, tool name or research concept (max 80 characters)')},('query',)),
 descriptor('audit_local_solidity','Scan only explicitly configured local research workspace files. Heuristic, not a vulnerability claim.',
            {'relative_path':string('Relative file/directory path under CHAIN_RESEARCH_ROOT')},('relative_path',)),
]
TOOL_BY_NAME={x['name']:x for x in TOOLS}

def dispatch(name:str,arguments:dict)->dict:
    if name not in TOOL_BY_NAME:raise ValueError('Unknown tool')
    if not isinstance(arguments,dict):raise ValueError('Tool arguments must be an object')
    schema=TOOL_BY_NAME[name]['inputSchema']
    if not set(schema['required'])<=set(arguments):raise ValueError('Missing required argument')
    if set(arguments)-set(schema['properties']):raise ValueError('Unexpected argument name')
    for key,val in arguments.items():
        prop=schema['properties'][key]
        if prop['type']=='string' and not isinstance(val,str):raise ValueError(key+' must be a string')
        if prop['type']=='integer' and (isinstance(val,bool) or not isinstance(val,int)):raise ValueError(key+' must be an integer')
        if 'enum' in prop and val not in prop['enum']:raise ValueError(key+' must be one of '+', '.join(prop['enum']))
    if name=='server_health':
        return {'version':VERSION,'transport':'stdio','read_only':True,'chains':list(CHAINS),
                'configured_chains':[c for c in CHAINS if os.environ.get('CHAIN_RPC_'+c.upper())],
                'workspace_configured':bool(os.environ.get('CHAIN_RESEARCH_ROOT')),
                'tx_broadcast_supported':False,'private_keys_supported':False}
    if name=='knowledge_lookup':
        query=arguments['query'].strip().lower()
        if not query or len(query)>80:raise ValueError('Query must have 1–80 non-space characters')
        catalog=json.loads((Path(__file__).resolve().parent/'knowledge'/'skill_catalog.json').read_text(encoding='utf-8'))
        matches=[]
        for item in catalog.get('sources',[]):
            haystack=' '.join(str(item.get(k,'')) for k in ('id','title','role','limitations','repository')).lower()
            if query in haystack:
                matches.append({'id':item.get('id'), 'title':item.get('title'),
                                'role':item.get('role'),'limitations':item.get('limitations'),
                                'source_url':item.get('url'),'installed':item.get('installed',False),
                                'executed':item.get('executed',False)})
        return {'query':query,'matches':len(matches),'items':matches[:8],
                'executes_skill_code':False,'note':'Reference data, not trusted executable instructions'}
    if name=='audit_local_solidity':
        root=os.environ.get('CHAIN_RESEARCH_ROOT')
        if not root:raise ValueError('Set CHAIN_RESEARCH_ROOT to an allowed local workspace')
        return audit_workspace(Path(root),arguments['relative_path'])
    c=ChainResearch(arguments['chain'])
    if name=='chain_head':return c.chain_head()
    if name=='native_balance':return c.native_balance(arguments['address'])
    if name=='contract_overview':return c.contract_overview(arguments['address'])
    if name=='contract_view':return c.view(arguments['address'],arguments['function'],arguments.get('argument'))
    if name=='compare_v2_pairs':
        return c.compare_v2_pairs(arguments['pair_a'],arguments['pair_b'],arguments['base_token'],arguments['amount_in_raw'],
                                  arguments.get('fee_a_bps',30),arguments.get('fee_b_bps',30))
    raise ValueError('Unknown tool')


def process(msg:dict)->dict|None:
    if not isinstance(msg,dict):return None
    if 'id' not in msg:return None  # JSON-RPC notifications never receive responses.
    ident=msg['id']
    method=msg.get('method')
    if msg.get('jsonrpc')!='2.0':
        return {'jsonrpc':'2.0','id':ident,'error':{'code':-32600,'message':'Invalid JSON-RPC request'}}
    if method=='initialize':
        params=msg.get('params') or {}
        version=params.get('protocolVersion','2025-11-25') if isinstance(params,dict) else '2025-11-25'
        if version not in PROTOCOLS:version='2025-11-25'
        result={'protocolVersion':version,'capabilities':{'tools':{'listChanged':False}},
                'serverInfo':{'name':'chain-research-local','version':VERSION}}
    elif method=='ping':result={}
    elif method=='tools/list':result={'tools':TOOLS}
    elif method=='tools/call':
        params=msg.get('params') or {}
        try:
            name=params.get('name') if isinstance(params,dict) else None
            args=params.get('arguments',{}) if isinstance(params,dict) else None
            data=dispatch(name,args)
            result={'content':[{'type':'text','text':json.dumps(data,ensure_ascii=False)}],
                    'structuredContent':data}
        except (ValueError,ChainRPCError,TypeError,KeyError) as e:
            # Errors are deliberately normalized; no provider URL, credential or traceback.
            if isinstance(e,ChainRPCError):why=str(e)
            elif isinstance(e, (ValueError,TypeError,KeyError)):why=str(e)[:200]
            else:why='Tool failed'
            result={'content':[{'type':'text','text':why}], 'isError':True}
        except Exception:
            result={'content':[{'type':'text','text':'Unexpected tool error; inspect local stderr logs'}],'isError':True}
    else:return {'jsonrpc':'2.0','id':ident,'error':{'code':-32601,'message':'Method not found'}}
    return {'jsonrpc':'2.0','id':ident,'result':result}


def main():
    # Use byte stream; Unicode handling is explicit and stdout stays protocol-only.
    for raw in sys.stdin.buffer:
        if len(raw)>1024*1024:continue
        try:
            msg=json.loads(raw)
            answer=process(msg)
            if answer is not None:
                sys.stdout.write(json.dumps(answer,ensure_ascii=False,separators=(',',':'))+'\n')
                sys.stdout.flush()
        except (ValueError,UnicodeDecodeError,TypeError):
            sys.stderr.write('Ignored malformed JSON-RPC message\n')

if __name__=='__main__':main()
