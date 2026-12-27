"""Bounded EVM read-only research primitives. No signing, transactions or remote code execution."""
from __future__ import annotations

import hashlib
import ipaddress
import json
import os
from decimal import Decimal
import re
from pathlib import Path
from typing import Any, Callable
from urllib.error import URLError, HTTPError
from urllib.parse import urlsplit
from urllib.request import Request, urlopen

from audit_lab import run_audit

CHAINS = {"bsc": 56, "base": 8453, "ethereum": 1, "arbitrum": 42161, "optimism": 10, "polygon": 137}
ADDR_RE = re.compile(r"^0x[0-9a-fA-F]{40}$")
HEX_RE = re.compile(r"^0x[0-9a-fA-F]*$")
MAX_RESPONSE = 2 * 1024 * 1024
READ_ONLY_RPC_METHODS = {"eth_chainId", "eth_blockNumber", "eth_getBalance", "eth_getCode", "eth_call"}

# Exact selectors, types and argument rules; arbitrary calldata is intentionally not accepted.
VIEW_FUNCTIONS = {
    "owner": ("8da5cb5b", None, "address"),
    "paused": ("5c975abb", None, "bool"),
    "totalSupply": ("18160ddd", None, "uint"),
    "decimals": ("313ce567", None, "uint"),
    "symbol": ("95d89b41", None, "string"),
    "name": ("06fdde03", None, "string"),
    "balanceOf": ("70a08231", "address", "uint"),
    "allowance": ("dd62ed3e", "address,address", "uint"),
    "token0": ("0dfe1681", None, "address"),
    "token1": ("d21220a7", None, "address"),
    "getReserves": ("0902f1ac", None, "reserves"),
    "convertToAssets": ("07a2d13a", "uint", "uint"),
    "previewRedeem": ("4cdad506", "uint", "uint"),
}

class ChainRPCError(Exception):
    """RPC transport or chain consistency failed; safe to report without secrets."""


def validate_address(addr: str) -> str:
    if not isinstance(addr, str) or not ADDR_RE.fullmatch(addr):
        raise ValueError("Expected a 20-byte EVM address (0x + 40 hex characters)")
    return addr.lower()


def validate_uint(value: str | int) -> int:
    if isinstance(value, bool) or not isinstance(value, (int, str)) or not re.fullmatch(r"[0-9]+", str(value)):
        raise ValueError("Expected a non-negative decimal integer")
    n = int(value)
    if n >= (1 << 256):
        raise ValueError("Integer exceeds uint256")
    return n


def get_rpc_url(chain: str, env: dict[str, str] | None = None) -> str:
    if chain not in CHAINS:
        raise ValueError("Unsupported chain; expected: " + ", ".join(CHAINS))
    env = os.environ if env is None else env
    url = env.get(f"CHAIN_RPC_{chain.upper()}", "").strip()
    if not url:
        raise ChainRPCError(f"RPC is not configured for {chain}. Set CHAIN_RPC_{chain.upper()}.")
    parts = urlsplit(url)
    if parts.username or parts.password or parts.fragment or not parts.hostname:
        raise ValueError("RPC URL must have a host and may not contain userinfo or fragments")
    if parts.scheme != "https":
        hostname = parts.hostname
        try:
            is_loopback = ipaddress.ip_address(hostname).is_loopback
        except ValueError:
            is_loopback = hostname == "localhost"
        if not (parts.scheme == "http" and is_loopback and env.get("CHAIN_RESEARCH_ALLOW_LOCAL_RPC") == "1"):
            raise ValueError("RPC URL must use HTTPS (or explicitly enabled loopback HTTP)")
    return url


def decode_hex(result: str, *, max_bytes: int = MAX_RESPONSE) -> bytes:
    if not isinstance(result, str) or not HEX_RE.fullmatch(result) or len(result) % 2:
        raise ValueError("Malformed hex RPC result")
    if (len(result) - 2) // 2 > max_bytes:
        raise ValueError("RPC result too large")
    return bytes.fromhex(result[2:])


def abi_string(s: str) -> str:
    """ABI dynamic string encoder, used by test fixtures and local decoding checks."""
    bs = s.encode('utf-8')
    bs = bs + b'\0' * ((-len(bs)) % 32)
    return '0x' + ((32).to_bytes(32,'big') + len(s.encode('utf-8')).to_bytes(32,'big') + bs).hex()


def decode_abi(data: str, typ: str) -> Any:
    b = decode_hex(data, max_bytes=8192)
    if len(b) < 32: raise ValueError("ABI response is shorter than one word")
    word = int.from_bytes(b[:32], "big")
    if typ == "uint": return str(word)
    if typ == "bool":
        if word not in (0,1): raise ValueError("Noncanonical ABI bool")
        return bool(word)
    if typ == "address":
        if word >> 160: raise ValueError("Noncanonical ABI address")
        return "0x" + b[12:32].hex()
    if typ == "reserves":
        if len(b) < 96: raise ValueError("getReserves response too short")
        return {"reserve0":str(word),"reserve1":str(int.from_bytes(b[32:64],"big")),"block_timestamp_last":int.from_bytes(b[64:96],"big")}
    if typ == "string":
        # ERC20 symbols may return bytes32 rather than ABI dynamic strings.
        if len(b) == 32:
            return b.rstrip(b'\0').decode('utf-8',errors='replace')[:128]
        offset = word
        if offset != 32 or len(b) < 64: raise ValueError("Invalid ABI dynamic string offset")
        size = int.from_bytes(b[32:64],"big")
        if size > 256 or 64 + size > len(b): raise ValueError("ABI dynamic string exceeds 256 bytes or is truncated")
        return b[64:64 + size].decode('utf-8',errors='replace')
    raise ValueError("Unknown ABI return type")


def encode_arguments(kind: str | None, supplied: str | None) -> str:
    if kind is None:
        if supplied not in (None, ""): raise ValueError("This view function accepts no arguments")
        return ""
    if kind == 'address':
        return validate_address(supplied)[2:].rjust(64, '0')
    if kind == 'address,address':
        if not isinstance(supplied,str): raise ValueError("Expected two comma-separated addresses")
        items=[s.strip() for s in supplied.split(',')]
        if len(items)!=2: raise ValueError("Expected two comma-separated addresses")
        return ''.join(validate_address(x)[2:].rjust(64,'0') for x in items)
    if kind == 'uint':return validate_uint(supplied).to_bytes(32,'big').hex()
    raise ValueError('Unsupported arguments')


class JsonRpcTransport:
    def __init__(self, chain: str, env: dict[str,str] | None = None):
        self.chain = chain
        self.env = env if env is not None else os.environ
        self.url = get_rpc_url(chain, self.env)
        self.verified_chain = False
        self.seq = 0

    def _send(self, method: str, params: list) -> Any:
        self.seq += 1
        payload = json.dumps({'jsonrpc':'2.0','id':self.seq,'method':method,'params':params}).encode('utf-8')
        req = Request(self.url, data=payload, headers={'Content-Type':'application/json','User-Agent':'ChainResearchMCP/0.1'}, method='POST')
        try:
            with urlopen(req,timeout=10) as res:
                data = res.read(MAX_RESPONSE+1)
        except (HTTPError,URLError,TimeoutError,OSError) as exc:
            # Do not print provider error descriptions, which might include URL/token.
            raise ChainRPCError('RPC request failed; verify network, endpoint and rate limits') from None
        if len(data)>MAX_RESPONSE:raise ChainRPCError('RPC response exceeds size limit')
        try: obj=json.loads(data)
        except (ValueError, UnicodeDecodeError):raise ChainRPCError('RPC returned invalid JSON') from None
        if not isinstance(obj,dict) or obj.get('id')!=self.seq or obj.get('jsonrpc')!='2.0':
            raise ChainRPCError('Invalid RPC envelope')
        if 'error' in obj:raise ChainRPCError('RPC provider rejected request')
        if 'result' not in obj:raise ChainRPCError('Missing RPC result')
        return obj['result']

    def __call__(self, method: str, params: list) -> Any:
        if method not in READ_ONLY_RPC_METHODS:
            raise ValueError("RPC method not allowed in read-only mode")
        if not self.verified_chain:
            response=self._send('eth_chainId',[])
            try: actual=int(response,16)
            except (TypeError,ValueError): raise ChainRPCError('RPC eth_chainId was invalid') from None
            if actual != CHAINS[self.chain]:
                raise ChainRPCError('RPC chain ID differs from selected chain')
            self.verified_chain=True
        return self._send(method,params)


class ChainResearch:
    def __init__(self, chain: str, transport: Callable | None = None):
        if chain not in CHAINS:raise ValueError('Unsupported chain')
        self.chain=chain
        self.rpc=transport if transport is not None else JsonRpcTransport(chain)

    def chain_head(self) -> dict:
        chain_id = int(self.rpc('eth_chainId',[]),16)
        block = int(self.rpc('eth_blockNumber',[]),16)
        return {'chain':self.chain,'chain_id':chain_id,'expected_chain_id':CHAINS[self.chain],
                'matches_configured_chain':chain_id==CHAINS[self.chain],'latest_block':block,'read_only':True}

    def native_balance(self, address:str) -> dict:
        address=validate_address(address)
        wei=int(self.rpc('eth_getBalance',[address,'latest']),16)
        return {'chain':self.chain,'address':address,'balance_wei':str(wei),'balance_native':format(Decimal(wei)/Decimal(10**18),'f'),
                'note':'Balance is a snapshot, not wallet access','read_only':True}

    def view(self,address:str,function:str,argument:str|None=None,block:str='latest') -> dict:
        address=validate_address(address)
        if function not in VIEW_FUNCTIONS:raise ValueError('View not in approved read-only ABI list')
        if block!='latest' and not re.fullmatch(r'0x[0-9a-f]+',block):raise ValueError('Invalid block tag')
        selector,kind,output=VIEW_FUNCTIONS[function]
        calldata='0x'+selector+encode_arguments(kind,argument)
        result=self.rpc('eth_call',[{'to':address,'data':calldata},block])
        return {'chain':self.chain,'address':address,'function':function,'block':block,
                'value':decode_abi(result,output),'read_only':True}

    def contract_overview(self,address:str) -> dict:
        address=validate_address(address)
        code = decode_hex(self.rpc('eth_getCode',[address,'latest']))
        meta,errors={},{}
        if code:
            for fn in ('name','symbol','decimals','totalSupply','owner','paused'):
                try: meta[fn] = self.view(address,fn)['value']
                except (ValueError,ChainRPCError):errors[fn]='not supported or RPC call failed'
        return {'chain':self.chain,'address':address,'is_contract':bool(code),
                'runtime_code_bytes':len(code),'runtime_code_sha256':hashlib.sha256(code).hexdigest() if code else None,
                'metadata':meta,'unavailable_fields':errors,
                'limitations':['This is not a security audit and does not establish maliciousness or exploitability.',
                               'Proxy implementation, historical state, actual access controls, and full ABI are not resolved.'],
                'read_only':True}

    def _pool(self, pair:str, block:str) ->dict:
        token0=self.view(pair,'token0',block=block)['value']
        token1=self.view(pair,'token1',block=block)['value']
        reserves=self.view(pair,'getReserves',block=block)['value']
        if token0==token1:raise ValueError('Invalid pool: identical token addresses')
        return {'pair':pair,'token0':token0,'token1':token1,'reserve0':int(reserves['reserve0']),
                'reserve1':int(reserves['reserve1'])}

    @staticmethod
    def _swap(pool:dict,token_in:str,amount_in:int,fee_bps:int)->tuple[str,int]:
        if not 0<=fee_bps<10000:raise ValueError('Fee must be in [0,10000) bps')
        if token_in==pool['token0']:
            out_token=pool['token1'];ri,ro=pool['reserve0'],pool['reserve1']
        elif token_in==pool['token1']:
            out_token=pool['token0'];ri,ro=pool['reserve1'],pool['reserve0']
        else:raise ValueError('Input token does not match pool')
        if min(ri,ro)<=0:raise ValueError('Pool has zero reserves')
        effective=amount_in*(10000-fee_bps)
        amount_out=(effective*ro)//(ri*10000+effective)
        return out_token,amount_out

    def compare_v2_pairs(self,pair_a:str,pair_b:str,base_token:str,amount_in_raw:str,
                         fee_a_bps:int=30,fee_b_bps:int=30)->dict:
        pair_a=validate_address(pair_a);pair_b=validate_address(pair_b);base_token=validate_address(base_token)
        if pair_a==pair_b:raise ValueError('Select two different pairs')
        amount=validate_uint(amount_in_raw)
        if amount<=0:raise ValueError('amount_in_raw must be positive')
        if not isinstance(fee_a_bps,int) or not isinstance(fee_b_bps,int):raise ValueError('Fee must be an integer')
        if not 0<=fee_a_bps<10000 or not 0<=fee_b_bps<10000:raise ValueError('Fee out of range')
        block_number=int(self.rpc('eth_blockNumber',[]),16)
        block=hex(block_number)
        pa,pb=self._pool(pair_a,block),self._pool(pair_b,block)
        if {pa['token0'],pa['token1']}!={pb['token0'],pb['token1']}:
            raise ValueError('Pools do not have exactly the same token addresses')
        results=[]
        for first,second,f1,f2 in ((pa,pb,fee_a_bps,fee_b_bps),(pb,pa,fee_b_bps,fee_a_bps)):
            mid_token,mid=self._swap(first,base_token,amount,f1)
            out_token,final=self._swap(second,mid_token,mid,f2)
            if out_token!=base_token: raise ValueError('Unexpected token route')
            results.append({'first_pair':first['pair'],'second_pair':second['pair'],
                            'intermediate_token':mid_token,'intermediate_amount_raw':str(mid),
                            'final_amount_raw':str(final),'gross_profit_raw':str(final-amount)})
        best=max(results,key=lambda x:int(x['gross_profit_raw']))
        return {'chain':self.chain,'block_number':block_number,'gross_profit_token':base_token,
                'input_amount_raw':str(amount),'gross_profit_raw':best['gross_profit_raw'],
                'best_route':best,'routes':results,
                'limitations':['Not executable: mathematical constant-product estimate, not a router quote or atomic simulation.',
                               'Fee inputs are assumptions; excludes gas, transfer taxes, MEV, slippage, protocol-specific logic and pending state.',
                               'Only valid for ordinary Uniswap V2-style pairs with matching token contracts.'],
                'read_only':True}


def audit_workspace(base:Path, relative_path:str)->dict:
    base=Path(base).resolve()
    if not base.is_dir():raise ValueError('CHAIN_RESEARCH_ROOT must be an existing directory')
    if not isinstance(relative_path,str) or not relative_path.strip() or Path(relative_path).is_absolute():
        raise ValueError('Path must be relative to CHAIN_RESEARCH_ROOT')
    candidate=(base/relative_path).resolve()
    if not candidate.is_relative_to(base): raise ValueError('Path escapes allowed workspace')
    if not candidate.exists(): raise ValueError('Path not found inside allowed workspace')
    if candidate.is_dir():
        for child in candidate.rglob('*.sol'):
            if not child.resolve().is_relative_to(base):
                raise ValueError('Solidity symlink escapes allowed workspace')
    result=run_audit(candidate)
    result['workspace_root']=str(base)
    return result
