#!/usr/bin/env python3
"""Local, read-only security triage of Solidity files and third-party scan reports.

This deliberately does NOT connect to RPC, sign transactions, discover live targets,
run exploits or execute code copied from untrusted projects.
"""
from __future__ import annotations
import argparse
import hashlib
import json
import re
from pathlib import Path
from typing import Any

PATTERNS = [
    ("supply-control", "Governance", "Can mint or otherwise change supply", re.compile(r"\b(?:mint|_mint|setSupply|rebase)\s*\(", re.I)),
    ("trading-restrictions", "Governance", "Transfer restriction or blacklist mechanism", re.compile(r"\b(?:blacklist|setBlacklist|isBlacklisted|tradingEnabled|setTradingEnabled)\b", re.I)),
    ("modifiable-fees", "Governance", "Potentially adjustable transaction fee", re.compile(r"\b(?:setTax|setFee|taxRate|buyFee|sellFee)\b", re.I)),
    ("upgrade-control", "Governance", "Implementation or upgrade behavior", re.compile(r"\b(?:upgradeTo|upgradeToAndCall|setImplementation)\b", re.I)),
    ("delegatecall", "Execution", "Low-level delegatecall; manually review trust boundary", re.compile(r"\bdelegatecall\s*\(", re.I)),
    ("origin-auth", "Authorization", "tx.origin use requires context-specific review", re.compile(r"\btx\.origin\b")),
    ("spot-price-dependence", "Economic", "Spot-reserve reliance in price calculations needs context review", re.compile(r"\b(?:getReserves|slot0|consult\s*\()\b", re.I)),
    ("reward-accounting", "Economic", "Reward arithmetic should be checked with invariants", re.compile(r"\b(?:rewardPerToken|accRewardPerShare|pendingReward)\b", re.I)),
]
MAX_FILE_BYTES=2_000_000
MAX_FILES=100

def findings_from_source(path: Path) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    data = path.read_bytes()
    if len(data) > MAX_FILE_BYTES:
        raise ValueError(f"File exceeds {MAX_FILE_BYTES} bytes: {path}")
    source=data.decode("utf-8", errors="replace")
    identity={"path":str(path),"sha256":hashlib.sha256(data).hexdigest(),"line_count":len(source.splitlines())}
    flags=[]
    # Text-only indicators; no source compilation and no claim of exploitability.
    for i,line in enumerate(source.splitlines(),1):
        clean=re.sub(r"//.*$", "", line)
        for code,category,reason,pattern in PATTERNS:
            if pattern.search(clean):
                flags.append({"id":code,"kind":"source-indicator","category":category,"file":str(path),
                              "line":i,"excerpt":clean.strip()[:180],"reason":reason,
                              "assessment":"requires manual review; not a proven vulnerability"})
    # Deduplicate same rule+file+line
    flags=list({(x['id'],x['file'],x['line']):x for x in flags}.values())
    return identity, flags

def ingest_slither(path:Path)->list[dict[str,Any]]:
    raw=json.loads(path.read_text(encoding='utf-8'))
    detectors=raw.get('results',{}).get('detectors',[]) if isinstance(raw,dict) else []
    result=[]
    for d in detectors:
        if not isinstance(d,dict): continue
        locs=[]
        for e in d.get('elements',[]):
            loc=e.get('source_mapping',{}) if isinstance(e,dict) else {}
            if loc: locs.append({'filename':loc.get('filename_relative') or loc.get('filename_absolute'),
                                 'lines':loc.get('lines',[])[:8]})
        result.append({'id':d.get('check','unknown'), 'kind':'slither-finding',
                       'impact':d.get('impact','Unknown'),'confidence':d.get('confidence','Unknown'),
                       'message':str(d.get('description',''))[:2000], 'locations':locs[:10],
                       'assessment':'tool finding; independently validate before claiming a vulnerability'})
    return result

def ingest_sarif(path:Path)->list[dict[str,Any]]:
    raw=json.loads(path.read_text(encoding='utf-8'))
    result=[]
    for run in raw.get('runs',[]) if isinstance(raw,dict) else []:
        toolname=run.get('tool',{}).get('driver',{}).get('name','SARIF')
        for x in run.get('results',[]):
            if not isinstance(x,dict):continue
            locs=[]
            for item in x.get('locations',[]):
                p=item.get('physicalLocation',{})
                locs.append({'filename':p.get('artifactLocation',{}).get('uri'),
                             'line':p.get('region',{}).get('startLine')})
            result.append({'id':x.get('ruleId','unknown'),'kind':f'{toolname}-finding',
                           'level':x.get('level','warning'),'message':str(x.get('message',{}).get('text',''))[:2000],
                           'locations':locs[:10],
                           'assessment':'tool finding; independently validate before claiming a vulnerability'})
    return result

def run_audit(root:Path,slither:Path|None=None,sarif:Path|None=None)->dict[str,Any]:
    if not root.exists():raise FileNotFoundError(root)
    if root.is_file():
        files=[root] if root.suffix.lower()=='.sol' else []
    else:
        files=sorted(p for p in root.rglob('*.sol') if p.is_file() and len(p.relative_to(root).parts)<=8)
    files=files[:MAX_FILES]
    sources,flags=[],[]
    for f in files:
        meta,fs=findings_from_source(f);sources.append(meta);flags.extend(fs)
    tool_findings=[]
    if slither:tool_findings.extend(ingest_slither(slither))
    if sarif:tool_findings.extend(ingest_sarif(sarif))
    return {'schema_version':'0.2','mode':'offline-read-only','target':str(root),
            'scope':'local input files; no real-chain target or exploitation',
            'source_files':sources,'source_indicators':flags,'third_party_findings':tool_findings,
            'summary':{'files':len(sources),'indicators':len(flags),'tool_findings':len(tool_findings)},
            'limitations':['source indicators are string matches; false positives and negatives expected',
                           'results do not prove malicious intent or exploitability',
                           'no compilation, symbolic execution, RPC calls, fork tests or transactions performed']}

def main()->None:
    p=argparse.ArgumentParser(description='Offline Solidity triage and external scanner report normalization')
    p.add_argument('path',nargs='?',default='examples',help='Local Solidity file or directory')
    p.add_argument('--slither-json',type=Path,help='Locally produced Slither JSON result')
    p.add_argument('--sarif',type=Path,help='Locally produced Aderyn or other SARIF result')
    p.add_argument('--output',type=Path,default=Path('outputs/report.json'))
    a=p.parse_args()
    report=run_audit(Path(a.path),a.slither_json,a.sarif)
    a.output.parent.mkdir(parents=True,exist_ok=True)
    a.output.write_text(json.dumps(report,indent=2,ensure_ascii=False),encoding='utf-8')
    print(f"Mode: {report['mode']} | files: {report['summary']['files']} | indicators: {report['summary']['indicators']} | tool findings: {report['summary']['tool_findings']}")
    print(f"Report: {a.output}")
    for x in report['source_indicators'][:20]:
        print(f"  [{x['category']}] {Path(x['file']).name}:{x['line']} {x['id']} — review, not a vulnerability claim")
if __name__=='__main__':main()
