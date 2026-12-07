import json
from pathlib import Path
import sys
from datetime import datetime, timezone

sys.path.insert(0,str(Path(__file__).resolve().parents[2]))
from evidence import sha256
from public_sources import OMITTED, source_status
from v2.technical import check_case

HERE=Path(__file__).resolve().parent
EXTENSION=HERE.parents[1]


def load_cases():
    frozen=json.loads((HERE/'data/freeze.json').read_text())
    for name,value in frozen['files'].items():
        if name in OMITTED:
            source_status(EXTENSION/name,value)
        elif sha256(EXTENSION/name)!=value:
            raise ValueError('Verification inputs changed')
    cases=[json.loads(line) for line in (HERE/'data/cases.jsonl').read_text().splitlines()]
    refs={row['case_id']:row for row in map(json.loads,(HERE/'data/references.jsonl').read_text().splitlines())}
    if len(cases)!=18 or len(refs)!=18 or {x['case_id'] for x in cases}!=set(refs):
        raise ValueError('Invalid verification set')
    return cases,refs


def evaluate():
    cases,refs=load_cases()
    results=[]
    for case in cases:
        actual=check_case(case)
        expected=refs[case['case_id']]['expected_result']
        results.append(dict(case_id=case['case_id'],expected=expected,actual=actual['result'],
            passed=expected==actual['result'],reasons=actual['reasons']))
    return dict(kind='Pre-specified synthetic verification; not independent human evaluation',
                recorded_utc=datetime.now(timezone.utc).isoformat(),passed=sum(x['passed'] for x in results),total=18,results=results)


if __name__=='__main__':
    result=evaluate()
    with (HERE/'results/new_cases_first_run.json').open('x') as out:json.dump(result,out,indent=2);out.write('\n')
    print(result['passed'],'/',result['total'],'expectations matched')
    raise SystemExit(0 if result['passed']==result['total'] else 1)
