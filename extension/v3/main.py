import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import sys

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import joblib

from evidence import ROOT, inspect_scan, sha256, write_json
from explain import explain_prediction
from legacy import prioritizer
from v3.reporting import build_report, render_draft, render_report
from v2.stage5.check_cases import load_cases

HERE=Path(__file__).resolve().parent
LABELS={0:'P3',1:'P2',2:'P1'}
FAMILIES={'Network':'nsg','Storage':'storage','Logging':'logging'}


def load_model():
    path=ROOT/'ml/model.joblib'
    expected=json.loads((ROOT/'extension/data/protected_files.json').read_text())['files']['ml/model.joblib']['sha256']
    digest=sha256(path)
    if digest!=expected:
        raise ValueError('Saved model changed')
    return joblib.load(path),digest


def bound_records(path,digest,identities,field):
    records={}
    if path is None:
        return records
    for line in Path(path).read_text().splitlines():
        row=json.loads(line)
        key=row.get('finding_id') if isinstance(row,dict) else None
        if (not isinstance(row,dict) or not isinstance(key,str) or row.get('source_sha256')!=digest
                or key not in identities or key in records or field not in row):
            raise ValueError('Invalid or duplicate workbook binding')
        records[key]=row[field]
    return records


def workbook_records(path,kind,evidence_path=None,drafts_path=None):
    frame,evidence=inspect_scan(path,kind)
    identities={finding['finding_id'] for finding in evidence['findings']}
    packets=bound_records(evidence_path,evidence['sha256'],identities,'case')
    drafts=bound_records(drafts_path,evidence['sha256'],identities,'record')
    model,model_hash=load_model()
    ranked=prioritizer.prioritize(frame,model)
    predictions={}
    if not ranked.empty:
        features=prioritizer.features(ranked)
        explanations=explain_prediction(model,features)
        for index,(_,row) in enumerate(ranked.iterrows()):
            explanation=explanations[index]
            values=features.iloc[index]
            key=f'{row.service}:{row.id}'
            priority=row.ml_priority.split(' - ')[0]
            if priority!=LABELS[explanation['predicted_class']]:
                raise ValueError('ML explanation differs from prediction')
            predictions[key]=dict(priority=priority,applicable=True,model_sha256=model_hash,
                score=float(row.ml_score),features=values.to_dict(),explanation=explanation)
    records=[]
    for finding in evidence['findings']:
        key=finding['finding_id']
        case=packets.get(key)
        if case is None:
            case=dict(case_id=key,family_id=FAMILIES.get(finding['service'],'unsupported'),evidence_kind=kind,
                evidence_refs=[evidence['sha256']+':'+key],configuration=None,
                observation='Saved workbook observation; configuration unavailable.')
        elif (not isinstance(case,dict) or not isinstance(case.get('case_id'),str) or not case['case_id']
              or case.get('family_id')!=FAMILIES.get(finding['service'])):
            raise ValueError('Evidence control does not match workbook service')
        legacy=predictions.get(key,dict(priority=None,applicable=False))
        draft=drafts.get(key)
        if isinstance(draft,dict) and 'case_id' in draft and draft['case_id']!=case.get('case_id'):
            raise ValueError('Draft case does not match evidence')
        record=build_report(case,legacy,draft)
        record['scanner']=dict(finding_id=key,status=finding['observed_status'],risk_level=finding['risk_level'])
        record['source']=dict(name=Path(path).name,sha256=evidence['sha256'],kind=kind,
            binding='supplied_sidecar' if key in packets else 'workbook_only')
        records.append(record)
    return records


def save_run(records,output):
    output.mkdir(parents=True,exist_ok=False)
    write_json(output/'records.json',records)
    for i,record in enumerate(records,1):
        scanner=record.get('scanner')
        heading='' if scanner is None else 'Saved scanner status: '+scanner['status']+'\n\n'
        with (output/f'review_{i:03}.md').open('x') as out:
            out.write(heading+render_report(record))
        if record['llm_draft']['status']!='not_requested':
            with (output/f'draft_{i:03}.md').open('x') as out:
                out.write(render_draft(record))
    summary=dict(records=len(records),scanner_rows=sum('scanner' in x for x in records),
        failed_scanner_rows=sum(x.get('scanner',{}).get('status')=='No' for x in records),
        ml_predictions=sum(x['legacy_ml'].get('applicable',False) for x in records),
        technical={key:sum(x['technical']['result']==key for x in records) for key in ['supported','contradicted','insufficient_evidence']},
        llm_inference=False,azure_access=False,automatic_remediation=False)
    write_json(output/'summary.json',summary)
    return summary


def demo(output):
    records=[]
    for name in ['scan_fixed.xlsx','scan_remediated.xlsx']:
        records+=workbook_records(ROOT/'nsg-test'/name,'real_azure')
    cases,_=load_cases()
    for case in cases:
        record=build_report(case,dict(priority=None,applicable=False))
        record['source']=dict(kind='synthetic_verification_packet',case_id=case['case_id'])
        records.append(record)
    return save_run(records,output)


def main():
    parser=argparse.ArgumentParser(description='Review saved workbook evidence')
    parser.add_argument('command',choices=['demo','assess'])
    parser.add_argument('workbook',type=Path,nargs='?')
    parser.add_argument('--kind',choices=['real_azure','reconstructed','synthetic'])
    parser.add_argument('--evidence',type=Path)
    parser.add_argument('--drafts',type=Path)
    parser.add_argument('--output',type=Path)
    args=parser.parse_args()
    output=args.output or HERE/'results'/datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ_demo')
    if args.command=='demo':
        if args.workbook or args.evidence or args.drafts or args.kind:
            parser.error('Use assess for workbook options')
        summary=demo(output)
    else:
        if args.workbook is None or args.kind is None:
            parser.error('Provide a workbook and --kind')
        summary=save_run(workbook_records(args.workbook,args.kind,args.evidence,args.drafts),output)
    print(json.dumps(summary))
    print(output)


if __name__=='__main__':
    try:
        main()
    except (OSError,ValueError) as error:
        raise SystemExit(str(error)) from None
