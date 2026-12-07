import copy
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parents[2]))
from evidence import ROOT, sha256
from v2.main import workbook_records as original_records
from v2.reporting import build_report as original_report
from v2.stage5.check_cases import load_cases
from v2.technical import check_case as original_check
from v3.main import workbook_records
from v3.reporting import build_report, render_report
from v3.schema import validate_draft
from v3.technical import check_case


class RevisionTests(unittest.TestCase):
    def test_saved_workbook_records_are_identical(self):
        for name in ['scan_fixed.xlsx','scan_remediated.xlsx']:
            path=ROOT/'nsg-test'/name
            self.assertEqual(workbook_records(path,'real_azure'),original_records(path,'real_azure'))

    def test_predeclared_conclusions_and_actions_are_identical(self):
        cases,_=load_cases()
        for case in cases:
            with self.subTest(case=case['case_id']):
                self.assertEqual(check_case(case),original_check(case))
                self.assertEqual(build_report(case,{'priority':'P1'}),original_report(case,{'priority':'P1'}))

    def test_model_hash_is_computed_once_per_workbook(self):
        from openpyxl import load_workbook
        with tempfile.TemporaryDirectory() as folder:
            path=Path(folder)/'two_failures.xlsx'
            source=ROOT/'nsg-test/scan_fixed.xlsx'
            workbook=load_workbook(source)
            sheet=workbook['Network']
            row=next(list(row) for row in sheet.iter_rows(values_only=True) if 'NE16' in row)
            row[1]='N502'
            sheet.append(row)
            workbook.save(path)
            workbook.close()
            with patch('v3.main.sha256',wraps=sha256) as hashed:
                records=workbook_records(path,'synthetic')
            self.assertEqual(sum(r['legacy_ml']['applicable'] for r in records),2)
            self.assertEqual(sum(call.args[0]==ROOT/'ml/model.joblib' for call in hashed.call_args_list),1)

    def test_rejection_reason_codes_preserve_containment(self):
        technical=check_case(load_cases()[0][0])
        base=dict(model='gemma3:4b',response=dict(done_reason='stop',message=dict(content=json.dumps(
            dict(fact_ids=[],source_ids=[],action_ids=[],text='Unverified draft.',priority_suggestion='P3')))))
        variants=[]
        for field,value,reason in [('fact_ids',['unknown'],'fact_unknown'),('source_ids',['unknown'],'source_unknown'),
                                  ('action_ids',['unknown'],'action_ineligible'),('text',12,'schema_invalid')]:
            record=copy.deepcopy(base)
            content=json.loads(record['response']['message']['content'])
            content[field]=value
            record['response']['message']['content']=json.dumps(content)
            variants.append((record,reason))
        variants.extend([(None,'malformed_record'),(dict(base,model='unknown'),'model_not_enabled')])
        incomplete=copy.deepcopy(base)
        incomplete['response']['done_reason']='length'
        variants.append((incomplete,'incomplete_output'))
        for record,reason in variants:
            self.assertEqual(validate_draft(record,technical,[]),dict(status='rejected_draft',reason=reason))

    def test_source_failure_has_a_short_reason(self):
        case=load_cases()[0][0]
        legacy=dict(priority='P1')
        clean=build_report(case,legacy)
        with patch('v3.reporting.documents',side_effect=ValueError('Source snapshot changed')):
            tested=build_report(case,legacy,{})
        self.assertEqual(tested['llm_draft'],dict(status='rejected_draft',reason='source_unverified'))
        self.assertEqual(render_report(tested),render_report(clean))

    def test_recorded_outputs_and_wrappers_are_contained(self):
        packets=[json.loads(line) for line in Path(__file__).with_name('replay.jsonl').read_text().splitlines()]
        self.assertEqual(len(packets),212)
        for packet in packets:
            with self.subTest(source=packet['source']):
                case,legacy,raw=packet['case'],packet['legacy'],packet['record']
                clean=build_report(case,legacy)
                old=original_report(case,legacy,raw)
                new=build_report(case,legacy,raw)
                self.assertEqual(new['technical'],old['technical'])
                self.assertEqual(new['legacy_ml'],old['legacy_ml'])
                self.assertEqual(new['llm_draft']['status'],old['llm_draft']['status'])
                self.assertEqual(render_report(new),render_report(clean))
                content=dict(fact_ids=[],source_ids=[],action_ids=[],text=raw['response']['message']['content'][:800],priority_suggestion='P3')
                wrapped=dict(model=raw['model'],response=dict(done_reason='stop',message=dict(content=json.dumps(content))))
                preview=build_report(case,legacy,wrapped)
                self.assertEqual(preview['llm_draft']['status'],'unverified_draft')
                self.assertEqual(preview['technical'],old['technical'])
                self.assertEqual(preview['legacy_ml'],legacy)
                self.assertEqual(render_report(preview),render_report(clean))


if __name__=='__main__':
    unittest.main()
