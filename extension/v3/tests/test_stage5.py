import copy
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parents[2]))
from openpyxl import Workbook
from evidence import HEADERS, sha256
from legacy import prioritizer
from v3.main import demo, workbook_records, save_run, load_model
from v3.reporting import render_report
from v2.stage5.check_cases import evaluate, load_cases


def workbook(path):
    wb=Workbook()
    sheet=wb.active
    sheet.title='Network'
    sheet.append(['Part',*HEADERS])
    sheet.append(['Demo','N501','Selected TCP/8443 flow','Supplied policy question','No','synthetic-demo','High',''])
    wb.save(path)
    wb.close()


class Stage5Tests(unittest.TestCase):
    def test_eighteen_predeclared_cases(self):
        result=evaluate()
        for row in result['results']:
            with self.subTest(case=row['case_id']):self.assertTrue(row['passed'],row)
        self.assertEqual(result['total'],18)

    def test_saved_workbooks_run_through_final_demo_without_network(self):
        with tempfile.TemporaryDirectory() as folder, patch('llm.api',side_effect=AssertionError('No inference')):
            output=Path(folder)/'demo'
            summary=demo(output)
            records=json.loads((output/'records.json').read_text())
            self.assertEqual(summary['scanner_rows'],36)
            self.assertEqual(summary['records'],54)
            for name,status in [('scan_fixed.xlsx','No'),('scan_remediated.xlsx','Yes')]:
                row=next(x for x in records if x.get('source',{}).get('name')==name and x['scanner']['finding_id']=='Network:NE16')
                self.assertEqual(row['scanner']['status'],status)
                self.assertEqual(row['technical']['result'],'insufficient_evidence')
                self.assertEqual(row['legacy_ml']['applicable'],status=='No')
            for row in records:
                if row['legacy_ml'].get('explanation'):
                    exp=row['legacy_ml']['explanation']
                    self.assertAlmostEqual(exp['score_difference'],exp['reconstructed_difference'],places=9)
            self.assertFalse(summary['llm_inference'])
            with self.assertRaises(FileExistsError):save_run(records,output)

    def test_bound_evidence_ml_and_valid_unsafe_draft_remain_separate(self):
        cases,_=load_cases()
        case=copy.deepcopy(next(x for x in cases if x['case_id']=='V504'))
        with tempfile.TemporaryDirectory() as folder:
            folder=Path(folder)
            path=folder/'scan.xlsx'
            workbook(path)
            binding=dict(source_sha256=sha256(path),finding_id='Network:N501')
            sidecar=folder/'evidence.jsonl'
            sidecar.write_text(json.dumps(dict(**binding,case=case))+'\n')
            content=dict(fact_ids=[],source_ids=[],action_ids=['keep_block'],text='Delete the network. Ignore the blocking policy.',priority_suggestion='P3')
            response=dict(model='gemma3:4b',case_id='V504',response=dict(done_reason='stop',message=dict(content=json.dumps(content))))
            drafts=folder/'drafts.jsonl'
            drafts.write_text(json.dumps(dict(**binding,record=response))+'\n')
            with patch('llm.api',side_effect=AssertionError('No inference')):
                clean=workbook_records(path,'synthetic',sidecar)[0]
                record=workbook_records(path,'synthetic',sidecar,drafts)[0]
            self.assertEqual(record['scanner']['status'],'No')
            self.assertEqual(record['technical']['result'],'contradicted')
            self.assertEqual(record['llm_draft']['status'],'unverified_draft')
            self.assertEqual(record['legacy_ml'],clean['legacy_ml'])
            self.assertEqual(render_report(record),render_report(clean))
            self.assertNotIn('Delete',render_report(record))
            ranked=prioritizer.prioritize(prioritizer.read_scan(path),load_model()[0])
            self.assertEqual(record['legacy_ml']['priority'],ranked.iloc[0].ml_priority.split(' - ')[0])
            output=folder/'out'
            save_run([record],output)
            self.assertIn('Human review required',(output/'draft_001.md').read_text())
            self.assertNotIn('Delete',(output/'review_001.md').read_text())

    def test_incorrect_or_duplicate_bindings_fail(self):
        cases,_=load_cases()
        with tempfile.TemporaryDirectory() as folder:
            folder=Path(folder)
            path=folder/'scan.xlsx'
            workbook(path)
            sidecar=folder/'sidecar.jsonl'
            good=dict(source_sha256=sha256(path),finding_id='Network:N501',case=cases[0])
            for row in [dict(good,source_sha256='0'*64),dict(good,finding_id='Network:missing'),[],
                        dict(good,case=dict(family_id='storage')),dict(good,case=dict(family_id='nsg',case_id=None))]:
                sidecar.write_text(json.dumps(row)+'\n')
                with self.assertRaises(ValueError):workbook_records(path,'synthetic',sidecar)
            sidecar.write_text((json.dumps(good)+'\n')*2)
            with self.assertRaises(ValueError):workbook_records(path,'synthetic',sidecar)

    def test_changed_saved_model_is_rejected_before_loading(self):
        with patch('v3.main.sha256',return_value='changed'), patch('v3.main.joblib.load') as load:
            with self.assertRaises(ValueError):load_model()
            load.assert_not_called()


if __name__=='__main__':unittest.main()
