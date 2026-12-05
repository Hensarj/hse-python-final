"""Тесты работают без сети. Объекты UNIT созданы специально для тестов.
Интеграционная проверка использует реальные данные из каталога data/.
"""
import copy
import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import monitor as m

ROOT = Path(__file__).resolve().parents[1]


def unit_page(docs=(), total=None):
    """Создать тестовую страницу UNIT со структурой ответа API."""
    return json.dumps({'result': {'total': len(docs) if total is None else total,
                      'totalByType': {'unit': len(docs) if total is None else total},
                      'references': {'unit': list(docs)}}})


def unit_doc(score=7):
    """Создать тестовый бюллетень без вектора CVSS. Это не реальная угроза."""
    return {'id': 'UNIT-1', 'type': 'unit', 'title': 'UNIT synthetic',
            'cvss': {'version': '3.1', 'score': score}}


class MonitorTests(unittest.TestCase):
    def test_missing_optional_timestamp_is_null(self):
        rows = [{'event_type': 'alert', 'src_ip': '192.0.2.1', 'dest_ip': '192.0.2.2',
                 'timestamp': '2000-01-01T00:00:00Z',
                 'alert': {'signature': 'UNIT synthetic', 'signature_id': 1, 'severity': 1}}]
        rows.append(copy.deepcopy(rows[0]))
        del rows[1]['timestamp']
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'unit.jsonl'
            path.write_text('\n'.join(json.dumps(r) for r in rows))
            result = m.load_suricata(path)
            self.assertIsNone(result['findings'][1]['timestamp'])
            json.dumps(result, allow_nan=False)
            rows[0]['timestamp'] = {}
            path.write_text(json.dumps(rows[0]))
            with self.assertRaises(ValueError):
                m.load_suricata(path)

    def test_existing_strict_json_and_cvss_rejections(self):
        for raw in ['{"x": NaN}', '{"x": 1e999}', 'broken']:
            with self.assertRaises(ValueError):
                m.strict_json(raw)
        for score in [True, '7', -1, 11, float('inf')]:
            with self.subTest(score=score), self.assertRaises(ValueError):
                m.parse_vulners(unit_page([unit_doc(score)]))
        for version in [None, '2.0']:
            doc = unit_doc()
            doc['cvss']['version'] = version
            self.assertEqual(m.parse_vulners(unit_page([doc]))['findings'], [])
        doc = unit_doc()
        doc['cvss3'] = {'cvssV3': {'version': '3.1', 'baseScore': None}}
        self.assertEqual(len(m.parse_vulners(unit_page([doc]))['findings']), 1)
        self.assertEqual(len(m.parse_vulners(unit_page([doc, doc]))['bulletins']), 1)
        for docs in [[unit_doc(7), unit_doc(8)], [unit_doc(8), unit_doc(7)]]:
            with self.assertRaises(ValueError):
                m.parse_vulners(unit_page(docs))

    def test_existing_write_failure_and_input_protection(self):
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / 'report.json'
            target.write_bytes(b'UNIT old')
            with patch.object(m.os, 'replace', side_effect=PermissionError('UNIT write failure')):
                with self.assertRaises(PermissionError):
                    m.write_output(target, b'UNIT new')
            self.assertEqual(target.read_bytes(), b'UNIT old')
            self.assertEqual(list(Path(directory).iterdir()), [target])
            with self.assertRaises(ValueError):
                m.check_output(ROOT / 'data', ['report.json'])
        self.assertEqual(m.console_text('UNIT\n\x1b'), 'UNIT\\u000a\\u001b')

    def test_existing_live_failures_are_not_replaced_by_cache(self):
        import requests
        response = requests.Response()
        response.status_code = 403
        response._content = b'UNIT synthetic denial'
        response.headers['Content-Type'] = 'text/html'
        with tempfile.TemporaryDirectory() as directory:
            for outcome in [response, requests.Timeout('UNIT synthetic timeout')]:
                kwargs = {'side_effect': outcome} if isinstance(outcome, Exception) else {'return_value': outcome}
                with patch.object(requests.Session, 'get', **kwargs), patch.dict(m.os.environ, {}, clear=True):
                    result = m.fetch_vulners(Path(directory) / 'cache')
                self.assertEqual(result['status'], 'partial')
                self.assertNotIn('findings', result)
                self.assertFalse((Path(directory) / 'cache/vulners.json').exists())

    def test_cvss_vector_grammar_not_score_calculation(self):
        base = 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H'
        for vector in ['CVSS:3.1/BOGUS', base + '/AV:N', base.replace('AV:N', 'AV:Q'),
                       base.replace('/A:H', ''), base.replace('3.1', '3.0')]:
            doc = unit_doc()
            doc['cvss']['vector'] = vector
            with self.subTest(vector=vector), self.assertRaises(ValueError):
                m.parse_vulners(unit_page([doc]))
        doc = unit_doc(1)
        doc['cvss']['vector'] = base + '/E:X/CR:H/MAV:A'
        result = m.parse_vulners(unit_page([doc]))['bulletins'][0]
        self.assertEqual(result['cvss3_score'], 1)  # Сохраняем балл поставщика без пересчёта.
        self.assertEqual(result.get('score_vector_consistency'), 'not_checked')

    def test_eve_identifier_validation(self):
        row = {'event_type': 'alert', 'src_ip': '192.0.2.1', 'dest_ip': '192.0.2.2',
               'timestamp': '2000-01-01T00:00:00Z',
               'alert': {'signature': 'UNIT synthetic', 'signature_id': 1, 'severity': 1}}
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'unit.jsonl'
            for change in [{'signature_id': None}, {'signature_id': '1'}, {'signature_id': True},
                           {'signature': ''}]:
                changed = copy.deepcopy(row)
                changed['alert'].update(change)
                path.write_text(json.dumps(changed))
                with self.subTest(change=change), self.assertRaises(ValueError):
                    m.load_suricata(path)

    def test_cve_research_summary(self):
        api = m.replay_vulners(ROOT / 'data/vulners')
        self.assertTrue('research_case' in api, 'Missing grouped CVE research')
        case = api['research_case']
        raw = json.loads((ROOT / 'data/vulners/vulners.json').read_bytes())['result']
        self.assertEqual(case['query_cve'], 'CVE-2021-44228')
        self.assertEqual(case['bulletin_ids_by_type'],
                         {k: sorted(d['id'] for d in v) for k, v in raw['references'].items()})
        self.assertEqual(api['totalByType'], raw['totalByType'])
        self.assertEqual(case['threshold_sensitivity'], {'7': 100, '9': 100, '10': 100})
        self.assertEqual(api['page_quality']['unknown_scores'], 0)
        self.assertEqual(api['page_quality']['unknown_metric_sources'], 9)
        for row in api['bulletins']:
            self.assertIn('CVE-2021-44228', row['cvelist'])
            self.assertIn('published', row)
        unit = m.parse_vulners(unit_page([unit_doc(None)]))
        self.assertEqual(unit['page_quality']['unknown_scores'], 1)
        self.assertEqual(unit['research_case']['threshold_sensitivity'], {'7': 0, '9': 0, '10': 0})

    def test_eve_triage_and_sensitivity(self):
        rows = [json.loads(line) for line in (ROOT / 'data/wrccdc-safe.eve.jsonl').read_text().splitlines()]
        result = m.load_suricata(ROOT / 'data/wrccdc-safe.eve.jsonl')
        self.assertTrue('triage_by_src' in result, 'Missing EVE triage')
        expected = {}
        for row in rows:
            if row['alert']['severity'] in (1, 2):
                expected.setdefault(row['src_ip'], []).append(row)
        self.assertEqual(len(result['triage_by_src']), len(expected))
        for group in result['triage_by_src']:
            source = expected[group['src_ip']]
            self.assertEqual(group['selected_alerts'], len(source))
            self.assertEqual(group['highest_priority'], min(r['alert']['severity'] for r in source))
            self.assertEqual(group['signature_ids'], sorted({r['alert']['signature_id'] for r in source}))
        self.assertEqual(result['threshold_sensitivity'], {'severity_1': 76, 'severity_1_2': 158, 'severity_1_2_3': 207})
        self.assertTrue(all('signature_id' in r and 'timestamp' in r for r in result['findings']))

    def test_graph_empty_unavailable_and_bar_labels(self):
        import contextlib
        import io
        import matplotlib.pyplot as plt
        original_close = plt.close
        texts = []
        def inspect_close(fig=None):
            if hasattr(fig, 'axes'):
                texts.extend(t.get_text() for ax in fig.axes for t in ax.texts)
            original_close(fig)
        provenance = json.loads((ROOT / 'data/wrccdc-safe.provenance.json').read_text())
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            (base / 'data').mkdir()
            (base / 'data/wrccdc-safe.eve.jsonl').write_text('')
            meta = base / 'data/wrccdc-safe.provenance.json'
            for value, expected_exit, text in [(dict(provenance, records=0), 0, 'No alert records in sample'),
                                                ({}, 2, 'Suricata unavailable / invalid input')]:
                meta.write_text(json.dumps(value))
                texts.clear()
                with patch.object(m, '__file__', str(base / 'monitor.py')), patch.object(plt, 'close', inspect_close), contextlib.redirect_stdout(io.StringIO()):
                    code = m.main(['--replay', str(ROOT / 'data/vulners'), '--output', str(base / 'out')])
                self.assertEqual(code, expected_exit)
                self.assertIn(text, texts)
            texts.clear()
            with patch.object(plt, 'close', inspect_close), contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(m.main(['--replay', str(ROOT / 'data/vulners'), '--output', str(base / 'out')]), 0)
            for value in ('76', '82', '49'):
                self.assertIn(value, texts)

    def test_cvss_boundaries_and_shared_policy(self):
        for score, count in [(0, 0), (6.9, 0), (7, 1), (10, 1), (None, 0)]:
            with self.subTest(score=score):
                result = m.parse_vulners(unit_page([unit_doc(score)]))
                self.assertEqual(len(result['findings']), count)
                self.assertEqual(result['bulletins'][0]['cvss3_score'], score)
        self.assertEqual(getattr(m, 'CVSS_V3_MIN', None), 7)
        with patch.object(m, 'CVSS_V3_MIN', 9):
            self.assertEqual(m.parse_vulners(unit_page([unit_doc(8)]))['findings'], [])

    def test_severity_single_fault_and_shared_policy(self):
        row = {'event_type': 'alert', 'src_ip': '192.0.2.1', 'dest_ip': '192.0.2.2',
               'timestamp': '2000-01-01T00:00:00Z',
               'alert': {'signature': 'UNIT synthetic', 'signature_id': 1, 'severity': 1}}
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'unit.jsonl'
            for severity in [1, 2, 3, True, 4, '1']:
                row['alert']['severity'] = severity
                path.write_text(json.dumps(row))
                if type(severity) is int and severity in (1, 2, 3):
                    self.assertEqual(len(m.load_suricata(path)['findings']), int(severity in (1, 2)))
                else:
                    with self.assertRaises(ValueError):
                        m.load_suricata(path)
            self.assertEqual(getattr(m, 'SURICATA_SEVERITIES', None), (1, 2))
            row['alert']['severity'] = 2
            path.write_text(json.dumps(row))
            with patch.object(m, 'SURICATA_SEVERITIES', (1,)):
                self.assertEqual(m.load_suricata(path)['findings'], [])

    def test_cli_real_cache_cp1252(self):
        import os
        import subprocess
        import sys
        with tempfile.TemporaryDirectory() as directory:
            # Не передаём ключи и настройки прокси тестируемому процессу.
            env = {k: os.environ[k] for k in ('PATH', 'HOME', 'TMPDIR', 'MPLCONFIGDIR', 'PYTHONPATH')
                   if k in os.environ}
            env.update(PYTHONIOENCODING='cp1252', PYTHONDONTWRITEBYTECODE='1')
            run = subprocess.run([sys.executable, str(ROOT / 'monitor.py'), '--replay',
                                  str(ROOT / 'data/vulners'), '--output', directory],
                                 env=env, capture_output=True)
            self.assertEqual(run.returncode, 0, run.stderr.decode('cp1252'))
            report = json.loads((Path(directory) / 'report.json').read_text(encoding='utf-8'))
            self.assertEqual(report['status'], 'ok')
            self.assertEqual(sum(a.startswith('DEMO Vulners') for a in report['actions']), 1)
            self.assertEqual(len(report['actions']), len(report['suricata']['triage_by_src']) + 1)
            self.assertTrue(any('проверить' in a for a in report['actions']))
            self.assertTrue((Path(directory) / 'severity.png').read_bytes().startswith(b'\x89PNG\r\n\x1a\n'))
            for key in ('execution_status', 'live_api_verified', 'submission_ready'):
                self.assertNotIn(key, report)
            self.assertFalse(hasattr(m, 'replay_browser'))

    def test_eve_empty_and_provenance(self):
        provenance = json.loads((ROOT / 'data/wrccdc-safe.provenance.json').read_text())
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'unit.jsonl'
            for text, count in [('', 0), ('{"event_type":"stats"}\n', 1)]:
                path.write_text(text)
                try:
                    result = m.load_suricata(path)
                except ValueError as error:
                    self.fail('Valid empty EVE rejected: ' + str(error))
                self.assertEqual(result['findings'], [])
                self.assertEqual(result.get('records_read'), count)
            self.assertTrue(hasattr(m, 'validate_eve_provenance'), 'Provenance validator missing')
            for meta in [None, [], {}, dict(provenance, records=999), dict(provenance, records=True)]:
                with self.subTest(meta=meta), self.assertRaises(ValueError):
                    m.validate_eve_provenance(meta, 1)
            self.assertIsNone(m.validate_eve_provenance(dict(provenance, records=1), 1))

    def test_requests_provenance(self):
        raw = (ROOT / 'data/vulners/vulners.json').read_bytes()
        original = json.loads((ROOT / 'data/vulners/vulners.meta.json').read_text())
        with tempfile.TemporaryDirectory() as directory:
            cache = Path(directory)
            (cache / 'vulners.json').write_bytes(raw)
            for change in [{'mode': 'browser_api_replay'}, {'python_requests_success': False},
                           {'status': 'partial'}, {'content_type': 'text/html'},
                           {'transport': 'browser'}, {'retrieved_at': 'invalid'},
                           {'sha256': 'wrong'}, {'params': dict(m.PARAMS, skip=1)}]:
                with self.subTest(change=change):
                    (cache / 'vulners.meta.json').write_text(json.dumps(dict(original, **change)))
                    self.assertEqual(m.replay_vulners(cache)['status'], 'partial')
            (cache / 'vulners.meta.json').write_text(json.dumps(original))
            result = m.replay_vulners(cache)
            self.assertEqual(result['status'], 'ok')
            self.assertEqual(result.get('capture_mode'), 'live_api')
            self.assertEqual(result['mode'], 'offline_replay')

    def test_page_bounds_before_deduplication(self):
        doc = unit_doc()
        for raw in [unit_page([doc] * 101),
                    unit_page([{'id': 'UNIT-missing', 'missing': True}] * 101),
                    unit_page([doc, doc], total=1),
                    unit_page([dict(doc, type='other')]),
                    json.dumps({'result': {'total': 1, 'totalByType': {'other': 1},
                                          'references': {'unit': [doc]}}})]:
            with self.subTest(raw=raw[:90]), self.assertRaises(ValueError):
                m.parse_vulners(raw)

    def test_valid_empty_and_missing_pages(self):
        for raw, coverage in [(unit_page(), 'empty'),
                              (unit_page([], total=1), 'empty_page'),
                              (unit_page([{'id': 'UNIT-missing', 'missing': True}]), 'unavailable')]:
            with self.subTest(coverage=coverage):
                try:
                    result = m.parse_vulners(raw)
                except ValueError as error:
                    self.fail('Valid empty page rejected: ' + str(error))
                self.assertEqual(result['findings'], [])
                self.assertEqual(result['coverage'], coverage)
                self.assertEqual(result['page_quality']['available_unique'], 0)


if __name__ == '__main__':
    unittest.main()
