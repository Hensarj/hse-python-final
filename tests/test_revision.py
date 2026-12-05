import unittest
import json
import tempfile
from pathlib import Path
import monitor as m

ROOT = Path(__file__).resolve().parents[1]

class RevisionTests(unittest.TestCase):
    def test_surrogate_source_failures_remain_isolated(self):
        import shutil
        import contextlib
        import io
        import hashlib
        from unittest.mock import patch
        for source in ('suricata', 'vulners'):
            with self.subTest(source=source), tempfile.TemporaryDirectory() as directory:
                base = Path(directory)
                shutil.copytree(ROOT / 'data', base / 'data')
                # Копии нужны для изменения тестовых данных; снимаем у них запрет на запись.
                for copied in (base / 'data').rglob('*'):
                    copied.chmod(0o755 if copied.is_dir() else 0o644)
                (base / 'data').chmod(0o755)
                if source == 'suricata':
                    path = base / 'data/wrccdc-safe.eve.jsonl'
                    rows = [json.loads(line) for line in path.read_text().split('\n') if line.strip()]
                    rows[0]['alert']['signature'] = '\ud800'
                    path.write_text('\n'.join(json.dumps(row) for row in rows))
                else:
                    path = base / 'data/vulners/vulners.json'
                    body = json.loads(path.read_bytes())
                    next(iter(body['result']['references'].values()))[0]['title'] = '\udfff'
                    path.write_text(json.dumps(body))
                    meta_path = base / 'data/vulners/vulners.meta.json'
                    meta = json.loads(meta_path.read_text())
                    meta['sha256'] = hashlib.sha256(path.read_bytes()).hexdigest()
                    meta_path.write_text(json.dumps(meta))
                with patch.object(m, '__file__', str(base / 'monitor.py')), contextlib.redirect_stdout(io.StringIO()):
                    code = m.main(['--replay', str(base / 'data/vulners'), '--output', str(base / 'out')])
                report = json.loads((base / 'out/report.json').read_text())
                self.assertEqual(code, 2)
                self.assertEqual(report['sources'][source]['status'], 'partial')
                other = 'vulners' if source == 'suricata' else 'suricata'
                self.assertEqual(report['sources'][other]['status'], 'ok')
                self.assertTrue((base / 'out/severity.png').read_bytes().startswith(b'\x89PNG'))

    def test_metadata_integers_are_strict(self):
        import copy
        raw = (ROOT / 'data/vulners/vulners.json').read_bytes()
        original = json.loads((ROOT / 'data/vulners/vulners.meta.json').read_text())
        with tempfile.TemporaryDirectory() as directory:
            cache = Path(directory)
            (cache / 'vulners.json').write_bytes(raw)
            for field, value in [('skip', False), ('skip', 0.0), ('size', 100.0), ('http_status', 200.0)]:
                meta = copy.deepcopy(original)
                (meta if field == 'http_status' else meta['params'])[field] = value
                (cache / 'vulners.meta.json').write_text(json.dumps(meta))
                with self.subTest(field=field, value=value):
                    self.assertEqual(m.replay_vulners(cache)['status'], 'partial')

    def test_only_physical_lf_separates_jsonl(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'unit.jsonl'
            for char in ('\u0085', '\u2028', '\u2029'):
                path.write_text(json.dumps({'event_type': 'stats', 'text': char}, ensure_ascii=False) + '\n', encoding='utf-8')
                try:
                    result = m.load_suricata(path)
                except ValueError as error:
                    self.fail('Valid Unicode JSONL rejected: ' + str(error))
                self.assertEqual(result['records_read'], 1)
            path.write_bytes(b'{"event_type":"stats"}\r{"event_type":"stats"}')
            with self.assertRaises(ValueError):
                m.load_suricata(path)

    def test_surrogates_rejected_at_parse_boundary(self):
        for raw in ['{"x":"\\ud800"}', '{"\\udfff":0}', '{"x":["\\udfff"]}']:
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                m.strict_json(raw)
        self.assertEqual(m.strict_json('"\\ud83d\\ude00"'), '😀')
