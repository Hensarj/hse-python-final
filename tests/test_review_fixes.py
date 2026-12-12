"""Targeted review regressions; UNIT secrets/faults are synthetic, local only."""
import contextlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import monitor as m

ROOT = Path(__file__).resolve().parents[1]


class ReviewFixTests(unittest.TestCase):
    def test_severity_chart_labels_all_input_alerts_not_selected_findings(self):
        import matplotlib.pyplot as plt
        charts = []
        real_close = plt.close
        def inspect(fig=None):
            if hasattr(fig, 'axes') and len(fig.axes) == 1:
                ax = fig.axes[0]
                charts.append((ax.get_title(), ax.get_xlabel(), [p.get_height() for p in ax.patches]))
            real_close(fig)
        with tempfile.TemporaryDirectory() as directory:
            cfg = Path(directory) / 'config.json'
            cfg.write_text(json.dumps({'replay': str(ROOT / 'data/vulners'), 'suricata_severities': [3]}))
            with patch.object(plt, 'close', inspect), contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(m.main(['--config', str(cfg), '--output', str(Path(directory) / 'out')]), 0)
        self.assertEqual(charts[0][0], 'All alerts in input sample by severity')
        self.assertIn('before finding selection', charts[0][1])
        self.assertEqual(charts[0][2], [76, 82, 49])

    def test_local_log_action_is_executed_only_after_successful_emission(self):
        real_actions = m.risk_actions
        real_info = m.logging.Logger.info
        for fail in (False, True):
            with self.subTest(fail=fail), tempfile.TemporaryDirectory() as directory:
                base = Path(directory)
                cfg = base / 'config.json'
                cfg.write_text(json.dumps({'replay': str(ROOT / 'data/vulners'),
                    'enrichment': str(ROOT / 'data/cve-enrichment/records.json'), 'suricata_severities': [3]}))
                low_actions = []
                def actions(level):
                    result = real_actions(level)
                    if level == 'low':
                        low_actions.extend(result)
                    return result
                def info(logger, message, *args, **kwargs):
                    if fail and ' -> log' in str(args):
                        raise OSError('UNIT log failure')
                    return real_info(logger, message, *args, **kwargs)
                with patch.object(m, 'risk_actions', side_effect=actions), patch.object(m.logging.Logger, 'info', info), contextlib.redirect_stdout(io.StringIO()):
                    self.assertEqual(m.main(['--config', str(cfg), '--output', str(base / 'out')]), 2 if fail else 0)
                self.assertTrue(low_actions)
                self.assertTrue(all(a['mode'] == 'local_log' for a in low_actions))
                self.assertTrue(all(a['executed'] is (not fail) for a in low_actions))
                if not fail:
                    report = json.loads((base / 'out/report.json').read_text())
                    self.assertTrue(all(r['risk_actions'][0]['executed'] for r in report['suricata']['findings']))

    def test_risk_summary_reports_failed_source_coverage_even_without_rows(self):
        for failed in ('suricata', 'vulners'):
            with self.subTest(failed=failed), tempfile.TemporaryDirectory() as directory:
                base = Path(directory)
                api = {'status': 'partial' if failed == 'vulners' else 'ok', 'mode': 'offline_replay', 'findings': []}
                extra = ['--eve', str(base / 'missing')] if failed == 'suricata' else []
                with patch.object(m, 'replay_vulners', return_value=api), contextlib.redirect_stdout(io.StringIO()):
                    self.assertEqual(m.main(['--config', str(ROOT / 'config.example.json'), '--output', directory, *extra]), 2)
                report = json.loads((base / 'report.json').read_text())
                risk = report['risk']
                self.assertEqual(risk['status'], 'insufficient_data')
                self.assertEqual(risk['coverage_status'], 'partial')
                self.assertEqual(risk['source_status'][failed], 'partial')
                if failed == 'suricata':
                    self.assertEqual(risk['threat_count'], 0)
                else:
                    self.assertTrue(all(r['assessment_status'] == 'assessed' for r in report['suricata']['findings']))
                    self.assertGreater(risk['matched_eve_records'], 0)

    def test_log_write_and_flush_faults_return_safe_failure_and_close(self):
        real_handler = m.logging.FileHandler
        for fault in ('write', 'flush'):
            with self.subTest(fault=fault), tempfile.TemporaryDirectory() as directory:
                created = []
                class FaultStream:
                    def __init__(self, stream):
                        self.stream = stream
                        self.closed = False
                    def write(self, text):
                        if fault == 'write':
                            raise OSError('UNIT-secret-write')
                        return self.stream.write(text)
                    def flush(self):
                        if fault == 'flush':
                            raise OSError('UNIT-secret-flush')
                        return self.stream.flush()
                    def close(self):
                        self.closed = True
                        self.stream.close()
                def factory(*args, **kwargs):
                    handler = real_handler(*args, **kwargs)
                    stream = FaultStream(handler.stream)
                    handler.stream = stream
                    created.append((handler, stream))
                    return handler
                stdout, stderr = io.StringIO(), io.StringIO()
                with patch.object(m.logging, 'FileHandler', side_effect=factory), contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                    code = m.main(['--replay', str(ROOT / 'data/vulners'), '--output', directory])
                self.assertEqual(code, 2)
                self.assertNotIn('UNIT-secret', stdout.getvalue() + stderr.getvalue())
                self.assertNotIn('Logging error', stderr.getvalue())
                self.assertEqual(m.logging.getLogger('monitor').handlers, [])
                self.assertTrue(created[0][1].closed)

    def test_final_output_failure_never_echoes_secret_filename(self):
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            cfg = base / 'config.json'
            cfg.write_text(json.dumps({'api_key': 'UNIT-config-secret', 'replay': str(ROOT / 'data/vulners')}))
            output = base / 'UNIT-config-secret' / 'UNIT-env-secret'
            error = PermissionError(13, 'UNIT denied', str(output / 'severity.png'))
            stdout, stderr = io.StringIO(), io.StringIO()
            with patch.dict(m.os.environ, {'VULNERS_API_KEY': 'UNIT-env-secret'}), patch.object(m, 'write_output', side_effect=error), contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                self.assertEqual(m.main(['--config', str(cfg), '--output', str(output)]), 2)
            for key in ('UNIT-config-secret', 'UNIT-env-secret'):
                self.assertNotIn(key, stdout.getvalue() + stderr.getvalue())
            self.assertIn('PermissionError', stdout.getvalue())
