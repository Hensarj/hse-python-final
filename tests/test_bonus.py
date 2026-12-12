"""Bonus tests. All UNIT objects are synthetic test-only fixtures, never captures."""
import contextlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import monitor as m

ROOT = Path(__file__).resolve().parents[1]


def unit_enrichment(directory, records=None):
    """Synthetic UNIT metadata, temporary only; not a deliverable capture."""
    import hashlib
    directory.mkdir(parents=True, exist_ok=True)
    record = {'cve_id': 'CVE-2000-0001', 'cvss_version': '3.1', 'base_score': 9.8,
              'vector': 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
              'metric_source': 'UNIT synthetic', 'source_url': 'https://example.invalid/UNIT',
              'retrieved_at': '2000-01-01T00:00:00+00:00'}
    path = directory / 'records.json'
    path.write_text(json.dumps({'schema_version': 1, 'records': [record] if records is None else records,
                               'provenance_file': 'provenance.json'}))
    (directory / 'provenance.json').write_text(json.dumps({'method': 'UNIT synthetic fixture',
        'files': {'records.json': hashlib.sha256(path.read_bytes()).hexdigest()}}))
    return path


class BonusTests(unittest.TestCase):
    def test_partial_config_does_not_silently_enable_network(self):
        import argparse
        with tempfile.TemporaryDirectory() as directory:
            cfg = Path(directory) / 'config.json'
            cfg.write_text(json.dumps({'cvss_min': 9}))
            args = m.settings(argparse.ArgumentParser(), ['--config', str(cfg)], ROOT)
            self.assertEqual(args.replay, ROOT / 'data/vulners')

    def test_empty_risk_chart_has_nonnegative_count_axis(self):
        import matplotlib.pyplot as plt
        limits = []
        close = plt.close
        def inspect(fig=None):
            if hasattr(fig, 'axes') and len(fig.axes) == 2:
                limits.extend(ax.get_ylim() for ax in fig.axes)
            close(fig)
        with tempfile.TemporaryDirectory() as directory:
            with patch.object(plt, 'close', inspect), contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(m.main(['--replay', str(ROOT / 'data/vulners'), '--output', directory]), 0)
        self.assertEqual(len(limits), 2)
        self.assertTrue(all(bottom == 0 and top >= 1 for bottom, top in limits))

    def test_unknown_metric_does_not_accept_other_cvss_versions(self):
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            path = unit_enrichment(base)
            row = json.loads(path.read_text())['records'][0]
            for version in ('2.0', '4.0', {}, True):
                path = unit_enrichment(base, [dict(row, base_score=None, vector=None, cvss_version=version)])
                with self.subTest(version=version):
                    self.assertEqual(m.load_enrichment(path)['status'], 'partial')
            path = unit_enrichment(base, [dict(row, base_score=None, vector=None, cvss_version=None)])
            enrichment = m.load_enrichment(path)
            eve = {'findings': [{'line_number': 1, 'signature_id': 1, 'severity': 1, 'signature': 'UNIT CVE-2000-0001'}]}
            m.correlate(eve, {'findings': []}, enrichment)
            self.assertEqual(eve['findings'][0]['factors'], {'S': 8, 'C': None, 'T': 8, 'J': 1})
            self.assertEqual(eve['findings'][0]['risk_level'], 'high')

    def test_output_errors_do_not_echo_secret_paths_and_new_directory_is_private(self):
        import stat
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            secret = 'UNIT-path-secret'
            out = base / secret
            out.mkdir()
            (out / 'report.json').symlink_to(base / 'target')
            cfg = base / 'config.json'
            cfg.write_text(json.dumps({'api_key': secret, 'replay': str(ROOT / 'data/vulners')}))
            with contextlib.redirect_stdout(io.StringIO()) as text:
                self.assertEqual(m.main(['--config', str(cfg), '--output', str(out)]), 2)
            self.assertNotIn(secret, text.getvalue())
            fresh = base / 'private'
            m.check_output(fresh, ['report.json'])
            self.assertEqual(stat.S_IMODE(fresh.stat().st_mode) & 0o077, 0)

    def test_unused_local_key_cannot_leak_into_live_capture(self):
        import requests
        from test_monitor import unit_page, unit_doc
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            cfg = base / 'config.json'
            cfg.write_text(json.dumps({'api_key': 'UNIT-local-secret', 'replay': None}))
            doc = unit_doc()
            doc['title'] = 'UNIT-local-secret'
            response = requests.Response()
            response.status_code = 200
            response._content = unit_page([doc]).encode()
            response.headers['Content-Type'] = 'application/json'
            with patch.dict(m.os.environ, {'VULNERS_API_KEY': 'UNIT-env-secret'}), patch.object(requests.Session, 'get', return_value=response), contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(m.main(['--config', str(cfg), '--output', str(base / 'out')]), 2)
            self.assertFalse((base / 'out/cache/vulners.json').exists())

    def test_bonus_reactions_replace_generic_legacy_actions(self):
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            metadata = unit_enrichment(base / 'metadata')
            cfg = base / 'config.json'
            cfg.write_text(json.dumps({'replay': str(ROOT / 'data/vulners'),
                'enrichment': str(metadata), 'suricata_severities': [3], 'output': 'out'}))
            stdout = io.StringIO()
            with contextlib.redirect_stdout(stdout):
                self.assertEqual(m.main(['--config', str(cfg)]), 0)
            report = json.loads((base / 'out/report.json').read_text())
            self.assertTrue(all(a.startswith('DEMO risk ') for a in report['actions']))
            self.assertEqual(len(report['actions']), 100)  # low EVE records only go to log
            self.assertFalse(any('eve:' in a for a in report['actions']))
            self.assertIn(' -> log', (base / 'out/monitor.log').read_text())
            self.assertTrue(all(r['risk_level'] == 'low' for r in report['suricata']['findings']))

    def test_api_429_timeout_connection_faults_keep_eve_and_outputs(self):
        import requests
        response = requests.Response()
        response.status_code = 429
        response._content = b'UNIT rate limit'
        response.headers['Content-Type'] = 'text/plain'
        for outcome in [response, requests.Timeout('UNIT-private-error'), requests.ConnectionError('UNIT-private-error')]:
            with self.subTest(outcome=type(outcome).__name__), tempfile.TemporaryDirectory() as directory:
                out = Path(directory)
                kwargs = {'side_effect': outcome} if isinstance(outcome, Exception) else {'return_value': outcome}
                with patch.object(requests.Session, 'get', **kwargs) as get, contextlib.redirect_stdout(io.StringIO()):
                    self.assertEqual(m.main(['--live', '--output', str(out)]), 2)
                self.assertEqual(get.call_count, 1)
                report = json.loads((out / 'report.json').read_text())
                self.assertEqual(report['sources']['suricata']['status'], 'ok')
                self.assertEqual(report['sources']['vulners']['status'], 'partial')
                self.assertTrue(report['suricata']['findings'])
                self.assertTrue(any(a.startswith('DEMO Suricata') for a in report['actions']))
                self.assertNotIn('UNIT-private-error', json.dumps(report))
                if outcome is response:
                    self.assertEqual(report['sources']['vulners']['http_status'], 429)
                for name in ('severity.png', 'risk-levels.png'):
                    self.assertTrue((out / name).read_bytes().startswith(b'\x89PNG'))
                self.assertIn('WARNING', (out / 'monitor.log').read_text())

    def test_missing_corrupt_logs_and_replay_are_isolated(self):
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            log = base / 'UNIT.eve'
            for i, raw in enumerate([None, b'broken', b'\xff']):
                if raw is not None:
                    log.write_bytes(raw)
                out = base / str(i)
                with contextlib.redirect_stdout(io.StringIO()), patch.object(m.requests.Session, 'get', side_effect=AssertionError('No network')):
                    self.assertEqual(m.main(['--replay', str(ROOT / 'data/vulners'), '--eve', str(log), '--output', str(out)]), 2)
                report = json.loads((out / 'report.json').read_text())
                self.assertEqual(report['sources']['vulners']['status'], 'ok')
                self.assertEqual(report['sources']['suricata']['status'], 'partial')
                self.assertTrue(any(a.startswith('DEMO Vulners') for a in report['actions']))
            with contextlib.redirect_stdout(io.StringIO()), patch.object(m.requests.Session, 'get', side_effect=AssertionError('No network')):
                self.assertEqual(m.main(['--replay', str(base / 'missing-replay'), '--output', str(base / 'replay-out')]), 2)
            report = json.loads((base / 'replay-out/report.json').read_text())
            self.assertEqual(report['sources']['suricata']['status'], 'ok')
            self.assertEqual(report['sources']['vulners']['status'], 'partial')

    def test_log_open_failure_and_linked_targets_are_controlled(self):
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            with patch.object(m.logging, 'FileHandler', side_effect=PermissionError('UNIT secret')), contextlib.redirect_stdout(io.StringIO()) as text:
                self.assertEqual(m.main(['--replay', str(ROOT / 'data/vulners'), '--output', str(base / 'out')]), 2)
            self.assertNotIn('UNIT secret', text.getvalue())
            source = base / 'untouched'
            source.write_bytes(b'UNIT')
            for kind in ('symlink', 'hardlink'):
                out = base / kind
                out.mkdir()
                if kind == 'symlink':
                    (out / 'monitor.log').symlink_to(source)
                else:
                    m.os.link(source, out / 'monitor.log')
                with contextlib.redirect_stdout(io.StringIO()):
                    self.assertEqual(m.main(['--replay', str(ROOT / 'data/vulners'), '--output', str(out)]), 2)
                self.assertEqual(source.read_bytes(), b'UNIT')

    def test_config_paths_relative_to_file_cli_paths_relative_to_cwd(self):
        import argparse
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            cfg = base / 'config.json'
            cfg.write_text(json.dumps({'eve': 'relative.eve', 'replay': 'relative-replay'}))
            args = m.settings(argparse.ArgumentParser(), ['--config', str(cfg)], ROOT)
            self.assertEqual(args.eve, base / 'relative.eve')
            override = m.settings(argparse.ArgumentParser(), ['--config', str(cfg), '--eve', 'cli.eve'], ROOT)
            self.assertEqual(override.eve.resolve(), Path.cwd() / 'cli.eve')
            for text in ['{', '{"api_key":"UNIT", "cvss_min":1e999}']:
                cfg.write_text(text)
                with contextlib.redirect_stdout(io.StringIO()), patch.object(m.requests.Session, 'get', side_effect=AssertionError('No network')):
                    self.assertEqual(m.main(['--config', str(cfg)]), 2)

    def test_custom_log_plot_does_not_claim_wrccdc_origin(self):
        import matplotlib.pyplot as plt
        titles = []
        close = plt.close
        def inspect(fig=None):
            if hasattr(fig, 'axes'):
                titles.extend(ax.get_title() for ax in fig.axes)
            close(fig)
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            eve = base / 'UNIT.eve'
            eve.write_text('')
            provenance = base / 'UNIT.provenance.json'
            provenance.write_text(json.dumps({'source': 'UNIT', 'commit': 'UNIT', 'license': 'UNIT', 'transform': 'UNIT', 'representativeness': 'UNIT synthetic', 'records': 0}))
            with patch.object(plt, 'close', inspect), contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(m.main(['--replay', str(ROOT / 'data/vulners'), '--eve', str(eve), '--eve-provenance', str(provenance), '--output', str(base / 'out')]), 0)
            self.assertTrue(titles)
            self.assertFalse(any('WRCCDC' in title for title in titles))

    def test_local_input_secret_is_rejected_before_reporting(self):
        import hashlib
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            secret = 'UNIT-do-not-report'
            replay = base / 'replay'
            replay.mkdir()
            body = json.loads((ROOT / 'data/vulners/vulners.json').read_bytes())
            next(iter(body['result']['references'].values()))[0]['title'] = secret
            raw = json.dumps(body).encode()
            (replay / 'vulners.json').write_bytes(raw)
            meta = json.loads((ROOT / 'data/vulners/vulners.meta.json').read_text())
            meta['sha256'] = hashlib.sha256(raw).hexdigest()
            (replay / 'vulners.meta.json').write_text(json.dumps(meta))
            cfg = base / 'config.json'
            cfg.write_text(json.dumps({'api_key': secret, 'replay': str(replay)}))
            stdout = io.StringIO()
            with contextlib.redirect_stdout(stdout):
                self.assertEqual(m.main(['--config', str(cfg), '--output', str(base / 'out')]), 2)
            self.assertNotIn(secret, stdout.getvalue())
            for path in (base / 'out').rglob('*'):
                if path.is_file():
                    self.assertNotIn(secret.encode(), path.read_bytes())

    def test_default_configuration_is_offline_and_enrichment_explicit(self):
        import argparse
        self.assertTrue((ROOT / 'config.example.json').exists(), 'Safe config example missing')
        args = m.settings(argparse.ArgumentParser(), [], ROOT)
        self.assertEqual(args.replay, ROOT / 'data/vulners')
        self.assertEqual(args.enrichment, ROOT / 'data/cve-enrichment/records.json')
        self.assertEqual(args.api_key, '')
        legacy = m.settings(argparse.ArgumentParser(), ['--replay', 'data/vulners'], ROOT)
        self.assertIsNone(legacy.enrichment)
        live = m.settings(argparse.ArgumentParser(), ['--live'], ROOT)
        self.assertIsNone(live.replay)

    def test_unavailable_metadata_is_partial_not_low_or_empty_success(self):
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(m.main(['--replay', str(ROOT / 'data/vulners'), '--enrichment', str(base / 'metadata/missing'), '--output', str(base / 'out')]), 2)
            report = json.loads((base / 'out/report.json').read_text())
            self.assertEqual(report['sources']['enrichment']['status'], 'partial')
            self.assertEqual(report['risk']['status'], 'insufficient_data')
            self.assertEqual(report['risk']['unassessed_by_source'], {'suricata': 158, 'vulners': 100})
            for row in report['suricata']['findings'] + report['sources']['vulners']['findings']:
                self.assertIsNone(row['risk_score'])
                self.assertIsNone(row['risk_level'])
                self.assertIsNone(row['factors']['J'])
            log = (base / 'out/monitor.log').read_text()
            self.assertIn('source enrichment status=partial', log)
            self.assertIn('WARNING', log)

    def test_risk_png_counts_and_report_actions_match_findings(self):
        import matplotlib.pyplot as plt
        closed = []
        real_close = plt.close
        def inspect(fig=None):
            if hasattr(fig, 'axes') and len(fig.axes) == 2:
                closed.append([[p.get_height() for p in ax.patches] for ax in fig.axes])
            real_close(fig)
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            metadata = unit_enrichment(base / 'metadata')
            stdout = io.StringIO()
            with patch.object(plt, 'close', inspect), contextlib.redirect_stdout(stdout):
                self.assertEqual(m.main(['--replay', str(ROOT / 'data/vulners'), '--enrichment', str(metadata), '--output', str(base / 'out')]), 0)
            report = json.loads((base / 'out/report.json').read_text())
            self.assertTrue((base / 'out/risk-levels.png').exists(), 'Risk PNG missing')
            self.assertTrue((base / 'out/risk-levels.png').read_bytes().startswith(b'\x89PNG'))
            for source, rows in [('suricata', report['suricata']['findings']), ('vulners', report['sources']['vulners']['findings'])]:
                expected = {level: sum(r['risk_level'] == level for r in rows) for level in m.RISK_LEVELS}
                self.assertEqual(report['risk']['counts_by_source'][source], expected)
                for row in rows:
                    self.assertEqual(row['risk_actions'], m.risk_actions(row['risk_level']))
            self.assertEqual(closed, [[[0, 158, 0, 0], [0, 0, 100, 0]]])
            self.assertIn('DEMO risk', stdout.getvalue())
            self.assertIn('manual_review', stdout.getvalue())
            self.assertIn('notify', stdout.getvalue())

    def test_risk_actions_are_distinct_local_only_policies(self):
        self.assertTrue(hasattr(m, 'risk_actions'), 'Risk-dependent actions missing')
        policies = {'low': ['log'], 'medium': ['manual_review'], 'high': ['notify'],
                    'critical': ['notify', 'block_candidate'], None: ['resolve_missing_data']}
        for level, kinds in policies.items():
            actions = m.risk_actions(level)
            self.assertEqual([a['kind'] for a in actions], kinds)
            for action in actions:
                self.assertEqual(action['mode'], 'local_log' if level == 'low' else 'console_demo')
                self.assertFalse(action['executed'])

    def test_exact_cve_join_scores_each_finding_without_fanout(self):
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            enrichment = unit_enrichment(base / 'metadata')
            record = json.loads(enrichment.read_text())['records'][0]
            unit_enrichment(base / 'metadata', [record, dict(record, cve_id='CVE-2000-0002', base_score=None, vector=None)])
            eve = base / 'UNIT.eve'
            signatures = ['UNIT CVE-2000-0001 CVE-2000-0001 and CVE-2000-0002',
                          'UNIT Apache', 'UNIT xCVE-2000-0001x', 'UNIT CVE-2000-0003']
            rows = [{'event_type': 'alert', 'src_ip': '192.0.2.1', 'dest_ip': '192.0.2.2',
                     'alert': {'signature': text, 'signature_id': i, 'severity': 1}}
                    for i, text in enumerate(signatures)]
            eve.write_text('\n' + '\n'.join(json.dumps(row) for row in rows))
            provenance = base / 'UNIT.provenance.json'
            provenance.write_text(json.dumps({'source': 'UNIT synthetic', 'commit': 'UNIT', 'license': 'UNIT',
                'transform': 'UNIT', 'representativeness': 'UNIT synthetic only', 'records': 4}))
            with contextlib.redirect_stdout(io.StringIO()), patch.object(m.requests.Session, 'get', side_effect=AssertionError('No network')):
                code = m.main(['--replay', str(ROOT / 'data/vulners'), '--eve', str(eve),
                    '--eve-provenance', str(provenance), '--enrichment', str(enrichment), '--output', str(base / 'out')])
            self.assertEqual(code, 0)
            report = json.loads((base / 'out/report.json').read_text())
            self.assertIn('risk', report, 'Risk correlation report missing')
            findings = report['suricata']['findings']
            self.assertEqual(len(findings), 4)
            self.assertEqual(findings[0]['line_number'], 2)
            self.assertEqual(findings[0]['risk_level'], 'critical')
            self.assertAlmostEqual(findings[0]['risk_score'], 9.84)
            self.assertEqual(findings[0]['factors'], {'S': 8, 'C': 9.8, 'T': 9.8, 'J': 1})
            self.assertEqual(len(findings[0]['evidence']), 2)
            for row in findings[1:]:
                self.assertEqual(row['factors']['J'], 0)
                self.assertIsNone(row['factors']['C'])
                self.assertEqual(row['risk_level'], 'medium')
            self.assertEqual(report['risk']['matched_eve_records'], 1)
            self.assertEqual(report['risk']['threat_count'], 104)
            for row in report['sources']['vulners']['findings']:
                self.assertEqual(row['risk_score'], 8)
                self.assertEqual(row['risk_level'], 'high')

    def test_metadata_manifest_and_envelope_fail_closed(self):
        import hashlib
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            path = unit_enrichment(base)
            original = json.loads(path.read_text())
            for body in [[], {}, dict(original, schema_version=True), dict(original, records={}),
                         dict(original, provenance_file='../outside.json')]:
                path.write_text(json.dumps(body))
                with self.subTest(body=body):
                    self.assertEqual(m.load_enrichment(path)['status'], 'partial')
            for files in [{}, {'../outside': '0' * 64}, {'/absolute': '0' * 64}, [], None]:
                path = unit_enrichment(base)
                (base / 'provenance.json').write_text(json.dumps({'method': 'UNIT', 'files': files}))
                with self.subTest(files=files):
                    self.assertEqual(m.load_enrichment(path)['status'], 'partial')
            path = unit_enrichment(base)
            digest = hashlib.sha256(path.read_bytes()).hexdigest()
            (base / 'provenance.json').write_text(json.dumps({'method': 'UNIT', 'files': [{'path': 'records.json', 'sha256': digest}]}))
            self.assertEqual(m.load_enrichment(path)['status'], 'ok')
            (base / 'link.json').symlink_to(path)
            (base / 'provenance.json').write_text(json.dumps({'method': 'UNIT', 'files': {'records.json': digest, 'link.json': digest}}))
            self.assertEqual(m.load_enrichment(path)['status'], 'partial')

    def test_metadata_rejects_non_cve_metrics_and_preserves_null(self):
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            path = unit_enrichment(base)
            original = json.loads(path.read_text())['records'][0]
            for change in [{'base_score': True}, {'base_score': '9.8'}, {'base_score': 11},
                           {'cvss_version': '2.0'}, {'cve_id': 'prefix-CVE-2000-0001'},
                           {'vector': 'CVSS:3.1/BOGUS'}, {'retrieved_at': '2000-01-01'},
                           {'source_url': 'file:///UNIT'}, {'metric_source': None}]:
                path = unit_enrichment(base, [dict(original, **change)])
                with self.subTest(change=change):
                    self.assertEqual(m.load_enrichment(path)['status'], 'partial')
            path = unit_enrichment(base, [original, dict(original, base_score=7)])
            self.assertEqual(m.load_enrichment(path)['status'], 'partial')
            path = unit_enrichment(base, [dict(original, base_score=None, vector=None, cvss_version=None, metric_source=None)])
            result = m.load_enrichment(path)
            self.assertEqual(result['status'], 'ok')
            self.assertIsNone(result['records'][original['cve_id']]['base_score'])

    def test_metadata_requires_verified_manifest(self):
        self.assertTrue(hasattr(m, 'load_enrichment'), 'Metadata reader missing')
        with tempfile.TemporaryDirectory() as directory:
            path = unit_enrichment(Path(directory))
            value = m.load_enrichment(path)
            self.assertEqual(value['status'], 'ok')
            self.assertEqual(value['records']['CVE-2000-0001']['base_score'], 9.8)
            self.assertIn('sha256', value)
            path.write_bytes(path.read_bytes() + b' ')
            self.assertEqual(m.load_enrichment(path)['status'], 'partial')
            path.unlink()
            self.assertEqual(m.load_enrichment(path)['status'], 'partial')

    def test_two_factor_risk_boundaries_and_unknown_are_distinct(self):
        self.assertTrue(hasattr(m, 'assess_risk'), 'Two-factor assessment missing')
        for technical, joined, score, level in [(0, 0, 0, 'low'), (4.99, 0, 3.992, 'low'),
                (5, 0, 4, 'medium'), (8.75, 0, 7, 'high'),
                (8.749, 1, 8.9992, 'high'), (8.75, 1, 9, 'critical'), (10, 1, 10, 'critical')]:
            with self.subTest(technical=technical, joined=joined):
                value = m.assess_risk(technical, joined)
                self.assertAlmostEqual(value['risk_score'], score)
                self.assertEqual(value['risk_level'], level)
                self.assertEqual(value['assessment_status'], 'assessed')
        for technical, joined in [(None, 0), (10, None)]:
            value = m.assess_risk(technical, joined)
            self.assertIsNone(value['risk_score'])
            self.assertIsNone(value['risk_level'])
            self.assertEqual(value['assessment_status'], 'insufficient_data')

    def test_config_secret_and_environment_override_never_escape(self):
        import requests
        from test_monitor import unit_page, unit_doc
        local, envkey = 'UNIT-local-secret', 'UNIT-env-secret'
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            cfg = base / 'config.json'
            cfg.write_text(json.dumps({'api_key': local, 'enrichment': None, 'replay': None}))
            for i, environment in enumerate([{}, {'VULNERS_API_KEY': envkey}]):
                key = environment.get('VULNERS_API_KEY', local)
                for leak in ('escaped', 'header'):
                    response = requests.Response()
                    response.status_code = 200
                    doc = unit_doc()
                    doc['title'] = key if leak == 'escaped' else 'UNIT'
                    body = unit_page([doc])
                    if leak == 'escaped':
                        body = body.replace(key, ''.join('\\u%04x' % ord(c) for c in key))
                    response._content = body.encode()
                    response.headers['Content-Type'] = 'application/json' + ('; ' + key if leak == 'header' else '')
                    out = base / (str(i) + leak)
                    text = io.StringIO()
                    with patch.dict(m.os.environ, environment, clear=True), patch.object(requests.Session, 'get', return_value=response) as get, contextlib.redirect_stdout(text):
                        self.assertEqual(m.main(['--config', str(cfg), '--output', str(out)]), 2)
                    self.assertEqual(get.call_args.kwargs['headers'].get('X-Api-Key'), key)
                    self.assertFalse((out / 'cache/vulners.json').exists())
                    for value in (local, envkey):
                        self.assertNotIn(value, text.getvalue())
                        for path in out.rglob('*'):
                            if path.is_file():
                                self.assertNotIn(value.encode(), path.read_bytes())

    def test_logging_records_isolated_source_faults_and_closes_handlers(self):
        import logging
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            for i, extra in enumerate([[], ['--eve', str(base / 'missing')]]):
                out = base / str(i)
                with contextlib.redirect_stdout(io.StringIO()):
                    self.assertEqual(m.main(['--replay', str(ROOT / 'data/vulners'), '--output', str(out), *extra]), 0 if i == 0 else 2)
                self.assertTrue((out / 'monitor.log').exists(), 'logging file missing')
                log = (out / 'monitor.log').read_text()
                for event in ('start', 'source suricata', 'source vulners', 'finish', 'DEMO'):
                    self.assertIn(event, log)
                self.assertEqual(log.count('start'), 1)
                if i:
                    self.assertIn('WARNING', log)
                self.assertEqual(logging.getLogger('monitor').handlers, [])

    def test_outputs_never_overwrite_external_inputs(self):
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            for name in ('report.json', 'severity.png', 'risk-levels.png', 'monitor.log'):
                cfg = base / name
                cfg.write_text(json.dumps({'replay': str(ROOT / 'data/vulners'), 'output': str(base), 'enrichment': None}))
                before = cfg.read_bytes()
                with self.subTest(name=name), contextlib.redirect_stdout(io.StringIO()):
                    self.assertEqual(m.main(['--config', str(cfg)]), 2)
                self.assertEqual(cfg.read_bytes(), before)
                cfg.unlink()
            source = base / 'report.json'
            source.write_text('{"event_type":"stats"}')
            before = source.read_bytes()
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(m.main(['--replay', str(ROOT / 'data/vulners'), '--eve', str(source), '--output', str(base)]), 2)
            self.assertEqual(source.read_bytes(), before)

    def test_cli_overrides_config_without_global_policy_changes(self):
        from test_monitor import unit_page, unit_doc
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            cfg = base / 'config.json'
            cfg.write_text(json.dumps({'cvss_min': 9, 'eve': 'absent', 'output': 'unused', 'enrichment': None}))
            for threshold, count in [(7, 1), (9, 0), (7, 1)]:
                with patch.object(m, 'replay_vulners', side_effect=lambda path, value: dict(m.parse_vulners(unit_page([unit_doc(7)]), value), status='ok', mode='offline_replay')), contextlib.redirect_stdout(io.StringIO()):
                    code = m.main(['--config', str(cfg), '--replay', str(ROOT / 'data/vulners'),
                        '--eve', str(ROOT / 'data/wrccdc-safe.eve.jsonl'), '--cvss-min', str(threshold), '--output', str(base / 'out')])
                self.assertEqual(code, 0)
                report = json.loads((base / 'out/report.json').read_text())
                self.assertEqual(len(report['sources']['vulners']['findings']), count)
                self.assertEqual(report['thresholds']['cvss_v3_min'], threshold)
            self.assertEqual(m.CVSS_V3_MIN, 7)

    def test_invalid_config_is_controlled_before_sources(self):
        cases = [{'cvss_min': v} for v in [True, '7', -1, 11, float('nan')]]
        cases += [{'suricata_severities': v} for v in [[], [True], [1, 1], [4], '1']]
        cases += [{'eve': v} for v in [None, 42, []]]
        cases += [{'api_key': []}, {'unknown': 'UNIT secret'}, []]
        with tempfile.TemporaryDirectory() as directory:
            config = Path(directory) / 'config.json'
            for value in cases:
                config.write_text(json.dumps(value))
                with self.subTest(value=value), patch.object(m.requests.Session, 'get', side_effect=AssertionError('No network')), patch.object(m, 'load_suricata', side_effect=AssertionError('No source reads')), contextlib.redirect_stdout(io.StringIO()):
                    self.assertEqual(m.main(['--config', str(config)]), 2)

    def test_external_config_controls_offline_analysis(self):
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            config = base / 'config.json'
            config.write_text(json.dumps({'replay': str(ROOT / 'data/vulners'),
                'eve': str(ROOT / 'data/wrccdc-safe.eve.jsonl'),
                'eve_provenance': str(ROOT / 'data/wrccdc-safe.provenance.json'),
                'cvss_min': 10, 'suricata_severities': [3], 'output': 'out',
                'enrichment': None}))
            with contextlib.redirect_stdout(io.StringIO()), patch.object(m.requests.Session, 'get', side_effect=AssertionError('No network')):
                self.assertEqual(m.main(['--config', str(config)]), 0)
            report = json.loads((base / 'out/report.json').read_text())
            self.assertEqual(report['thresholds'], {'cvss_v3_min': 10, 'suricata_severity': [3]})
            self.assertEqual(len(report['suricata']['findings']), 49)
            self.assertEqual(report['sources']['vulners']['mode'], 'offline_replay')
