"""Учебный мониторинг: историческая выборка EVE и связанные бюллетени Vulners."""
import json
import os
import sys
import hashlib
import tempfile
import logging
import re
from urllib.parse import urlsplit
from io import BytesIO
from datetime import datetime, timezone
from ipaddress import ip_address

import requests
from pathlib import Path

import pandas as pd


# CVSS >= 7 означает высокую или критическую тяжесть, а не вероятность атаки.
# У Suricata меньшее значение severity означает более высокий приоритет.
CVSS_V3_MIN = 7
SURICATA_SEVERITIES = (1, 2)

ENDPOINT = 'https://vulners.com/api/v4/search/references'
PARAMS = {'id': 'CVE-2021-44228', 'size': 100, 'skip': 0,
          'fields': json.dumps(['id', 'type', 'title', 'cvss', 'cvss3', 'cvelist', 'published'])}


def check_output(directory, names, inputs=()):
    """Проверить путь и создать каталог для результатов.

    names содержит имена файлов без пути, inputs — входные файлы и каталоги.

    Обычные файлы можно перезаписывать. Небезопасный путь вызывает ValueError,
    ошибка файловой системы — OSError. Подмена каталогов другим процессом
    во время проверки здесь не учитывается.
    """
    directory = Path(directory).absolute()
    for parent in (directory, *directory.parents):
        if parent.is_symlink():
            raise ValueError('Output path содержит symlink')
    for source in (Path(__file__).resolve().parent / 'data', *inputs):
        source = Path(source).resolve()
        if (directory.resolve().is_relative_to(source)
                or any((directory / name).resolve() == source for name in names)):
            raise ValueError('Output пересекается с каталогом входных данных')
    for name in names:
        target = directory / name
        if target.is_symlink() or (target.exists() and
                (not target.is_file() or target.stat().st_nlink != 1)):
            raise ValueError('Небезопасный output target: ' + str(target))
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)


def write_output(path, data):
    """Заменить один файл path байтами data; ошибки передаются вызывающему.

    Временный файл создаётся рядом с целевым, чтобы заменить его в той же
    файловой системе. JSON и PNG записываются по отдельности. При отключении
    питания сохранность файлов не гарантируется.
    """
    path = Path(path)
    check_output(path.parent, [path.name])
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as file:
            temporary = Path(file.name)
            file.write(data)
        os.replace(temporary, path)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def console_text(value):
    """Заменить управляющие символы видимыми escape-последовательностями."""
    return ''.join(char if char.isprintable() else '\\u%04x' % ord(char) for char in str(value))


def strict_json(raw):
    """Разобрать JSON из строки или байтов.

    NaN, Infinity и переполнение числа вызывают ValueError.

    Схема проверяется отдельно; повторные ключи JSON здесь не отклоняются.
    """
    value = json.loads(raw)
    json.dumps(value, allow_nan=False, ensure_ascii=False).encode('utf-8')
    return value


def contains_secret(value, secret):
    """Check decoded JSON values/keys as well as plain strings."""
    if not secret:
        return False
    if isinstance(value, str):
        return secret in value
    if isinstance(value, dict):
        return any(contains_secret(k, secret) or contains_secret(v, secret) for k, v in value.items())
    if isinstance(value, list):
        return any(contains_secret(v, secret) for v in value)
    return False


def fetch_vulners(cache, cvss_min=None, api_key=None, protected_secrets=()):
    """Получить одну страницу Vulners и сохранить ответ с метаданными в cache.

    При ожидаемой ошибке вернуть status=partial и описание в error. Повторных
    запросов и подстановки сохранённых данных нет. Поля bulletins и findings
    появляются только при успехе. Таймауты ограничивают подключение и ожидание
    данных, а не общее время запроса.
    """
    result = {'status': 'partial', 'mode': 'live_api', 'endpoint': ENDPOINT,
              'params': PARAMS, 'retrieved_at': datetime.now(timezone.utc).isoformat()}
    key = os.environ.get('VULNERS_API_KEY', '') if api_key is None else api_key
    secrets = tuple(value for value in (key, *protected_secrets) if value)
    try:
        with requests.Session() as session:
            session.trust_env = False  # Не брать настройки прокси из окружения и учётные данные из netrc.
            headers = {'Accept': 'application/json'}
            if key:
                headers['X-Api-Key'] = key
            response = session.get(ENDPOINT, params=PARAMS, headers=headers,
                                   timeout=(5, 30), allow_redirects=False)
        result['http_status'] = response.status_code
        if any(contains_secret(dict(response.headers), value) for value in secrets):
            raise ValueError('Response header contains secret; capture refused')
        result['content_type'] = response.headers.get('Content-Type', '')
        if response.status_code != 200:
            raise ValueError('HTTP ' + str(response.status_code))
        if 'application/json' not in result['content_type'].lower():
            raise ValueError('Ответ не application/json')
        if any(value.encode('utf-8') in response.content
               or contains_secret(strict_json(response.content), value) for value in secrets):
            raise ValueError('Ответ содержит секрет; сохранение запрещено')
        parsed = parse_vulners(response.content, cvss_min)
        result['sha256'] = hashlib.sha256(response.content).hexdigest()
        cache = Path(cache)
        check_output(cache, ['vulners.json', 'vulners.meta.json'])
        write_output(cache / 'vulners.json', response.content)
        write_output(cache / 'vulners.meta.json', json.dumps(dict(result, status='ok'), indent=2).encode('utf-8'))
        result.update(parsed)
        result['status'] = 'ok'
    except (requests.RequestException, OSError, ValueError) as error:
        result['error'] = type(error).__name__ if isinstance(error, requests.RequestException) else str(error)
    return result


def replay_vulners(cache, cvss_min=None):
    """Прочитать сохранённый ответ и метаданные из cache.

    Вернуть данные или status=partial с описанием ошибки в error.

    Новый запрос не выполняется: время получения и HTTP-статус относятся
    к сохранённому ответу. Метаданные и SHA256 позволяют проверить согласованность
    файлов, но не подтверждают, кто их создал.
    """
    result = {'status': 'partial', 'mode': 'offline_replay'}
    try:
        cache = Path(cache)
        raw = (cache / 'vulners.json').read_bytes()
        meta = strict_json((cache / 'vulners.meta.json').read_text(encoding='utf-8'))
        if (not isinstance(meta, dict) or meta.get('endpoint') != ENDPOINT
                or meta.get('mode') != 'live_api' or meta.get('status') != 'ok'
                or meta.get('python_requests_success', True) is not True
                or meta.get('transport', 'requests') != 'requests'
                or not isinstance(meta.get('content_type'), str)
                or 'application/json' not in meta['content_type'].lower()
                or not isinstance(meta.get('params'), dict)
                or type(meta['params'].get('skip')) is not int
                or type(meta['params'].get('size')) is not int
                or type(meta.get('http_status')) is not int
                or meta.get('params') != PARAMS or meta.get('http_status') != 200
                or not isinstance(meta.get('retrieved_at'), str)
                or meta.get('sha256') != hashlib.sha256(raw).hexdigest()):
            raise ValueError('Не совпадают происхождение или SHA256 сохранённого ответа')
        if datetime.fromisoformat(meta['retrieved_at']).tzinfo is None:
            raise ValueError('Время capture должно содержать часовой пояс')
        parsed = parse_vulners(raw, cvss_min)
        # Берём только перечисленные метаданные запроса, остальные поля не переносим.
        result.update({key: meta[key] for key in
                       ('endpoint', 'params', 'http_status', 'retrieved_at', 'sha256', 'content_type')})
        result.update(parsed)
        result.update(status='ok', mode='offline_replay', capture_mode=meta['mode'])
    except (OSError, ValueError) as error:
        result['error'] = str(error)
    return result


def parse_vulners(raw, cvss_min=None):
    """Разобрать страницу JSON и выделить уникальные бюллетени и findings.

    Пустая страница с правильной структурой допустима. Недоступные записи
    учитываются в coverage и page_quality. Совпадающие записи с одним ID
    объединяются; разные записи с одним ID вызывают ValueError.
    CVSS берётся из cvss3.cvssV3, а при отсутствии оценки — из cvss
    с явно указанной версией 3.0 или 3.1.
    """
    cvss_min = CVSS_V3_MIN if cvss_min is None else cvss_min
    body = strict_json(raw)
    page = body.get('result') if isinstance(body, dict) else None
    if (not isinstance(page, dict) or type(page.get('total')) is not int
            or page['total'] < 0 or not isinstance(page.get('references'), dict)
            or not isinstance(page.get('totalByType'), dict)):
        raise ValueError('Нет данных или неверный envelope Vulners v4')
    totals = list(page['totalByType'].values())
    if any(type(n) is not int or n < 0 for n in totals) or sum(totals) != page['total']:
        raise ValueError('Неверные totals Vulners')
    bulletins = {}
    seen = {}
    raw_count = 0
    missing_count = 0
    for kind, bucket in page['references'].items():
        if (not isinstance(bucket, list) or kind not in page['totalByType']
                or len(bucket) > page['totalByType'][kind]):
            raise ValueError('Неверная коллекция references')
        for doc in bucket:
            raw_count += 1
            if not isinstance(doc, dict) or not isinstance(doc.get('id'), str) or not doc['id']:
                raise ValueError('Нет ID бюллетеня')
            if doc.get('type', kind if doc.get('missing') is True else None) != kind:
                raise ValueError('type не совпадает с коллекцией')
            if doc['id'] in seen and seen[doc['id']] != doc:
                raise ValueError('Conflicting duplicate bulletin ID')
            seen[doc['id']] = doc
            if doc.get('missing') is True:
                missing_count += 1
                continue
            cvss3 = doc.get('cvss3')
            if cvss3 is not None and not isinstance(cvss3, dict):
                raise ValueError('cvss3 должен быть object/null')
            metric = (cvss3 or {}).get('cvssV3')
            if metric is not None and not isinstance(metric, dict):
                raise ValueError('cvssV3 должен быть object/null')
            metric = metric or {}
            metric_path = 'cvss3.cvssV3.baseScore'
            summary = doc.get('cvss')
            if doc.get('title') is not None and not isinstance(doc['title'], str):
                raise ValueError('title должен быть string/null')
            if (metric.get('baseScore') is not None and isinstance(summary, dict)
                    and summary.get('version') == metric.get('version')
                    and summary.get('score') is not None and summary['score'] != metric['baseScore']):
                raise ValueError('Противоречивые CVSS одной версии')
            # API может вернуть оценку v3 прямо в поле cvss.
            # Используем её только при явно указанной версии 3.0 или 3.1.
            if metric.get('baseScore') is None and isinstance(summary, dict) and summary.get('version') in ('3.0', '3.1'):
                metric = {'baseScore': summary.get('score'), 'version': summary['version'],
                          'vectorString': summary.get('vector'), 'source': summary.get('source')}
                metric_path = 'cvss.score'
            score = metric.get('baseScore')
            if score is not None and (type(score) not in (int, float) or not 0 <= score <= 10
                                      or metric.get('version') not in ('3.0', '3.1')):
                raise ValueError('Некорректный CVSS v3 score/version')
            vector = metric.get('vectorString')
            if vector is not None:
                validate_cvss_vector(vector, metric.get('version'))
            bulletins[doc['id']] = {
                'id': doc['id'], 'type': doc.get('type'), 'title': doc.get('title'),
                'cvss3_score': score, 'cvss3_version': metric.get('version'),
                'cvss3_vector': metric.get('vectorString'),
                'score_vector_consistency': 'not_checked',
                'metric_path': metric_path,
                'metric_source': metric.get('source'),
                'cvelist': doc.get('cvelist'), 'published': doc.get('published'),
                'cvss_summary': doc.get('cvss'),
                'privateArea': doc.get('privateArea'), 'disclaimer': doc.get('disclaimer')}
    if raw_count > min(page['total'], PARAMS['size']):
        raise ValueError('Страница превышает total/size до удаления missing и дубликатов')
    rows = list(bulletins.values())
    # Запись с missing занимает место на странице, но её содержимое недоступно.
    # По ней нельзя судить об отсутствии угроз.
    coverage = ('available' if rows else 'unavailable' if missing_count else
                'empty' if page['total'] == 0 else 'empty_page')
    by_type = {}
    for row in rows:
        by_type.setdefault(row['type'], []).append(row['id'])
    scores = [row['cvss3_score'] for row in rows if row['cvss3_score'] is not None]
    research_case = {'query_cve': PARAMS['id'],
                     'bulletin_ids_by_type': {k: sorted(v) for k, v in sorted(by_type.items())},
                     'threshold_sensitivity': {str(t): sum(s >= t for s in scores) for t in (7, 9, 10)},
                     'next_check': 'Проверить наличие компонента, затронутую версию и исправление поставщика; не запускать exploit.',
                     'selection_bias': 'first page, ascending bulletin ID; not random or newest'}
    return {'total': page['total'], 'scope': 'first_page_only', 'bulletins': rows,
            'coverage': coverage, 'totalByType': page['totalByType'], 'research_case': research_case,
            'page_quality': {'raw_positions': raw_count, 'missing_positions': missing_count,
                             'duplicate_positions': raw_count - len(seen),
                             'available_unique': len(rows), 'unknown_scores': len(rows) - len(scores),
                             'unknown_metric_sources': sum(not row['metric_source'] for row in rows)},
            'findings': [row for row in rows if row['cvss3_score'] is not None and row['cvss3_score'] >= cvss_min]}


def validate_cvss_vector(vector, version):
    """Проверить формат вектора CVSS 3.0/3.1.

    При ошибке вызвать ValueError, иначе вернуть None.

    Все базовые метрики обязательны; временные и контекстные можно не указывать.
    Балл по вектору не пересчитывается, поэтому их соответствие не проверяется.
    """
    base = {'AV': 'NALP', 'AC': 'LH', 'PR': 'NLH', 'UI': 'NR',
            'S': 'UC', 'C': 'NLH', 'I': 'NLH', 'A': 'NLH'}
    allowed = dict(base, E='XUPFH', RL='XOTWU', RC='XURC', CR='XLMH', IR='XLMH', AR='XLMH')
    allowed.update({'M' + key: 'X' + values for key, values in base.items()})
    if (version not in ('3.0', '3.1') or not isinstance(vector, str)
            or not vector.startswith('CVSS:' + version + '/')):
        raise ValueError('CVSS vector не соответствует версии')
    metrics = {}
    for token in vector.split('/')[1:]:
        pair = token.split(':')
        if (len(pair) != 2 or pair[0] not in allowed or pair[0] in metrics
                or len(pair[1]) != 1 or pair[1] not in allowed[pair[0]]):
            raise ValueError('Некорректная метрика CVSS vector')
        metrics[pair[0]] = pair[1]
    if not base.keys() <= metrics.keys():
        raise ValueError('Не все Base-метрики CVSS заданы')


def load_suricata(path, severities=None):
    """Прочитать UTF-8 EVE JSONL целиком; вернуть счётчики, findings и triage.

    records считает события alert, records_read — все непустые записи JSONL.
    Проверяются severity 1/2/3, IP-адреса, SID и текст сигнатуры,
    но не вся схема EVE. Пустой файл допустим. Ошибки данных вызывают
    ValueError, ошибки чтения — OSError.
    """
    severities = SURICATA_SEVERITIES if severities is None else severities
    records = [(number, strict_json(line)) for number, line in enumerate(
        Path(path).read_bytes().decode('utf-8').split('\n'), 1) if line.strip()]
    alerts = []
    for line_number, row in records:
        if not isinstance(row, dict) or not isinstance(row.get('event_type'), str):
            raise ValueError('Некорректная запись EVE')
        if row['event_type'] != 'alert':
            continue
        alert = row.get('alert')
        if (not isinstance(alert, dict) or type(alert.get('severity')) is not int
                or alert['severity'] not in (1, 2, 3)
                or not all(isinstance(row.get(k), str) and row[k] for k in ('src_ip', 'dest_ip'))
                or not isinstance(alert.get('signature'), str) or not alert['signature'].strip()
                or type(alert.get('signature_id')) is not int or alert['signature_id'] < 0):
            raise ValueError('Некорректные поля alert')
        if row.get('timestamp') is not None and not isinstance(row['timestamp'], str):
            raise ValueError('timestamp должен быть string/null')
        ip_address(row['src_ip'])
        ip_address(row['dest_ip'])
        alerts.append(dict(row, _line_number=line_number))
    if not alerts:
        return {'records': 0, 'records_read': len(records), 'non_alert_records': len(records),
                'severity_counts': {}, 'findings': [], 'triage_by_src': [],
                'threshold_sensitivity': {'severity_1': 0, 'severity_1_2': 0, 'severity_1_2_3': 0}}
    df = pd.json_normalize(alerts)
    counts = df['alert.severity'].value_counts().sort_index()
    findings = []
    for row in df[df['alert.severity'].isin(severities)].to_dict('records'):
        findings.append({'src_ip': row['src_ip'], 'dest_ip': row['dest_ip'],
                         'line_number': row['_line_number'],
                         'signature_id': row['alert.signature_id'],
                         # Pandas может заменить отсутствующее поле на NaN; в JSON сохраняем null.
                         'timestamp': row.get('timestamp') if pd.notna(row.get('timestamp')) else None,
                         'signature': row['alert.signature'], 'severity': row['alert.severity']})
    groups = {}
    for row in findings:
        group = groups.setdefault(row['src_ip'], {'src_ip': row['src_ip'], 'selected_alerts': 0,
                                  'highest_priority': row['severity'], 'signature_ids': []})
        group['selected_alerts'] += 1
        group['highest_priority'] = min(group['highest_priority'], row['severity'])
        if row['signature_id'] is not None:
            group['signature_ids'].append(row['signature_id'])
    for group in groups.values():
        group['signature_ids'] = sorted(set(group['signature_ids']))
    # Сортируем группы для разбора. Сам по себе IP в списке не означает атакующего.
    triage = sorted(groups.values(), key=lambda g: (g['highest_priority'], -g['selected_alerts'], g['src_ip']))
    return {'records': len(df), 'records_read': len(records), 'non_alert_records': len(records) - len(df),
            'severity_counts': {str(k): int(v) for k, v in counts.items()},
            'findings': findings, 'triage_by_src': triage,
            'threshold_sensitivity': {'severity_1': int(counts.get(1, 0)),
                                     'severity_1_2': int(counts.get(1, 0) + counts.get(2, 0)),
                                     'severity_1_2_3': len(df)}}


def validate_eve_provenance(meta, records_read):
    """Проверить описание происхождения данных и число записей JSONL.

    При успехе вернуть None, при несоответствии — вызвать ValueError.
    Эта проверка не подтверждает подлинность источника. SHA256 в отчёте
    вычисляется по текущему файлу и не сверяется с доверенным эталоном.
    """
    fields = ('source', 'commit', 'license', 'transform', 'representativeness')
    if (not isinstance(meta, dict)
            or not all(isinstance(meta.get(k), str) and meta[k].strip() for k in fields)
            or type(meta.get('records')) is not int or meta['records'] != records_read):
        raise ValueError('Некорректная provenance EVE или несовпадение records')


def load_enrichment(path):
    """Read normalized exact-CVE metadata; verify local byte consistency."""
    result = {'status': 'partial', 'mode': 'offline_metadata', 'records': {}}
    try:
        path = Path(path)
        raw = path.read_bytes()
        body = strict_json(raw)
        if (not isinstance(body, dict) or type(body.get('schema_version')) is not int
                or body['schema_version'] != 1 or not isinstance(body.get('records'), list)
                or body.get('provenance_file') != 'provenance.json'):
            raise ValueError('Invalid enrichment envelope')
        if path.is_symlink() or (path.parent / 'provenance.json').is_symlink():
            raise ValueError('Linked enrichment input')
        provenance = strict_json((path.parent / body['provenance_file']).read_bytes())
        if (not isinstance(provenance, dict) or not isinstance(provenance.get('method'), str)
                or not provenance['method'].strip()):
            raise ValueError('Missing provenance method')
        files = provenance.get('files')
        if isinstance(files, dict):
            entries = [(name, value.get('sha256') if isinstance(value, dict) else value) for name, value in files.items()]
        elif isinstance(files, list) and all(isinstance(v, dict) for v in files):
            entries = [(v.get('path'), v.get('sha256')) for v in files]
        else:
            raise ValueError('Invalid provenance files')
        seen = set()
        for name, digest in entries:
            if (not isinstance(name, str) or not name or Path(name).is_absolute()
                    or '..' in Path(name).parts or name == 'provenance.json'
                    or not isinstance(digest, str) or not re.fullmatch('[a-f0-9]{64}', digest)):
                raise ValueError('Invalid provenance file entry')
            target = path.parent / name
            if (target.resolve() in seen or not target.resolve().is_relative_to(path.parent.resolve())
                    or any(p.is_symlink() for p in (target, *target.parents))):
                raise ValueError('Linked/duplicate/outside provenance file')
            seen.add(target.resolve())
            if hashlib.sha256(target.read_bytes()).hexdigest() != digest:
                raise ValueError('Enrichment SHA256 mismatch')
        if path.resolve() not in seen:
            raise ValueError('Metadata missing from provenance manifest')
        records = {}
        fields = {'cve_id', 'base_score', 'cvss_version', 'vector', 'metric_source', 'source_url', 'retrieved_at'}
        for row in body['records']:
            if (not isinstance(row, dict) or not fields <= row.keys()
                    or not isinstance(row['cve_id'], str)
                    or not re.fullmatch(r'CVE-[0-9]{4}-[0-9]{4,}', row['cve_id'])
                    or row['cve_id'] in records):
                raise ValueError('Invalid or duplicate exact CVE record')
            score = row['base_score']
            if row['cvss_version'] not in (None, '3.0', '3.1'):
                raise ValueError('Only exact CVE-level v3 metrics or unknown are accepted')
            if score is not None and (type(score) not in (int, float) or not 0 <= score <= 10
                    or row['cvss_version'] not in ('3.0', '3.1')
                    or not isinstance(row['metric_source'], str) or not row['metric_source'].strip()):
                raise ValueError('Invalid CVE-level v3 metric')
            if row['vector'] is not None:
                validate_cvss_vector(row['vector'], row['cvss_version'])
            if (not isinstance(row['source_url'], str)
                    or urlsplit(row['source_url']).scheme != 'https' or not urlsplit(row['source_url']).hostname
                    or not isinstance(row['retrieved_at'], str)
                    or datetime.fromisoformat(row['retrieved_at']).tzinfo is None):
                raise ValueError('Invalid CVE source URL/time')
            records[row['cve_id']] = dict(row, score_vector_consistency='not_checked')
        result.update(status='ok', records=records,
                      provenance=provenance, sha256=hashlib.sha256(raw).hexdigest())
    except (OSError, ValueError) as error:
        result['error'] = str(error)
    return result


RISK_LEVELS = ('low', 'medium', 'high', 'critical')


def assess_risk(technical, joined):
    """Educational priority, not probability: R=min(10, .8*T+2*J)."""
    score = None if technical is None or joined is None else min(10, 0.8 * technical + 2 * joined)
    level = None if score is None else ('low' if score < 4 else 'medium' if score < 7 else 'high' if score < 9 else 'critical')
    return {'risk_score': score, 'risk_level': level,
            'assessment_status': 'insufficient_data' if score is None else 'assessed'}


def risk_actions(level):
    """Unexecuted action plans: local logging or DEMO; never contact addresses."""
    kinds = {'low': ['log'], 'medium': ['manual_review'], 'high': ['notify'],
             'critical': ['notify', 'block_candidate'], None: ['resolve_missing_data']}
    return [{'kind': kind, 'mode': 'local_log' if kind == 'log' else 'console_demo',
             'executed': False} for kind in kinds[level]]


def correlate(eve, api, enrichment, eve_ok=True):
    """One threat per selected EVE line or bulletin ID, never per join edge.

    J confirms identifiers only. Bulletin scores never become CVE scores.
    Mutate selected findings to keep their scores/evidence next to source fields.
    """
    available = enrichment['status'] == 'ok' and eve_ok
    metadata = enrichment.get('records', {}) if available else {}
    links = {}
    matched = 0
    for row in eve['findings']:
        cves = sorted(set(re.findall(r'(?<![\w-])CVE-[0-9]{4}-[0-9]{4,}(?![\w-])', row['signature'])))
        evidence = [dict(metadata[cve], eve_line=row['line_number'], signature_id=row['signature_id'])
                    for cve in cves if cve in metadata]
        scores = [item['base_score'] for item in evidence if item['base_score'] is not None]
        severity = {1: 8, 2: 5, 3: 2}[row['severity']]
        cvss = max(scores) if scores else None
        technical = max(severity, cvss) if cvss is not None else severity
        joined = int(bool(evidence)) if available else None
        row.update(assess_risk(technical, joined), threat_id='eve:' + str(row['line_number']),
                   extracted_cves=cves, evidence=evidence,
                   factors={'S': severity, 'C': cvss, 'T': technical, 'J': joined},
                   assessment_reason='exact_cve_match' if evidence else 'no_exact_match_in_available_metadata' if available else 'source_unavailable')
        if evidence:
            matched += 1
            for item in evidence:
                links.setdefault(item['cve_id'], []).append(row['line_number'])
    for row in api.get('findings', []):
        cves = row.get('cvelist')
        cves = cves if isinstance(cves, list) else []
        evidence = [{'cve_id': cve, 'eve_lines': links[cve], 'bulletin_id': row['id']}
                    for cve in sorted({c for c in cves if isinstance(c, str) and c in links})]
        joined = int(bool(evidence)) if available else None
        score = row['cvss3_score']
        row.update(assess_risk(score, joined), threat_id='bulletin:' + row['id'], evidence=evidence,
                   factors={'S': None, 'C': score, 'T': score, 'J': joined},
                   assessment_reason='bulletin_own_cvss_not_transferred_to_cves')
    return {'policy_version': 1, 'formula': 'min(10, 0.8*T + 2*J)',
            'severity_policy': {'1': 8, '2': 5, '3': 2},
            'unit': 'one selected EVE line or unique selected bulletin ID; not attack frequency',
            'factor_note': 'T=max(S, exact CVE CVSS) for EVE; own CVSS for bulletin. J=identifier linkage, not exploitation.',
            'matched_eve_records': matched,
            'threat_count': len(eve['findings']) + len(api.get('findings', []))}


def settings(parser, argv, base):
    """CLI > explicit config > defaults. Config paths use its parent, CLI uses cwd."""
    parser.add_argument('--config', type=Path)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument('--replay', type=Path, help='Replay directory; legacy compatible')
    mode.add_argument('--live', action='store_true', help='Explicitly request the fixed Vulners metadata API')
    parser.add_argument('--output', type=Path)
    parser.add_argument('--eve', '--logs', type=Path)
    parser.add_argument('--eve-provenance', type=Path)
    parser.add_argument('--enrichment', type=Path)
    parser.add_argument('--cvss-min', type=float)
    args = parser.parse_args(argv)
    if not args.config and not args.replay and not args.live:
        args.config = base / 'config.example.json'
    values = {'replay': base / 'data/vulners', 'output': base / 'output',
              'eve': base / 'data/wrccdc-safe.eve.jsonl',
              'eve_provenance': base / 'data/wrccdc-safe.provenance.json',
              'cvss_min': CVSS_V3_MIN, 'suricata_severities': list(SURICATA_SEVERITIES),
              'enrichment': None, 'api_key': ''}
    if args.config:
        config = strict_json(args.config.read_bytes())
        if not isinstance(config, dict) or set(config) - set(values):
            raise ValueError('Invalid configuration fields')
        for key in ('replay', 'output', 'eve', 'eve_provenance', 'enrichment'):
            if key not in config:
                continue
            value = config[key]
            if value is None and key in ('replay', 'enrichment'):
                continue
            if not isinstance(value, str) or not value.strip() or '\x00' in value:
                raise ValueError('Invalid configuration path')
            config[key] = args.config.resolve().parent / value
        values.update(config)
    for key in ('replay', 'output', 'eve', 'eve_provenance', 'enrichment', 'cvss_min'):
        if getattr(args, key) is not None:
            values[key] = getattr(args, key)
    if args.live:
        values['replay'] = None
    score = values['cvss_min']
    severities = values['suricata_severities']
    if type(score) not in (int, float) or not 0 <= score <= 10:
        raise ValueError('Invalid CVSS threshold')
    if (not isinstance(severities, list) or not severities
            or any(type(v) is not int or v not in (1, 2, 3) for v in severities)
            or len(set(severities)) != len(severities)):
        raise ValueError('Invalid severity policy')
    if not isinstance(values['api_key'], str):
        raise ValueError('Invalid API key type')
    return type(args)(**values, config_path=args.config)


def propagate_log_error(record):
    """Keep logging emit failures on the controlled error path, never stderr tracebacks."""
    error = sys.exc_info()[1]
    if error is not None:
        raise error


def main(argv=None):
    """Обработать argv, сохранить JSON/PNG; вернуть 0 при ok, 2 при partial.

    При ошибке пути или записи отчёт может остаться неполным. argparse
    завершает процесс при --help и неверных аргументах. Неожиданные ошибки
    передаются вызывающему коду.
    """
    # Если консоль не поддерживает символ, выводим escape-последовательность.
    # Это позволяет сохранить JSON и PNG без ошибки кодировки в консоли.
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, 'reconfigure'):
            stream.reconfigure(errors='backslashreplace')
    import argparse
    import matplotlib
    matplotlib.use('Agg')
    import matplotlib.pyplot as plt

    base = Path(__file__).resolve().parent
    parser = argparse.ArgumentParser(description=__doc__)
    try:
        args = settings(parser, argv, base)
        inputs = [value for value in (args.replay, args.config_path, args.eve,
                  args.eve_provenance, args.enrichment.parent if args.enrichment else None) if value is not None]
        check_output(args.output, ['report.json', 'severity.png', 'risk-levels.png', 'monitor.log'], inputs)
        if not args.replay:
            check_output(args.output / 'cache', ['vulners.json', 'vulners.meta.json'], inputs)
    except (OSError, ValueError) as error:
        print('Configuration/output rejected:', type(error).__name__, '(check schema, paths and permissions)')
        return 2
    logger = logging.getLogger('monitor')
    logger.setLevel(logging.INFO)
    logger.propagate = False
    handler = None
    code = 2
    try:
        handler = logging.FileHandler(args.output / 'monitor.log', mode='w', encoding='utf-8')
        handler.handleError = propagate_log_error
        handler.setFormatter(logging.Formatter('%(asctime)s %(levelname)s %(message)s'))
        logger.addHandler(handler)
        logger.info('start')
        code = run_analysis(args, logger, plt)
        logger.info('finish exit=%s', code)
    except OSError as error:
        print('Output/log failure:', type(error).__name__)
        code = 2
    finally:
        if handler is not None:
            logger.removeHandler(handler)
            try:
                handler.close()
            except OSError as error:
                print('Log close failure:', type(error).__name__)
                code = 2
    return code


def run_analysis(args, logger, plt):
    """Isolate source faults, then correlate findings and produce local outputs."""
    data = args.eve
    eve = {'records': 0, 'severity_counts': {}, 'findings': []}
    eve_source = {'status': 'partial', 'mode': 'historical_sample'}
    try:
        eve = load_suricata(data, args.suricata_severities)
        provenance = strict_json(args.eve_provenance.read_text(encoding='utf-8'))
        validate_eve_provenance(provenance, eve['records_read'])
        eve_source.update(status='ok', provenance=provenance,
                          sha256=hashlib.sha256(data.read_bytes()).hexdigest())
    except (OSError, ValueError) as error:
        eve_source['error'] = str(error)
    api = replay_vulners(args.replay, args.cvss_min) if args.replay else fetch_vulners(
        args.output / 'cache', args.cvss_min, os.environ.get('VULNERS_API_KEY', args.api_key), (args.api_key,))
    enrichment = load_enrichment(args.enrichment) if args.enrichment else {'status': 'not_requested', 'records': {}}
    secrets = (args.api_key, os.environ.get('VULNERS_API_KEY', ''))
    if any(contains_secret([eve, eve_source], key) for key in secrets):
        eve = {'records': 0, 'severity_counts': {}, 'findings': []}
        eve_source = {'status': 'partial', 'mode': 'historical_sample', 'error': 'Secret-bearing input refused'}
    if any(contains_secret(api, key) for key in secrets):
        api = {'status': 'partial', 'mode': 'offline_replay' if args.replay else 'live_api',
               'error': 'Secret-bearing input refused'}
    if any(contains_secret(enrichment, key) for key in secrets):
        enrichment = {'status': 'partial', 'records': {}, 'error': 'Secret-bearing input refused'}
    risk = correlate(eve, api, enrichment, eve_source['status'] == 'ok')
    risk['counts_by_source'] = {}
    risk['unassessed_by_source'] = {}
    risk_messages = []
    for source, rows in [('suricata', eve['findings']), ('vulners', api.get('findings', []))]:
        risk['counts_by_source'][source] = {level: sum(r['risk_level'] == level for r in rows) for level in RISK_LEVELS}
        risk['unassessed_by_source'][source] = sum(r['risk_level'] is None for r in rows)
        for row in rows:
            row['risk_actions'] = risk_actions(row['risk_level'])
            if args.enrichment:
                message = console_text('DEMO risk ' + row['threat_id'] + ': ' + str(row['risk_level']) +
                                       ' -> ' + ', '.join(a['kind'] for a in row['risk_actions']))
                if row['risk_level'] == 'low':
                    logger.info('%s', message)
                    row['risk_actions'][0]['executed'] = True
                else:
                    risk_messages.append(message)
    risk['source_status'] = {'suricata': eve_source['status'], 'vulners': api['status'],
                             'enrichment': enrichment['status']}
    risk['coverage_status'] = ('not_requested' if not args.enrichment else
                               'complete' if all(s == 'ok' for s in risk['source_status'].values()) else 'partial')
    risk['status'] = ('not_requested' if not args.enrichment else
                      'insufficient_data' if risk['coverage_status'] != 'complete' or sum(risk['unassessed_by_source'].values()) else
                      'assessed' if risk['matched_eve_records'] else 'no_matches')
    logger.log(logging.INFO if enrichment['status'] in ('ok', 'not_requested') else logging.WARNING,
               'source enrichment status=%s', enrichment['status'])
    for name, source in [('suricata', eve_source), ('vulners', api)]:
        logger.log(logging.INFO if source['status'] == 'ok' else logging.WARNING,
                   'source %s status=%s findings=%s', name, source['status'],
                   len((eve if name == 'suricata' else api).get('findings', [])))
    actions = risk_messages
    # Legacy mode retains grouped messages; bonus mode uses per-finding risk policy.
    for row in eve.get('triage_by_src', []) if eve_source['status'] == 'ok' and not args.enrichment else []:
        actions.append('DEMO Suricata {src_ip}: выбранных alerts={selected_alerts}, '
                       'приоритет={highest_priority}; проверить контекст и разрешённость активности'.format(**row))
    if api.get('findings') and not args.enrichment:
        actions.append('DEMO Vulners ' + PARAMS['id'] + ': бюллетеней на уровне порога или выше=' +
                       str(len(api['findings'])) + '; проверить применимость и исправление поставщика')
    actions = [console_text(message) for message in actions]
    for message in actions:
        print(message)
        logger.info('%s', message)
    execution_status = 'ok' if api['status'] == eve_source['status'] == 'ok' else 'partial'
    if args.enrichment and risk['status'] == 'insufficient_data':
        execution_status = 'partial'
    report = {
        'status': execution_status,
        'generated_at': datetime.now(timezone.utc).isoformat(),
        'completion_note': 'Статус обработки, не полнота данных и не отсутствие угроз.',
        'sources': {'suricata': eve_source, 'vulners': api, 'enrichment': enrichment},
        'risk': risk,
        'limitations': ['Одна запись на signature_id: counts выборки, не частота атак.',
                        'IP исторические, актуальная вредоносность не установлена.',
                        'Vulners: первая страница связанных бюллетеней, не аудит компьютера.',
                        'Exact CVE linkage is metadata context, not proof of exploitation or vulnerable software.',
                        'Только console DEMO, без блокировки и внешних уведомлений.'],
        'thresholds': {'suricata_severity': args.suricata_severities, 'cvss_v3_min': args.cvss_min},
        'suricata': eve, 'actions': actions}
    report_bytes = json.dumps(report, ensure_ascii=False, indent=2, allow_nan=False).encode('utf-8')
    counts = eve['severity_counts']
    fig, ax = plt.subplots(figsize=(7, 4))
    if eve_source['status'] != 'ok':
        ax.text(0.5, 0.5, 'Suricata unavailable / invalid input', ha='center', transform=ax.transAxes)
    elif not counts:
        ax.text(0.5, 0.5, 'No alert records in sample', ha='center', transform=ax.transAxes)
    else:
        bars = ax.bar(list(counts), list(counts.values()), color='#4C72B0')
        ax.bar_label(bars, padding=3)
        ax.margins(y=0.15)
    ax.set(title='All alerts in input sample by severity',
           xlabel='Suricata severity (before finding selection)',
           ylabel='Sample records (not attack frequency)')
    ax.yaxis.set_major_locator(plt.MaxNLocator(integer=True))
    fig.tight_layout()
    image = BytesIO()
    fig.savefig(image, format='png', dpi=150)
    plt.close(fig)
    # Каждый файл заменяется атомарно, но сбой между записями может оставить
    # JSON и PNG от разных запусков или только один из файлов.
    try:
        write_output(args.output / 'severity.png', image.getvalue())
        fig, axes = plt.subplots(1, 2, figsize=(10, 4))
        for ax, source in zip(axes, ('suricata', 'vulners')):
            bars = ax.bar(RISK_LEVELS, [risk['counts_by_source'][source][level] for level in RISK_LEVELS],
                          color=['#55A868', '#E1B13C', '#DD8452', '#C44E52'])
            ax.bar_label(bars, padding=3)
            ax.margins(y=0.15)
            ax.set_ylim(0, max(1, max(risk['counts_by_source'][source].values()) * 1.15))
            ax.set(title=source + ': unassessed=' + str(risk['unassessed_by_source'][source]),
                   ylabel='Selected records, not attack frequency')
            ax.yaxis.set_major_locator(plt.MaxNLocator(integer=True))
        fig.suptitle('Educational review priority of selected historical records')
        fig.tight_layout()
        risk_image = BytesIO()
        fig.savefig(risk_image, format='png', dpi=150)
        plt.close(fig)
        write_output(args.output / 'risk-levels.png', risk_image.getvalue())
        write_output(args.output / 'report.json', report_bytes)
    except (OSError, ValueError) as error:
        print('Output write failure:', type(error).__name__)
        return 2
    print('Статус:', report['status'], '| Vulners:', console_text(api.get('error', api['mode'])))
    return 0 if report['status'] == 'ok' else 2


if __name__ == '__main__':
    raise SystemExit(main())