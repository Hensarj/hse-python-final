"""Учебный мониторинг: историческая выборка EVE и связанные бюллетени Vulners."""
import json
import os
import sys
import hashlib
import tempfile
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

    names содержит имена файлов без пути, inputs — каталоги входных данных.

    Обычные файлы можно перезаписывать. Небезопасный путь вызывает ValueError,
    ошибка файловой системы — OSError. Подмена каталогов другим процессом
    во время проверки здесь не учитывается.
    """
    directory = Path(directory).absolute()
    for parent in (directory, *directory.parents):
        if parent.is_symlink():
            raise ValueError('Output path содержит symlink')
    for source in (Path(__file__).resolve().parent / 'data', *inputs):
        if directory.resolve().is_relative_to(Path(source).resolve()):
            raise ValueError('Output пересекается с каталогом входных данных')
    for name in names:
        target = directory / name
        if target.is_symlink() or (target.exists() and
                (not target.is_file() or target.stat().st_nlink != 1)):
            raise ValueError('Небезопасный output target: ' + str(target))
    directory.mkdir(parents=True, exist_ok=True)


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


def fetch_vulners(cache):
    """Получить одну страницу Vulners и сохранить ответ с метаданными в cache.

    При ожидаемой ошибке вернуть status=partial и описание в error. Повторных
    запросов и подстановки сохранённых данных нет. Поля bulletins и findings
    появляются только при успехе. Таймауты ограничивают подключение и ожидание
    данных, а не общее время запроса.
    """
    result = {'status': 'partial', 'mode': 'live_api', 'endpoint': ENDPOINT,
              'params': PARAMS, 'retrieved_at': datetime.now(timezone.utc).isoformat()}
    try:
        with requests.Session() as session:
            session.trust_env = False  # Не брать настройки прокси из окружения и учётные данные из netrc.
            headers = {'Accept': 'application/json'}
            if os.environ.get('VULNERS_API_KEY'):
                headers['X-Api-Key'] = os.environ['VULNERS_API_KEY']
            response = session.get(ENDPOINT, params=PARAMS, headers=headers,
                                   timeout=(5, 30), allow_redirects=False)
        result['http_status'] = response.status_code
        result['content_type'] = response.headers.get('Content-Type', '')
        if response.status_code != 200:
            raise ValueError('HTTP ' + str(response.status_code))
        if 'application/json' not in result['content_type'].lower():
            raise ValueError('Ответ не application/json')
        key = os.environ.get('VULNERS_API_KEY')
        if key and key.encode('utf-8') in response.content:
            raise ValueError('Ответ содержит секрет; сохранение запрещено')
        parsed = parse_vulners(response.content)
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


def replay_vulners(cache):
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
        parsed = parse_vulners(raw)
        # Берём только перечисленные метаданные запроса, остальные поля не переносим.
        result.update({key: meta[key] for key in
                       ('endpoint', 'params', 'http_status', 'retrieved_at', 'sha256', 'content_type')})
        result.update(parsed)
        result.update(status='ok', mode='offline_replay', capture_mode=meta['mode'])
    except (OSError, ValueError) as error:
        result['error'] = str(error)
    return result


def parse_vulners(raw):
    """Разобрать страницу JSON и выделить уникальные бюллетени и findings.

    Пустая страница с правильной структурой допустима. Недоступные записи
    учитываются в coverage и page_quality. Совпадающие записи с одним ID
    объединяются; разные записи с одним ID вызывают ValueError.
    CVSS берётся из cvss3.cvssV3, а при отсутствии оценки — из cvss
    с явно указанной версией 3.0 или 3.1.
    """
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
            'findings': [row for row in rows if row['cvss3_score'] is not None and row['cvss3_score'] >= CVSS_V3_MIN]}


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


def load_suricata(path):
    """Прочитать UTF-8 EVE JSONL целиком; вернуть счётчики, findings и triage.

    records считает события alert, records_read — все непустые записи JSONL.
    Проверяются severity 1/2/3, IP-адреса, SID и текст сигнатуры,
    но не вся схема EVE. Пустой файл допустим. Ошибки данных вызывают
    ValueError, ошибки чтения — OSError.
    """
    records = [strict_json(line) for line in Path(path).read_bytes().decode('utf-8').split('\n') if line.strip()]
    alerts = []
    for row in records:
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
        alerts.append(row)
    if not alerts:
        return {'records': 0, 'records_read': len(records), 'non_alert_records': len(records),
                'severity_counts': {}, 'findings': [], 'triage_by_src': [],
                'threshold_sensitivity': {'severity_1': 0, 'severity_1_2': 0, 'severity_1_2_3': 0}}
    df = pd.json_normalize(alerts)
    counts = df['alert.severity'].value_counts().sort_index()
    findings = []
    for row in df[df['alert.severity'].isin(SURICATA_SEVERITIES)].to_dict('records'):
        findings.append({'src_ip': row['src_ip'], 'dest_ip': row['dest_ip'],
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
    parser.add_argument('--replay', type=Path, help='Каталог ранее сохранённого реального requests-ответа')
    parser.add_argument('--output', type=Path, default=base / 'output')
    args = parser.parse_args(argv)
    try:
        inputs = [value for value in (args.replay,) if value is not None]
        check_output(args.output, ['report.json', 'severity.png'], inputs)
    except (OSError, ValueError) as error:
        print('Ошибка output:', console_text(error))
        return 2
    data = base / 'data/wrccdc-safe.eve.jsonl'
    eve = {'records': 0, 'severity_counts': {}, 'findings': []}
    eve_source = {'status': 'partial', 'mode': 'historical_sample'}
    try:
        eve = load_suricata(data)
        provenance = strict_json((base / 'data/wrccdc-safe.provenance.json').read_text(encoding='utf-8'))
        validate_eve_provenance(provenance, eve['records_read'])
        eve_source.update(status='ok', provenance=provenance,
                          sha256=hashlib.sha256(data.read_bytes()).hexdigest())
    except (OSError, ValueError) as error:
        eve_source['error'] = str(error)
    api = replay_vulners(args.replay) if args.replay else fetch_vulners(args.output / 'cache')
    actions = []
    # Выводим одно уведомление на группу; отдельные findings и ID остаются в JSON.
    for row in eve.get('triage_by_src', []) if eve_source['status'] == 'ok' else []:
        actions.append('DEMO Suricata {src_ip}: выбранных alerts={selected_alerts}, '
                       'приоритет={highest_priority}; проверить контекст и разрешённость активности'.format(**row))
    if api.get('findings'):
        actions.append('DEMO Vulners ' + PARAMS['id'] + ': бюллетеней на уровне порога или выше=' +
                       str(len(api['findings'])) + '; проверить применимость и исправление поставщика')
    actions = [console_text(message) for message in actions]
    for message in actions:
        print(message)
    execution_status = 'ok' if api['status'] == eve_source['status'] == 'ok' else 'partial'
    report = {
        'status': execution_status,
        'generated_at': datetime.now(timezone.utc).isoformat(),
        'completion_note': 'Статус обработки, не полнота данных и не отсутствие угроз.',
        'sources': {'suricata': eve_source, 'vulners': api},
        'limitations': ['Одна запись на signature_id: counts выборки, не частота атак.',
                        'IP исторические, актуальная вредоносность не установлена.',
                        'Vulners: первая страница связанных бюллетеней, не аудит компьютера.',
                        'Источники анализируются независимо; CVE не сопоставляется с EVE.',
                        'Только console DEMO, без блокировки и внешних уведомлений.'],
        'thresholds': {'suricata_severity': list(SURICATA_SEVERITIES), 'cvss_v3_min': CVSS_V3_MIN},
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
    ax.set(title='WRCCDC 2018: sample alerts by severity', xlabel='Suricata severity',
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
        write_output(args.output / 'report.json', report_bytes)
    except (OSError, ValueError) as error:
        print('Ошибка записи:', console_text(error))
        return 2
    print('Статус:', report['status'], '| Vulners:', console_text(api.get('error', api['mode'])))
    return 0 if report['status'] == 'ok' else 2


if __name__ == '__main__':
    raise SystemExit(main())