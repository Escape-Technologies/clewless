#!/bin/sh
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
mkdir -p "$root/.cache"
network=
if [ "${1:-}" = "--self-test" ]; then network="--network=none"; fi
# The repository stays read-only. .cache is a second mount so verified results can be stored.
exec docker run --rm -i $network -v "$root:/src:ro" -v "$root/.cache:/src/.cache" -w /src python:3.13-alpine python - "$@" <<'PY'
import argparse
import concurrent.futures
import hashlib
import ipaddress
import json
import re
import sys
import threading
import time
import unicodedata
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from collections import Counter, defaultdict
from pathlib import Path

URL = re.compile(r'https?://[^\s<>"\]`]+')
ARXIV = re.compile(r'(?i)(?:arxiv\s*:\s*|arxiv\s+|arxiv\.org/(?:abs|pdf|html)/)(\d{4}\.\d{4,5}(?:v\d+)?)')
FENCE = re.compile(r'^[ \t]{0,3}(```+|~~~+)')
EXAMPLE_DOMAINS = ('example.com', 'example.org', 'example.net')
RESERVED_TLDS = {'example', 'test', 'invalid', 'localhost'}
ARXIV_INTERVAL = 3.0
HOST_INTERVAL = 0.3
locks = defaultdict(threading.Lock)
arxiv_lock = threading.Lock()
last = {}
cache = Path('.cache')

def normalize(s):
    return ' '.join(re.sub(r'[^\w\s]', ' ', unicodedata.normalize('NFKC', s).casefold()).split())

def host_of(url):
    host = urllib.parse.urlsplit(url).hostname
    return host.rstrip('.').lower() if host else ''

def illustrative(url):
    """Reserved examples, localhost and non-public addresses are not links to check."""
    host = host_of(url)
    if not host:
        return False
    if host == 'localhost' or host.endswith('.localhost'):
        return True
    labels = host.split('.')
    if labels[-1] in RESERVED_TLDS:
        return True
    for domain in EXAMPLE_DOMAINS:
        if host == domain or host.endswith('.' + domain):
            return True
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return (
        ip.is_private or ip.is_loopback or ip.is_link_local
        or ip.is_reserved or ip.is_unspecified or ip.is_multicast
    )

def is_arxiv(host):
    host = host.lower()
    return host == 'arxiv.org' or host.endswith('.arxiv.org')

def host_interval(host):
    return ARXIV_INTERVAL if is_arxiv(host) else HOST_INTERVAL

def pace_key(host):
    return 'arxiv' if is_arxiv(host) else host.lower()

def pace(host):
    """Wait so one key is queried at most once per its interval. Every arXiv host shares one key and one lock."""
    key = pace_key(host)
    gap = host_interval(host)
    lock = arxiv_lock if key == 'arxiv' else locks[key]
    with lock:
        delay = max(0, gap - (time.monotonic() - last.get(key, 0)))
        if delay:
            time.sleep(delay)
        last[key] = time.monotonic()

def extract(paths):
    urls, papers = set(), defaultdict(set)
    for path in paths:
        fenced = False
        fence_mark = ''
        for line in path.read_text(encoding='utf-8').splitlines():
            marker = FENCE.match(line)
            if marker:
                mark = marker.group(1)[0]
                if not fenced:
                    fenced = True
                    fence_mark = mark
                    continue
                if mark == fence_mark:
                    fenced = False
                    fence_mark = ''
                continue
            if fenced:
                continue
            for match in URL.finditer(line):
                url = match.group().rstrip('.,;:!?')
                depth = 0
                for index, char in enumerate(url):
                    if char == '(':
                        depth += 1
                    elif char == ')':
                        if depth == 0:
                            url = url[:index]
                            break
                        depth -= 1
                urls.add(url)
            ids = {re.sub(r'v\d+$', '', m.group(1), flags=re.I) for m in ARXIV.finditer(line)}
            # Bold bibliography titles are explicit titles; generic link labels are not.
            bold = re.match(r'^\s*[-*]\s+\*\*(.+?)\*\*', line)
            for ident in ids:
                papers[ident]
                if bold and len(ids) == 1:
                    papers[ident].add(bold.group(1))
    return sorted(urls), papers

def fetch(url, use_cache=True, read_body=False):
    key = cache / hashlib.sha256((url + str(read_body)).encode()).hexdigest()
    if use_cache and key.exists() and time.time() - key.stat().st_mtime < 86400:
        try:
            return json.loads(key.read_text())
        except (ValueError, OSError):
            pass
    host = host_of(url)
    result = None
    for attempt in range(3):
        pace(host)
        try:
            req = urllib.request.Request(url, headers={'User-Agent': 'clewless-research-link-check/1.0'})
            with urllib.request.urlopen(req, timeout=8) as response:
                end = response.geturl()
                original = urllib.parse.urlsplit(url)
                final = urllib.parse.urlsplit(end)
                if end != url and original.path not in ('', '/') and final.path in ('', '/'):
                    result = ['redirect-root', end, '']
                else:
                    result = ['ok', end, response.read(1024 * 1024).decode('utf-8', 'replace') if read_body else '']
        except urllib.error.HTTPError as error:
            result = ['http-' + str(error.code), url, '']
        except (OSError, ValueError) as error:
            result = ['error', str(error), '']
        # 429 and 503 are retried with backoff. Three tries, then the failure stands.
        if result[0] not in ('http-429', 'http-500', 'http-502', 'http-503', 'http-504', 'error'):
            break
        if attempt < 2:
            time.sleep(0.5 * (2 ** attempt))
    if use_cache and result and result[0] == 'ok':
        try:
            cache.mkdir(exist_ok=True)
            key.write_text(json.dumps(result))
        except OSError:
            pass
    return result

def skips(path):
    result = {}
    if path.exists():
        for number, line in enumerate(path.read_text().splitlines(), 1):
            if not line.strip() or line.lstrip().startswith('#'):
                continue
            parts = line.split('\t', 1)
            if len(parts) != 2 or not all(x.strip() for x in parts):
                raise ValueError(f'{path}:{number}: expected URL or arXiv id, tab, reason')
            result[parts[0].strip()] = parts[1].strip()
    return result

def launch_list(path):
    if not path.exists():
        return []
    rows = []
    for line in path.read_text().splitlines():
        line = line.strip()
        if line and not line.startswith('#'):
            rows.append(line)
    return rows

def check_launch_skips(skip, launches):
    """The skip list holds only post-launch URLs, each with a reason, and every post-launch URL is skipped."""
    extra = sorted(key for key in skip if key not in launches)
    missing = sorted(key for key in launches if key not in skip)
    if extra or missing:
        raise ValueError(
            'skip list must match docs/research/launch-urls.txt '
            f'(not post-launch: {extra}; missing a skip reason: {missing})'
        )

def paper_result(ident, titles, api='https://export.arxiv.org/api/query?id_list='):
    status, detail, body = fetch(api + urllib.parse.quote(ident), read_body=True)
    if status != 'ok':
        return status, detail
    try:
        root = ET.fromstring(body)
        entry = root.find('{http://www.w3.org/2005/Atom}entry')
        title = entry.findtext('{http://www.w3.org/2005/Atom}title') if entry is not None else None
        if not title or re.sub(r'v\d+$', '', entry.findtext('{http://www.w3.org/2005/Atom}id', '')).rsplit('/', 1)[-1] != ident:
            return 'arxiv-missing', ident
    except ET.ParseError:
        return 'arxiv-invalid', ident
    if not titles:
        return 'arxiv-title-uncited', ident
    mismatches = [t for t in titles if normalize(t) != normalize(title)]
    return ('arxiv-title-mismatch', f'{ident}: {mismatches} != {title}') if mismatches else ('ok', ident)

def main():
    parser = argparse.ArgumentParser(description='Check research URLs and arXiv titles; verified fetches are cached for one day under .cache/.')
    parser.add_argument('--report', action='store_true', help='report findings without a failing exit status')
    parser.add_argument('--self-test', action='store_true')
    group = parser.add_mutually_exclusive_group()
    group.add_argument('--file', type=Path)
    group.add_argument('--launch', action='store_true')
    args = parser.parse_args()
    if args.self_test:
        self_test()
        return 0
    paths = [args.file] if args.file else ([Path('docs/research/launch-urls.txt')] if args.launch else [Path('README.md'), *sorted(Path('docs/research').rglob('*.md'))])
    urls, papers = extract(paths)
    skip = skips(Path('docs/research/link-skips.tsv'))
    if not args.file:
        check_launch_skips(skip, launch_list(Path('docs/research/launch-urls.txt')))
    counts = Counter()
    jobs = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=24) as pool:
        for url in urls:
            if url in skip:
                counts['skipped'] += 1
                print(f'SKIP {url}: {skip[url]}', file=sys.stderr)
            elif illustrative(url):
                counts['illustrative'] += 1
            else:
                jobs.append((url, pool.submit(fetch, url)))
        for ident, titles in papers.items():
            if ident in skip:
                counts['skipped'] += 1
                print(f'SKIP arXiv:{ident}: {skip[ident]}', file=sys.stderr)
            else:
                jobs.append(('arXiv:' + ident, pool.submit(paper_result, ident, titles)))
        for label, future in jobs:
            result = future.result()
            category, detail = result[:2]
            counts[category] += 1
            if category != 'ok':
                print(f'{category}: {label}: {detail}', file=sys.stderr)
    print(f'URLs: {len(urls)}; arXiv IDs: {len(papers)}')
    for category in sorted(counts):
        print(f'{category}: {counts[category]}')
    failures = sum(n for category, n in counts.items() if category not in ('ok', 'skipped', 'illustrative'))
    print(f'failures: {failures}')
    return 0 if args.report or not failures else 1

def self_test():
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    import tempfile
    class Handler(BaseHTTPRequestHandler):
        calls = Counter()
        def log_message(self, *args): pass
        def do_GET(self):
            self.calls[self.path] += 1
            if self.path == '/redirect':
                self.send_response(302); self.send_header('Location', '/'); self.end_headers(); return
            if self.path == '/missing':
                self.send_error(404); return
            if self.path == '/rate':
                self.send_error(429); return
            if self.path == '/busy':
                self.send_error(503); return
            self.send_response(200); self.end_headers()
            self.wfile.write(b'<feed xmlns="http://www.w3.org/2005/Atom"><entry><id>https://arxiv.org/abs/1234.56789</id><title>Example: A Title</title></entry></feed>')
    server = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True); thread.start()
    base = f'http://127.0.0.1:{server.server_port}'
    try:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'input.md'
            path.write_text(f'- **Example: A Title** arXiv:1234.56789 [link]({base}/ok)\'s {base}/ok [balanced]({base}/a_(b))\'s\n')
            urls, papers = extract([path])
            assert urls == [base + '/a_(b)', base + '/ok'] and papers['1234.56789'] == {'Example: A Title'}
            assert fetch(base + '/missing', False)[0] == 'http-404'
            assert fetch(base + '/redirect', False)[0] == 'redirect-root'
            assert fetch(base + '/rate', False)[0] == 'http-429' and Handler.calls['/rate'] == 3
            assert fetch(base + '/busy', False)[0] == 'http-503' and Handler.calls['/busy'] == 3
            assert paper_result('1234.56789', {'example a title'}, base + '/api?') [0] == 'ok'
            assert paper_result('1234.56789', {'Wrong'}, base + '/api?') [0] == 'arxiv-title-mismatch'
            path.write_text('key\treason\n'); assert skips(path) == {'key': 'reason'}
            path.write_text('key\n')
            try: skips(path); raise AssertionError('missing skip reason accepted')
            except ValueError: pass
            check_launch_skips({'http://later.example': 'after launch'}, ['http://later.example'])
            try:
                check_launch_skips({'http://dead.example': 'rate limited'}, [])
                raise AssertionError('non-launch skip accepted')
            except ValueError:
                pass
            fenced = Path(directory) / 'fenced.md'
            fenced.write_text(
                'see https://github.com/visible/repo\n'
                '```sh\n'
                'curl https://github.com/hidden/repo\n'
                'arXiv:9999.99999\n'
                '```\n'
                '~~~\n'
                'https://github.com/also-hidden/repo\n'
                '~~~\n'
                'https://example.com/docs and https://escape.tech/y\n'
            )
            fenced_urls, fenced_papers = extract([fenced])
            assert 'https://github.com/hidden/repo' not in fenced_urls
            assert 'https://github.com/also-hidden/repo' not in fenced_urls
            assert 'https://github.com/visible/repo' in fenced_urls
            assert '9999.99999' not in fenced_papers
            for sample in (
                'http://example.com/a', 'https://www.example.org/b', 'http://a.b.example.net/c',
                'http://name.example/a', 'http://name.test', 'http://name.invalid', 'http://name.localhost',
                'http://localhost:8082/x', 'http://127.0.0.1:8090/', 'http://10.0.0.1/',
                'http://172.16.5.5/', 'http://192.168.1.9/a', 'http://169.254.169.254/latest',
                'http://[::1]/', 'http://[fc00::1]/', 'http://your-app.example/x',
            ):
                assert illustrative(sample), sample
            for sample in ('https://escape.tech/y', 'https://arxiv.org/abs/2410.20911', 'http://1.1.1.1/', 'http://172.32.0.1/', 'https://notexample.com/'):
                assert not illustrative(sample), sample
            assert host_interval('export.arxiv.org') == 3
            assert host_interval('arxiv.org') == 3
            assert host_interval('api.arxiv.org') == 3
            assert host_interval('github.com') == 0.3
            assert pace_key('export.arxiv.org') == pace_key('arxiv.org') == pace_key('api.arxiv.org') == 'arxiv'
            assert pace_key('github.com') == 'github.com'
            last.clear()
            last[pace_key('export.arxiv.org')] = time.monotonic()
            started = time.monotonic()
            pace('export.arxiv.org')
            assert time.monotonic() - started >= 2.9
            # Two arXiv hosts share the lock, so their requests cannot start together.
            last.clear()
            starts = []
            barrier = threading.Barrier(2)
            def record(host):
                barrier.wait()
                pace(host)
                starts.append(time.monotonic())
            threads = [threading.Thread(target=record, args=(host,)) for host in ('export.arxiv.org', 'arxiv.org')]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join()
            assert max(starts) - min(starts) >= 2.9
            global cache
            saved_cache = cache
            cache = Path(directory) / 'cache'
            try:
                assert fetch(base + '/ok', True)[0] == 'ok'
                seen = Handler.calls['/ok']
                assert fetch(base + '/ok', True)[0] == 'ok' and Handler.calls['/ok'] == seen
                assert any(cache.iterdir())
                assert fetch(base + '/missing', True)[0] == 'http-404'
                misses = Handler.calls['/missing']
                assert fetch(base + '/missing', True)[0] == 'http-404' and Handler.calls['/missing'] == misses + 1
            finally:
                cache = saved_cache
        print('self-test: ok')
    finally:
        server.shutdown(); server.server_close(); thread.join()

if __name__ == '__main__':
    try:
        sys.exit(main())
    except (OSError, ValueError) as error:
        print(error, file=sys.stderr)
        sys.exit(1)
PY
