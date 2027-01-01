
"""D409 RC8 static presentation adapter."""

from pathlib import Path
from central_web import HEADERS
import domain407 as domain

FILES = {
    '/': ('index.html', 'text/html'),
    '/index.html': ('index.html', 'text/html'),
    '/app.js': ('app.js', 'text/javascript'),
    '/style.css': ('style.css', 'text/css'),
    '/central': ('central/index.html', 'text/html'),
    '/central/': ('central/index.html', 'text/html'),
    '/central/index.html': ('central/index.html', 'text/html'),
    '/central/players24.js': ('central/players24.js', 'text/javascript'),
    '/assets/fg1.ico': ('assets/fg1.ico', 'image/x-icon'),
    '/assets/fg1-blue.svg': ('assets/fg1-blue.svg', 'image/svg+xml'),
    '/assets/hero.png': ('assets/hero.png', 'image/png'),
    '/assets/BarlowCondensed-Bold.ttf': (
        'assets/BarlowCondensed-Bold.ttf', 'font/ttf'),
    '/assets/BarlowCondensed-ExtraBold.ttf': (
        'assets/BarlowCondensed-ExtraBold.ttf', 'font/ttf'),
    '/assets/OFL.txt': ('assets/OFL.txt', 'text/plain'),
}

def compose(other, root, site):
    root = Path(root).resolve()
    if site != domain.OFFICIAL_SITE:
        raise ValueError('Unexpected site')

    static = {}

    for route, (name, mime) in FILES.items():
        path = root / name
        if path.resolve() != path or not path.is_file():
            raise ValueError(name)
        data = path.read_bytes()

        if mime.startswith('text/'):
            data.decode('utf-8')
            mime += '; charset=utf-8'

        static[route] = (data, mime)

    headers = [
        (k, v) for k, v in HEADERS
        if k.lower() != 'content-security-policy'
    ]

    headers += [
        ('Cross-Origin-Resource-Policy', 'same-origin'),
        ('Content-Security-Policy',
         "default-src 'none'; "
         "script-src 'self'; style-src 'self'; "
         "img-src 'self'; font-src 'self'; "
         "connect-src 'self'; object-src 'none'; "
         "frame-ancestors 'none'; base-uri 'none'; "
         "form-action 'none'")
    ]

    def app(env, start):
        if not domain.public_host(env) or env.get('HTTP_HOST') != site:
            return domain.reject(env, start)

        path = env.get('PATH_INFO', '')

        if path not in static:
            return other(env, start)

        method = env.get('REQUEST_METHOD')

        if method not in ('GET', 'HEAD'):
            return domain.reject(env, start)

        if 'HTTP_ORIGIN' in env and not domain.browser_origin(env):
            return domain.reject(env, start)

        if path == '/central':
            start('308 Permanent Redirect', headers + [
                ('Location', '/central/'),
                ('Content-Length', '0')
            ])
            return [b'']

        data, mime = static[path]

        start('200 OK', headers + [
            ('Content-Type', mime),
            ('Content-Length', str(len(data)))
        ])

        return [data if method == 'GET' else b'']

    return app
