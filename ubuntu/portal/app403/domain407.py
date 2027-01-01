"""D407 public transport only. Signed names and WebAuthn RP IDs stay unchanged."""
LEGACY_SITE = 'fg-beta.example.invalid:8443'
OFFICIAL_SITE = 'play.fronchguard.net.ar'
PUBLIC_HOSTS = frozenset((LEGACY_SITE, OFFICIAL_SITE))


def public_host(env):
    return env.get('REMOTE_ADDR') == '127.0.0.1' and env.get('HTTP_HOST') in PUBLIC_HOSTS


def browser_origin(env):
    return public_host(env) and env.get('HTTP_ORIGIN') == 'https://' + env['HTTP_HOST']


def native_transport(env):
    return public_host(env) and 'HTTP_ORIGIN' not in env and 'HTTP_COOKIE' not in env


def reject(env, start):
    start('403 Forbidden', [('Content-Length', '0'), ('Cache-Control', 'no-store')])
    return [b'']


def public_app(site, players, native):
    """Each listener pins one host. Never derive it from forwarding headers."""
    if site not in PUBLIC_HOSTS:
        raise ValueError('unknown listener')
    def app(env, start):
        path = env.get('PATH_INFO', '')
        if not public_host(env) or env['HTTP_HOST'] != site:
            return reject(env, start)
        if path.startswith(native.prefix):
            if (not native_transport(env) or env.get('REQUEST_METHOD') != 'POST'
                    or path[len(native.prefix):] not in native.ops):
                return reject(env, start)
            return native(env, start)
        if path == '/central/players24':
            if not browser_origin(env) or env.get('REQUEST_METHOD') != 'POST':
                return reject(env, start)
        elif not (path in ('/', '/central', '/central/', '/central/panel.css',
                           '/central/players24.js') or path.startswith('/central/descargar/')):
            return reject(env, start)
        elif env.get('REQUEST_METHOD') not in ('GET','HEAD') or (
                'HTTP_ORIGIN' in env and not browser_origin(env)):
            return reject(env, start)
        return players(env, start)
    return app
