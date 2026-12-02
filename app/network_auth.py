"""Network forms honor request-local trusted-IP authentication, not a login bypass cookie."""
import hmac
import secrets


def authorized(request):
    return bool(request.session.get('user') or getattr(request.state, 'ip_authenticated', False))


def form_token(request):
    if authorized(request):
        return request.session.setdefault('network_csrf', secrets.token_urlsafe(32))
    return ''


def require(request, csrf):
    if not authorized(request):
        raise ValueError('Administrator login or allowed trusted-network access required')
    expected = request.session.get('network_csrf', '')
    if not expected or not isinstance(csrf, str) or not hmac.compare_digest(expected.encode(), csrf.encode()):
        raise ValueError('Invalid form token; refresh this page and try again')
