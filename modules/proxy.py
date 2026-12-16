"""Explicit Werkzeug proxy handling for trusted client-address chains."""

from werkzeug.middleware.proxy_fix import ProxyFix


def configure_client_ip_proxy(wsgi_app, trusted_proxy_hops):
    """Trust only a configured X-Forwarded-For chain.

    A zero value preserves the socket peer address. Forwarded host, scheme,
    and prefix headers are deliberately never trusted here.
    """
    if not isinstance(trusted_proxy_hops, int) or trusted_proxy_hops < 0:
        raise ValueError("trusted_proxy_hops must be a non-negative integer")
    if trusted_proxy_hops == 0:
        return wsgi_app
    return ProxyFix(
        wsgi_app,
        x_for=trusted_proxy_hops,
        x_proto=0,
        x_host=0,
        x_prefix=0,
    )
