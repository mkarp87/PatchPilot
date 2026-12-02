"""Check whether a container's image tag has a newer digest in its registry - without pulling.

Compares the registry's current digest for the tag (HEAD on the manifest) with the RepoDigests of
the image the container is running. Works anonymously for public images on Docker Hub, GHCR,
lscr.io, quay.io, etc. Private registries come back as 'unknown'.
"""
import re
import threading
import time

import httpx

ACCEPT = ", ".join([
    "application/vnd.oci.image.index.v1+json",
    "application/vnd.docker.distribution.manifest.list.v2+json",
    "application/vnd.docker.distribution.manifest.v2+json",
    "application/vnd.oci.image.manifest.v1+json",
])
_tokens: dict = {}
_tok_lock = threading.Lock()


def parse_ref(ref: str):
    """'nginx' -> ('registry-1.docker.io', 'library/nginx', 'latest', 'docker.io/library/nginx')"""
    digest = None
    if "@" in ref:
        ref, digest = ref.split("@", 1)
    first, _, rest = ref.partition("/")
    if rest and ("." in first or ":" in first or first == "localhost"):
        registry, path = first, rest
    else:
        registry, path = "docker.io", ref
    tag = "latest"
    if ":" in path.rsplit("/", 1)[-1]:
        path, tag = path.rsplit(":", 1)
    if registry == "docker.io" and "/" not in path:
        path = "library/" + path
    api_host = "registry-1.docker.io" if registry == "docker.io" else registry
    return api_host, path, tag, f"{registry}/{path}", digest


def _norm_repo(r: str) -> str:
    return parse_ref(r)[3]


def _token(challenge: str, client: httpx.Client):
    params = dict(re.findall(r'(\w+)="([^"]*)"', challenge))
    realm = params.pop("realm", None)
    if not realm:
        return None
    key = (realm, params.get("scope"))
    with _tok_lock:
        tok = _tokens.get(key)
        if tok and tok[1] > time.time():
            return tok[0]
    r = client.get(realm, params=params, timeout=15)
    r.raise_for_status()
    data = r.json()
    token = data.get("token") or data.get("access_token")
    with _tok_lock:
        _tokens[key] = (token, time.time() + min(int(data.get("expires_in", 300)), 300) - 30)
    return token


def remote_digest(image_ref: str):
    host, path, tag, _, _ = parse_ref(image_ref)
    url = f"https://{host}/v2/{path}/manifests/{tag}"
    with httpx.Client(follow_redirects=True) as client:
        r = client.head(url, headers={"Accept": ACCEPT}, timeout=15)
        if r.status_code == 401 and "bearer" in r.headers.get("www-authenticate", "").lower():
            tok = _token(r.headers["www-authenticate"], client)
            r = client.head(url, headers={"Accept": ACCEPT, "Authorization": f"Bearer {tok}"}, timeout=15)
        if r.status_code != 200:
            raise RuntimeError(f"registry returned HTTP {r.status_code}")
        return r.headers.get("docker-content-digest")


def image_status(image_ref: str, repo_digests: list):
    """Returns (status, remote_digest). status: current | outdated | pinned | local | unknown"""
    if image_ref.startswith("sha256:") or "@sha256:" in image_ref:
        return "pinned", None
    if not repo_digests:
        return "local", None  # built locally / never pulled from a registry
    try:
        rd = remote_digest(image_ref)
    except Exception:  # noqa: BLE001
        return "unknown", None
    if not rd:
        return "unknown", None
    want = _norm_repo(image_ref)
    local = {d.split("@", 1)[1] for d in repo_digests if "@" in d and _norm_repo(d) == want}
    if not local:  # repo name normalisation mismatch - fall back to any digest
        local = {d.split("@", 1)[1] for d in repo_digests if "@" in d}
    return ("current" if rd in local else "outdated"), rd
