"""Public release: the original HTML archives are not redistributed."""
from pathlib import Path

from evidence import HERE, sha256

OMITTED = {
    'stage4/sources/NSG.html':
        'fda5f7e6b877c709ef752b85340058a68ecb3dbb4d0fcf0ff9c6d3f4caab0bf5',
    'stage4/sources/PATH.html':
        '1f9fc77ec4a67a7810ed076ab4f82dd9c4b8a784bb8d018c83155715a2fe615a',
    'stage4/sources/EFFECTIVE.html':
        'ed2eb79df45cf347a63f99ce4bad1280764e56925dafe4d8552b99207b70d96a',
    'stage4/sources/TLS.html':
        '7727c504b9f14d5837f32542e37c0d23454d6d742983e42be0e175ca350cf128',
    'stage4/sources/LOG.html':
        'd0d471e340cad3583fb5ca5b989adecb1a467676451448168f1e1e90e004c4f7',
    'stage4/sources/RISK.html':
        'f090e711a83d89a630008e7f20e224991fa3176ff91890a91735339c6498a0c9',
    'stage4/sources/TLS_CONFIG.html':
        'aa95b3fd01e0ff413d0a6db9412a837895e76c0aed20b4766f000b71e801b614',
}


def source_status(path, expected):
    path = Path(path)
    if path.exists():
        if sha256(path) != expected:
            raise ValueError("Source snapshot changed")
        return "snapshot_verified"
    relative = path.relative_to(HERE).as_posix()
    if OMITTED.get(relative) != expected:
        raise ValueError("Source snapshot missing")
    return "archive_not_bundled"
