"""Intentional negative control for the protected qualification branch only."""

from trustchain import __version__


def test_installed_version():
    assert __version__ == "0.0.0"
