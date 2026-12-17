"""Positive control for the protected qualification branch only."""

from importlib.metadata import version

from trustchain import __version__


def test_installed_version():
    assert __version__ == version("trustchain")
