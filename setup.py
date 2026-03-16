# setup.py
from setuptools import setup
from Cython.Build import cythonize

setup(
    name='cert_extract',
    ext_modules=cythonize("cert_extract.py", language_level=3),
    zip_safe=False,
)