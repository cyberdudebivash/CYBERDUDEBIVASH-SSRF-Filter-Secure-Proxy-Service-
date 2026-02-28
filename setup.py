from setuptools import setup, find_packages

setup(
    name='cyberdudebivash-ssrf-filter',
    version='1.0.0',
    packages=find_packages(),
    install_requires=[
        'requests>=2.32.0',
        'pyyaml>=6.0.1',
    ],
    entry_points={
        'console_scripts': [
            'cdb-ssrf-proxy = cyberdudebivash_ssrf_filter.secure_proxy:main',
        ],
    },
    author='Bivash Kumar (CyberDudeBivash)',
    description='Premium SSRF Filter + Secure Proxy Service',
    license='MIT',
)