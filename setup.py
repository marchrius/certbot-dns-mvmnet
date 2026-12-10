#!/usr/bin/env python
from setuptools import find_packages, setup

with open('README.md') as f:
    long_description = f.read()

setup(
    name='certbot-dns-mvmnet',
    version='0.1.0',
    description='MVMNET DNS Authenticator plugin for Certbot',
    long_description=long_description,
    long_description_content_type='text/markdown',
    url='https://github.com/marchrius/certbot-dns-mvmnet',
    author='Matteo Gaggiano',
    license='Apache License 2.0',
    python_requires='>=3.10',
    classifiers=[
        'Environment :: Plugins',
        'Intended Audience :: System Administrators',
        'License :: OSI Approved :: Apache Software License',
        'Operating System :: POSIX :: Linux',
        'Programming Language :: Python :: 3',
        'Topic :: Internet :: WWW/HTTP',
        'Topic :: Security',
        'Topic :: System :: Installation/Setup',
        'Topic :: System :: Networking',
        'Topic :: System :: Systems Administration',
        'Topic :: Utilities',
    ],
    packages=find_packages(),
    install_requires=['certbot>=2.0', 'requests'],
    entry_points={
        'certbot.plugins': [
            'dns-mvmnet = certbot_dns_mvmnet.dns_mvmnet:Authenticator',
        ],
    },
)
