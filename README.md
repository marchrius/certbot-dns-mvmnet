certbot-dns-mvmnet
==================

[MVMNET](https://www.mvmnet.com) DNS Authenticator plugin for [Certbot](https://certbot.eff.org/).

Completes a `dns-01` challenge by creating a TXT record in the domain's MVMNET DNS
zone through the [MVMNET API](https://api.mvmnet.com/api/1.0/documentation/),
and removes it afterwards.

Installation
------------

```
pip install certbot-dns-mvmnet
```

Requires Python >= 3.10 and Certbot >= 2.0. Check that Certbot sees the plugin:

```
$ certbot plugins --text
...
* dns-mvmnet
Description: Obtain certificates using a DNS TXT record (if you are using MVMNET
for DNS).
...
```

Credentials
-----------

Get `application_id`, `application_key` and `application_seed` from MVMNET and
store them in an INI file:

```ini
# /etc/letsencrypt/mvmnet.ini
dns_mvmnet_application_id = your-application-id
dns_mvmnet_application_key = your-application-key
dns_mvmnet_application_seed = your-application-seed
# optional, defaults to https://api.mvmnet.com/api/1.0
# use https://api.mvmnet.com/ote/1.0 for the test environment
# dns_mvmnet_api_url = https://api.mvmnet.com/ote/1.0
```

Restrict its permissions, Certbot warns otherwise:

```
chmod 600 /etc/letsencrypt/mvmnet.ini
```

Arguments
---------

| Argument | Description |
|---|---|
| `--authenticator dns-mvmnet` | select this plugin |
| `--dns-mvmnet-credentials PATH` | path to the credentials INI file (required) |
| `--dns-mvmnet-propagation-seconds N` | seconds to wait for DNS propagation before validation (default: 120) |

Usage
-----

```
certbot certonly \
  --authenticator dns-mvmnet \
  --dns-mvmnet-credentials /etc/letsencrypt/mvmnet.ini \
  -d example.com -d '*.example.com'
```

The domain must be managed in the MVMNET account linked to the credentials.

Development
-----------

```
pip install -e . pytest
pytest certbot_dns_mvmnet
```

License
-------

Apache License 2.0, see [LICENSE](LICENSE). Originally based on
[certbot-dns-acmedns](https://github.com/pan-net-security/certbot-dns-acmedns) by DT Pan-Net s.r.o.
