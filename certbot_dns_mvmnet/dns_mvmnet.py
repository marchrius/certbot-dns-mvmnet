"""DNS Authenticator for MVMNET."""

import hashlib
import logging

import requests
from certbot import errors
from certbot.plugins import dns_common

logger = logging.getLogger(__name__)

DEFAULT_API_URL = 'https://api.mvmnet.com/api/1.0'


class Authenticator(dns_common.DNSAuthenticator):
    """DNS Authenticator for MVMNET.

    Fulfills a dns-01 challenge by creating, and subsequently removing,
    TXT records through the MVMNET API.
    """

    description = ('Obtain certificates using a DNS TXT record '
                   '(if you are using MVMNET for DNS).')

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.credentials = None

    @classmethod
    def add_parser_arguments(cls, add, default_propagation_seconds=120):  # pylint: disable=arguments-differ
        super().add_parser_arguments(add, default_propagation_seconds)
        add('credentials', help='MVMNET credentials INI file.')

    def more_info(self):  # pylint: disable=missing-function-docstring
        return ('This plugin configures a DNS TXT record to respond to a dns-01 '
                'challenge using the MVMNET API.')

    def _setup_credentials(self):
        self.credentials = self._configure_credentials(
            'credentials',
            'MVMNET credentials INI file',
            {
                'application-id': 'MVMNET API application_id',
                'application-key': 'MVMNET API application_key',
                'application-seed': 'MVMNET API application_seed',
            },
        )

    def _perform(self, domain, validation_name, validation):
        self._get_mvmnet_client().add_txt_record(domain, validation_name, validation)

    def _cleanup(self, domain, validation_name, validation):
        self._get_mvmnet_client().del_txt_record(domain, validation_name, validation)

    def _get_mvmnet_client(self):
        return _MvmnetClient(
            self.credentials.conf('application-id'),
            self.credentials.conf('application-key'),
            self.credentials.conf('application-seed'),
            self.credentials.conf('api-url') or DEFAULT_API_URL,
        )


class _MvmnetClient:
    """Encapsulates all communication with the MVMNET API."""

    def __init__(self, app_id, app_key, app_seed, api_url=DEFAULT_API_URL):
        self.app_id = app_id
        self.app_key = app_key
        self.app_seed = app_seed
        self.api_url = api_url.rstrip('/')

    def add_txt_record(self, domain, record_name, record_content):
        """Add a TXT record `record_name` with value `record_content`."""
        zone = self._find_zone(domain)
        self._request('POST', 'dns/zone/record', json={
            'domain': zone,
            'rtype': 'TXT',
            'ldata': _relative_name(record_name, zone),
            'rdata': record_content,
        })
        logger.debug('Added TXT record %s in zone %s', record_name, zone)

    def del_txt_record(self, domain, record_name, record_content):
        """Remove the TXT record `record_name` with value `record_content`.

        Failures are only logged: cleanup must not break certificate issuance.
        """
        try:
            zone = self._find_zone(domain)
            recs = self._request('GET', 'dns/zone', params={'domain': zone})['recs']
            host = record_name.rstrip('.') + '.'
            ids = [r['id'] for r in recs
                   if r.get('type') == 'TXT' and r.get('host') == host
                   and r.get('value', '').strip('"') == record_content]
            if not ids:
                logger.warning('TXT record %s not found, remove it manually', record_name)
                return
            for rec_id in ids:
                self._request('DELETE', 'dns/zone/record',
                              params={'domain': zone, 'id': rec_id})
        except errors.PluginError as e:
            logger.warning('Unable to remove TXT record %s: %s', record_name, e)

    def _find_zone(self, domain):
        """Return the zone in the MVMNET account that contains `domain`."""
        last_error = None
        for guess in dns_common.base_domain_name_guesses(domain):
            try:
                info = self._request('GET', 'domain/info', params={'domain': guess})
            except errors.PluginError as e:
                last_error = e
                continue
            if info and info.get('domain_idn') == guess:
                return guess
        raise errors.PluginError(
            'Unable to find a MVMNET zone for {0} ({1})'.format(domain, last_error))

    def _request(self, method, endpoint, params=None, json=None):
        # The API expects literal '+' separators: sha1("id+key+METHOD+seed")
        signature = hashlib.sha1(
            '+'.join([self.app_id, self.app_key, method, self.app_seed]).encode()).hexdigest()
        headers = {'X-Mvm-Application': self.app_id, 'X-Mvm-Signature': signature}
        url = '{0}/{1}'.format(self.api_url, endpoint)
        try:
            resp = requests.request(method, url, params=params, json=json,
                                    headers=headers, timeout=30)
            body = resp.json()
        except (requests.RequestException, ValueError) as e:
            raise errors.PluginError('MVMNET {0} {1} failed: {2}'.format(method, endpoint, e))
        if body.get('code') != 200:
            raise errors.PluginError('MVMNET {0} {1}: {2} {3}'.format(
                method, endpoint, body.get('code'), body.get('message')))
        return body.get('data')


def _relative_name(record_name, zone):
    """`_acme-challenge.www.example.com` in `example.com` -> `_acme-challenge.www`"""
    return record_name.rstrip('.')[:-len(zone) - 1]
