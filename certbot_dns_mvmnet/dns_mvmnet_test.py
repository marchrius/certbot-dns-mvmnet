"""Tests for certbot_dns_mvmnet.dns_mvmnet"""

import hashlib
import unittest
from unittest import mock

from certbot import errors
from certbot.compat import os
from certbot.plugins import dns_test_common
from certbot.plugins.dns_test_common import DOMAIN
from certbot.tests import util as test_util

from certbot_dns_mvmnet.dns_mvmnet import Authenticator, _MvmnetClient

APP_ID, APP_KEY, APP_SEED = 'app-id', 'app-key', 'app-seed'
API_URL = 'https://api.example.test/api/1.0'


class AuthenticatorTest(test_util.TempDirTestCase, dns_test_common.BaseAuthenticatorTest):

    def setUp(self):
        super().setUp()
        path = os.path.join(self.tempdir, 'mvmnet.ini')
        dns_test_common.write({'mvmnet_application_id': APP_ID,
                               'mvmnet_application_key': APP_KEY,
                               'mvmnet_application_seed': APP_SEED}, path)
        self.config = mock.MagicMock(mvmnet_credentials=path,
                                     mvmnet_propagation_seconds=0)
        self.auth = Authenticator(self.config, 'mvmnet')
        self.mock_client = mock.MagicMock()
        self.auth._get_mvmnet_client = mock.MagicMock(return_value=self.mock_client)  # pylint: disable=protected-access

    @test_util.patch_display_util()
    def test_perform(self, _):
        self.auth.perform([self.achall])
        self.mock_client.add_txt_record.assert_called_once_with(
            DOMAIN, '_acme-challenge.' + DOMAIN, mock.ANY)

    @test_util.patch_display_util()
    def test_cleanup(self, _):
        self.auth._attempt_cleanup = True  # pylint: disable=protected-access
        self.auth.perform([self.achall])
        self.auth.cleanup([self.achall])
        self.mock_client.del_txt_record.assert_called_once_with(
            DOMAIN, '_acme-challenge.' + DOMAIN, mock.ANY)

    def test_default_api_url(self):
        self.auth._setup_credentials()  # pylint: disable=protected-access
        del self.auth._get_mvmnet_client  # pylint: disable=protected-access
        self.assertEqual(self.auth._get_mvmnet_client().api_url,  # pylint: disable=protected-access
                         'https://api.mvmnet.com/api/1.0')


def _resp(code=200, data=None, message='OK'):
    r = mock.MagicMock()
    r.json.return_value = {'version': '1.0', 'code': code, 'message': message, 'data': data}
    return r


class MvmnetClientTest(unittest.TestCase):
    """Fake API: account owns `example.com`, zone holds one TXT record."""

    def setUp(self):
        self.client = _MvmnetClient(APP_ID, APP_KEY, APP_SEED, API_URL + '/')
        self.recs = [
            {'id': '1', 'type': 'A', 'host': 'example.com.', 'value': '1.2.3.4'},
            {'id': '2', 'type': 'TXT', 'host': '_acme-challenge.www.example.com.',
             'value': '"other"'},
            {'id': '3', 'type': 'TXT', 'host': '_acme-challenge.www.example.com.',
             'value': '"token"'},
        ]
        patcher = mock.patch('requests.request', side_effect=self._fake_api)
        self.request = patcher.start()
        self.addCleanup(patcher.stop)

    def _fake_api(self, method, url, params=None, json=None, headers=None, timeout=None):  # pylint: disable=unused-argument,too-many-arguments
        endpoint = url[len(API_URL) + 1:]
        if endpoint == 'domain/info':
            if params['domain'] == 'example.com':
                return _resp(data={'id': '42', 'domain_idn': 'example.com'})
            return _resp(404, [], 'Not Found')
        if endpoint == 'dns/zone':
            return _resp(data={'recs': self.recs})
        return _resp(data=[])

    def _calls(self, method):
        return [c for c in self.request.call_args_list if c.args[0] == method]

    def test_add_txt_record(self):
        self.client.add_txt_record('www.example.com', '_acme-challenge.www.example.com', 'token')
        post = self._calls('POST')
        self.assertEqual(len(post), 1)
        self.assertEqual(post[0].args[1], API_URL + '/dns/zone/record')
        self.assertEqual(post[0].kwargs['json'], {
            'domain': 'example.com', 'rtype': 'TXT',
            'ldata': '_acme-challenge.www', 'rdata': 'token'})
        sig = hashlib.sha1((APP_ID + APP_KEY + 'POST' + APP_SEED).encode()).hexdigest()
        self.assertEqual(post[0].kwargs['headers'],
                         {'X-Mvm-Application': APP_ID, 'X-Mvm-Signature': sig})

    def test_add_txt_record_unknown_zone(self):
        with self.assertRaises(errors.PluginError):
            self.client.add_txt_record('foo.org', '_acme-challenge.foo.org', 'token')

    def test_add_txt_record_api_error(self):
        self.request.side_effect = lambda *a, **kw: _resp(401, [], 'Authentication failed')
        with self.assertRaisesRegex(errors.PluginError, 'Authentication failed'):
            self.client.add_txt_record('example.com', '_acme-challenge.example.com', 'token')

    def test_del_txt_record_deletes_only_matching_value(self):
        self.client.del_txt_record('www.example.com', '_acme-challenge.www.example.com', 'token')
        delete = self._calls('DELETE')
        self.assertEqual(len(delete), 1)
        self.assertEqual(delete[0].kwargs['params'], {'domain': 'example.com', 'id': '3'})

    def test_del_txt_record_not_found(self):
        self.client.del_txt_record('www.example.com', '_acme-challenge.www.example.com', 'nope')
        self.assertEqual(self._calls('DELETE'), [])

    def test_del_txt_record_error_is_not_raised(self):
        self.request.side_effect = lambda *a, **kw: _resp(500, [], 'boom')
        self.client.del_txt_record('example.com', '_acme-challenge.example.com', 'token')


if __name__ == '__main__':
    unittest.main()
