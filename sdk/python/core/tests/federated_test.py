import base64
import errno
import json
import logging
import os
import stat
import sys
import tempfile
import traceback
import unittest
import warnings
from unittest.mock import patch

import requests

from keeper_secrets_manager_core import SecretsManager, helpers, mock
from keeper_secrets_manager_core import core as core_module
from keeper_secrets_manager_core.configkeys import ConfigKeys
from keeper_secrets_manager_core.core import KSMCache
from keeper_secrets_manager_core.crypto import CryptoUtils
from keeper_secrets_manager_core.dto.payload import CreateOptions, EncryptedPayload, KSMHttpResponse, \
    TransmissionKey
from keeper_secrets_manager_core.exceptions import KeeperError, KeeperOidcError
from keeper_secrets_manager_core.keeper_globals import MAX_KEY_ROTATION_RETRIES, MAX_THROTTLE_RETRIES, \
    keeper_public_keys, logger_name
from keeper_secrets_manager_core.mock import MockConfig
from keeper_secrets_manager_core.storage import FileKeyValueStorage, InMemoryKeyValueStorage
from keeper_secrets_manager_core.utils import base64_to_bytes, bytes_to_string

IS_WINDOWS = sys.platform.startswith('win')
IS_ROOT = hasattr(os, 'geteuid') and os.geteuid() == 0

# A JWT-shaped token with parts that the leak checks look for
LEAK_HEADER = 'eyJhbGciOiJub25lIn0'
LEAK_PAYLOAD = 'eyJzdWIiOiJsZWFrLW1hcmtlci0xMjM0NSJ9'
LEAK_SIGNATURE = 'c2lnbmF0dXJlLWxlYWstbWFya2Vy'
LEAK_TOKEN = '.'.join((LEAK_HEADER, LEAK_PAYLOAD, LEAK_SIGNATURE))


def federated_dict(skip=(), **extra):
    """A federated client config as Commander writes it: no privateKey, authType oauth"""
    config = MockConfig.make_config(skip_list=['privateKey', 'clientKey'] + list(skip))
    config['authType'] = 'oauth'
    config.update(extra)
    return config


def federated_config(skip=(), **extra):
    return InMemoryKeyValueStorage(json.dumps(federated_dict(skip, **extra)))


class ReadOnlyFileStorage(FileKeyValueStorage):
    """A config file on a read-only mount (a Kubernetes Secret volume, for example): every save fails"""

    def save_storage(self, updated_config):
        raise OSError(errno.EROFS, 'Read-only file system', self.default_config_file_location)


class OtherPlaceStorage(FileKeyValueStorage):
    """A file storage that keeps its data in another file than default_config_file_location"""

    def __init__(self, real_path):
        super().__init__(real_path + '.not-used')
        self.real_path = real_path

    def read_storage(self):
        with open(self.real_path) as fh:
            return json.load(fh)

    def save_storage(self, updated_config):
        with open(self.real_path, 'w') as fh:
            json.dump(updated_config, fh)


class FakeHttpResponse:

    def __init__(self, status_code, content=b'', reason='OK'):
        self.status_code = status_code
        self.content = content
        self.reason = reason

    @property
    def text(self):
        return self.content.decode('utf-8', 'replace')


class Request:

    def __init__(self, url, transmission_key, encrypted):
        self.url = url
        self.transmission_key = transmission_key
        self.encrypted = encrypted

    @property
    def token(self):
        scheme, value = self.encrypted.authorization.split(' ')
        assert scheme == 'EncryptedBearer', scheme
        return bytes_to_string(CryptoUtils.decrypt_aes(base64_to_bytes(value), self.transmission_key.key))

    @property
    def payload(self):
        return json.loads(CryptoUtils.decrypt_aes(self.encrypted.encrypted_payload, self.transmission_key.key))


class Server:
    """A stub transport. It records each request and gives the replies in order.

    A reply is (status, body). The stub encrypts the JSON body of a 200 reply with the transmission key of the
    request. The body of another reply goes out as it is (a dict as JSON).
    """

    def __init__(self, *replies):
        self.replies = list(replies)
        self.requests = []

    def install(self, secrets_manager):
        secrets_manager.post_function = self
        return self

    def __call__(self, url, transmission_key, encrypted, verify_ssl_certs=True, proxy_url=None):
        self.requests.append(Request(url, transmission_key, encrypted))
        if not self.replies:
            raise AssertionError('the client sent more requests than the test expects')
        status, body = self.replies.pop(0)
        if callable(body):
            body = body()
        if status == 200:
            data = b'' if body is None else CryptoUtils.encrypt_aes(json.dumps(body).encode(), transmission_key.key)
            return KSMHttpResponse(200, data, FakeHttpResponse(200, data))
        if isinstance(body, dict):
            body = json.dumps(body)
        content = body.encode() if isinstance(body, str) else (body or b'')
        return KSMHttpResponse(status, content, FakeHttpResponse(status, content, 'Error'))


def records_reply(config, title='Federated Record'):
    """A get_secret reply with one record, encrypted with the app key of the config"""
    def body():
        response = mock.Response()
        response.add_record(title=title).field('login', 'fed-login')
        app_key = base64.urlsafe_b64decode(config.get(ConfigKeys.KEY_APP_KEY) + '==')
        return response.dump(secret=app_key)
    return 200, body


def key_reply(key_id):
    return 403, {'error': 'key', 'key_id': key_id}


THROTTLE_REPLY = (403, {'error': 'throttled', 'retry_after': 0})


class FederatedTestBase(unittest.TestCase):
    """Shared set-up. This class has no tests of its own."""

    def setUp(self):
        self.env = patch.dict(os.environ, {}, clear=False)
        self.env.start()
        for name in ('KSM_OIDC_TOKEN_FILE', 'KSM_OIDC_TOKEN', 'KSM_FEDERATED_TOKEN_FILE', 'KSM_FEDERATED_TOKEN',
                     'KSM_CONFIG', 'KSM_CONFIG_FILE', 'KSM_TOKEN', 'KSM_HOSTNAME', 'KSM_CONFIG_SKIP_MODE',
                     'KSM_CONFIG_SKIP_MODE_WARNING'):
            os.environ.pop(name, None)
        if IS_WINDOWS:
            # The file-mode check runs icacls on Windows. These tests are not about the file mode.
            os.environ['KSM_CONFIG_SKIP_MODE'] = 'TRUE'
        self.tmp = tempfile.TemporaryDirectory()
        self.sleep = patch('time.sleep')
        self.sleep.start()

    def tearDown(self):
        self.sleep.stop()
        self.tmp.cleanup()
        self.env.stop()
        logging.getLogger(logger_name).disabled = True

    def write_file(self, name, content, mode=0o600):
        path = os.path.join(self.tmp.name, name)
        with open(path, 'wb') as fh:
            fh.write(content if isinstance(content, bytes) else content.encode())
        os.chmod(path, mode)
        return path

    def config_file(self, config, name='federated-ksm-config.json', mode=0o600):
        return self.write_file(name, json.dumps(config), mode)

    @staticmethod
    def file_bytes(path):
        with open(path, 'rb') as fh:
            return fh.read()

    def run_once(self, **kwargs):
        """Construct a federated client, send one get_secrets, and return the token that it sent"""
        config = federated_config()
        secrets_manager = SecretsManager(config=config, **kwargs)
        server = Server(records_reply(config)).install(secrets_manager)
        secrets_manager.get_secrets()
        return server.requests[0].token

    def raised(self, error_type, function, *args, **kwargs):
        """The error that the call raises, with its traceback. assertRaises removes the traceback."""
        try:
            function(*args, **kwargs)
        except error_type as e:
            return e
        self.fail('%s was not raised' % error_type.__name__)

    def assert_refused(self, message, **kwargs):
        """Construct a federated client and check that its first request fails before anything is sent"""
        config = kwargs.pop('config', None) or federated_config()
        secrets_manager = SecretsManager(config=config, **kwargs)
        server = Server().install(secrets_manager)
        error = self.raised(KeeperOidcError, secrets_manager.get_secrets)
        self.assertIn(message, str(error))
        self.assertEqual([], server.requests)
        return error


class FederatedRequestTest(FederatedTestBase):

    def test_get_secrets_sends_encrypted_bearer(self):
        config = federated_config()
        secrets_manager = SecretsManager(config=config, oidc_token='header.payload.signature')
        server = Server(records_reply(config)).install(secrets_manager)

        records = secrets_manager.get_secrets()

        self.assertEqual(1, len(records))
        self.assertEqual('fed-login', records[0].field('login', single=True))
        request = server.requests[0]
        self.assertIsNone(request.encrypted.signature)
        self.assertEqual('header.payload.signature', request.token)
        self.assertEqual(config.get(ConfigKeys.KEY_CLIENT_ID), request.payload['clientId'])
        # A federated client never binds, so it never sends a public key and never gets a private key
        self.assertIsNone(request.payload.get('publicKey'))
        self.assertIsNone(config.get(ConfigKeys.KEY_PRIVATE_KEY))
        self.assertIsNone(config.get(ConfigKeys.KEY_CLIENT_KEY))

    def test_callable_token_is_called_for_every_request(self):
        tokens = iter(['h.token-1.s', 'h.token-2.s'])
        config = federated_config()
        secrets_manager = SecretsManager(config=config, oidc_token=lambda: next(tokens))
        server = Server(records_reply(config), records_reply(config)).install(secrets_manager)

        secrets_manager.get_secrets()
        secrets_manager.get_secrets()

        self.assertEqual(['h.token-1.s', 'h.token-2.s'], [r.token for r in server.requests])

    def test_token_file_is_reread_for_every_request(self):
        token_file = self.write_file('token', 'h.file-token-1.s\n')
        os.environ['KSM_OIDC_TOKEN_FILE'] = token_file
        config = federated_config()
        secrets_manager = SecretsManager(config=config)
        server = Server(records_reply(config), records_reply(config)).install(secrets_manager)

        secrets_manager.get_secrets()
        self.write_file('token', 'h.file-token-2.s')     # rotated, e.g. by the kubelet
        secrets_manager.get_secrets()

        self.assertEqual(['h.file-token-1.s', 'h.file-token-2.s'], [r.token for r in server.requests])

    def test_token_from_environment(self):
        os.environ['KSM_OIDC_TOKEN'] = 'h.env-token.s'
        self.assertEqual('h.env-token.s', self.run_once())

    def test_write_requests_send_encrypted_bearer(self):
        config = federated_config()
        secrets_manager = SecretsManager(config=config, oidc_token='h.write-token.s')
        server = Server(records_reply(config), (200, None), (200, None), (200, {'records': []})) \
            .install(secrets_manager)

        record = secrets_manager.get_secrets()[0]
        secrets_manager.save(record)
        secrets_manager.complete_transaction(record.uid)
        secrets_manager.delete_secret(record.uid)

        self.assertEqual(['get_secret', 'update_secret', 'finalize_secret_update', 'delete_secret'],
                         [r.url.rsplit('/', 1)[1] for r in server.requests])
        for request in server.requests:
            self.assertIsNone(request.encrypted.signature)
            self.assertEqual('h.write-token.s', request.token)

    def test_post_function_authorization_header(self):
        transmission_key = TransmissionKey('7', b'k' * 32, b'encrypted-key')
        captured = []

        class Rs:
            status_code = 200
            content = b''

        def fake_post(url, headers=None, **kwargs):
            captured.append(headers)
            return Rs()

        class DuckPayload:
            encrypted_payload = b'data'
            signature = b'sig'
            authorization = None

        with patch('requests.post', side_effect=fake_post):
            for encrypted in (EncryptedPayload(b'data', None, 'EncryptedBearer abc'),
                              EncryptedPayload(b'data', b'sig'), DuckPayload()):
                SecretsManager.post_function('https://h/api/rest/sm/v1/get_secret', transmission_key, encrypted)

        self.assertEqual('EncryptedBearer abc', captured[0]['Authorization'])
        self.assertEqual('Signature c2ln', captured[1]['Authorization'])
        self.assertEqual('Signature c2ln', captured[2]['Authorization'])

    def test_authorization_header_helper(self):
        self.assertEqual('EncryptedBearer abc', EncryptedPayload(b'data', None, 'EncryptedBearer abc')
                         .authorization_header())
        self.assertEqual('Signature c2ln', EncryptedPayload(b'data', b'sig').authorization_header())

    def test_custom_post_function_uses_the_header_helper(self):
        config = federated_config()
        server = Server(records_reply(config))
        headers = []

        def custom_post(url, transmission_key, encrypted, verify_ssl_certs=True, proxy_url=None):
            headers.append(encrypted.authorization_header())
            return server(url, transmission_key, encrypted)

        secrets_manager = SecretsManager(config=config, oidc_token='h.custom-token.s', custom_post_function=custom_post)
        secrets_manager.get_secrets()
        self.assertTrue(headers[0].startswith('EncryptedBearer '))
        self.assertEqual('h.custom-token.s', server.requests[0].token)

    def test_caching_post_function_sends_encrypted_bearer(self):
        os.environ['KSM_CACHE_DIR'] = self.tmp.name
        sent = []

        class Rs:
            status_code = 200
            content = b''

        def fake_post(url, headers=None, **kwargs):
            sent.append(headers)
            return Rs()

        secrets_manager = SecretsManager(config=federated_config(), oidc_token='h.cached-token.s',
                                         custom_post_function=KSMCache.caching_post_function)
        with patch('requests.post', side_effect=fake_post):
            self.assertEqual([], secrets_manager.get_secrets())
        self.assertTrue(sent[0]['Authorization'].startswith('EncryptedBearer '))

    def test_signed_client_unchanged(self):
        config = InMemoryKeyValueStorage(MockConfig.make_json())
        secrets_manager = SecretsManager(config=config)
        self.assertFalse(secrets_manager.is_federated())
        server = Server(records_reply(config)).install(secrets_manager)

        secrets_manager.get_secrets()

        self.assertIsNotNone(server.requests[0].encrypted.signature)
        self.assertIsNone(server.requests[0].encrypted.authorization)

    def test_oidc_token_with_a_signed_config_warns_and_signs(self):
        config = InMemoryKeyValueStorage(MockConfig.make_json())
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter('always')
            secrets_manager = SecretsManager(config=config, oidc_token='h.ignored.s')
        self.assertEqual(1, len([w for w in caught if 'ignores the token' in str(w.message)]))
        server = Server(records_reply(config)).install(secrets_manager)
        secrets_manager.get_secrets()
        self.assertIsNotNone(server.requests[0].encrypted.signature)

    def test_the_hostname_argument_applies_when_the_config_has_none(self):
        config = federated_config(skip=['hostname'])
        secrets_manager = SecretsManager(config=config, oidc_token='h.t.s', hostname='keepersecurity.eu')
        server = Server(records_reply(config)).install(secrets_manager)
        secrets_manager.get_secrets()
        self.assertTrue(server.requests[0].url.startswith('https://keepersecurity.eu/'))
        self.assertIsNone(config.get(ConfigKeys.KEY_HOSTNAME))

    def test_the_auth_type_is_read_for_each_request(self):
        config = InMemoryKeyValueStorage(MockConfig.make_json())
        with warnings.catch_warnings():
            warnings.simplefilter('ignore')
            secrets_manager = SecretsManager(config=config, oidc_token='h.t.s')
        server = Server(records_reply(config), records_reply(config)).install(secrets_manager)
        secrets_manager.get_secrets()
        config.set(ConfigKeys.KEY_AUTH_TYPE, 'oauth')
        secrets_manager.get_secrets()
        self.assertEqual(['Signature', 'EncryptedBearer'],
                         [r.encrypted.authorization_header().split(' ')[0] for r in server.requests])

    def test_the_old_option_name_is_gone(self):
        with self.assertRaises(TypeError):
            SecretsManager(config=federated_config(), federated_token='h.t.s')


class FederatedTokenSourceTest(FederatedTestBase):
    """The token sources and their order, the same as in the other KSM SDKs"""

    def test_oidc_token_option(self):
        self.assertEqual('h.option-token.s', self.run_once(oidc_token='h.option-token.s'))
        self.assertEqual('h.callable-token.s', self.run_once(oidc_token=lambda: 'h.callable-token.s'))

    def test_the_option_wins_over_both_variables(self):
        os.environ['KSM_OIDC_TOKEN_FILE'] = self.write_file('token', 'h.file-token.s')
        os.environ['KSM_OIDC_TOKEN'] = 'h.env-token.s'
        self.assertEqual('h.option-token.s', self.run_once(oidc_token='h.option-token.s'))

    def test_the_token_file_wins_over_the_token_variable(self):
        os.environ['KSM_OIDC_TOKEN'] = 'h.env-token.s'
        os.environ['KSM_OIDC_TOKEN_FILE'] = self.write_file('token', 'h.file-token.s')
        self.assertEqual('h.file-token.s', self.run_once())

    def test_an_unusable_token_file_does_not_fall_back_to_the_variable(self):
        os.environ['KSM_OIDC_TOKEN'] = 'h.env-token.s'
        for content in ('', '  \n', 'not-a-jwt'):
            os.environ['KSM_OIDC_TOKEN_FILE'] = self.write_file('token', content)
            self.assert_refused('KSM_OIDC_TOKEN_FILE')
        os.environ['KSM_OIDC_TOKEN_FILE'] = os.path.join(self.tmp.name, 'missing')
        self.assert_refused('The file named by KSM_OIDC_TOKEN_FILE does not exist')

    def test_a_blank_variable_counts_as_not_set(self):
        os.environ['KSM_OIDC_TOKEN_FILE'] = '   '
        os.environ['KSM_OIDC_TOKEN'] = 'h.env-token.s'
        self.assertEqual('h.env-token.s', self.run_once())
        os.environ['KSM_OIDC_TOKEN'] = ' \n'
        with self.assertRaisesRegex(KeeperOidcError, 'No OIDC token source is configured'):
            SecretsManager(config=federated_config())

    def test_the_file_path_and_the_values_are_trimmed(self):
        os.environ['KSM_OIDC_TOKEN_FILE'] = ' ' + self.write_file('token', '\n  h.file-token.s \n') + '\n'
        self.assertEqual('h.file-token.s', self.run_once())
        del os.environ['KSM_OIDC_TOKEN_FILE']
        os.environ['KSM_OIDC_TOKEN'] = '  h.env-token.s\n'
        self.assertEqual('h.env-token.s', self.run_once())
        self.assertEqual('h.option-token.s', self.run_once(oidc_token='\th.option-token.s '))

    def test_the_earlier_variable_names_are_not_read(self):
        os.environ['KSM_FEDERATED_TOKEN'] = 'h.old-env-token.s'
        os.environ['KSM_FEDERATED_TOKEN_FILE'] = self.write_file('token', 'h.old-file-token.s')
        with self.assertRaisesRegex(KeeperOidcError, 'KSM_OIDC_TOKEN_FILE or KSM_OIDC_TOKEN'):
            SecretsManager(config=federated_config())

    def test_an_empty_option_is_an_error_and_does_not_use_the_variables(self):
        os.environ['KSM_OIDC_TOKEN'] = 'h.env-token.s'
        for option in ('', '   '):
            self.assert_refused('The OIDC token from the oidc_token option is empty', oidc_token=option)

    def test_an_empty_option_without_the_variables(self):
        # An empty option is a source that is set: the constructor accepts it, and the request fails
        for option in ('', '   '):
            self.assert_refused('The OIDC token from the oidc_token option is empty', oidc_token=option)

    def test_get_federated_token(self):
        os.environ['KSM_OIDC_TOKEN'] = 'h.env-token.s'
        secrets_manager = SecretsManager(config=federated_config())
        self.assertEqual('h.env-token.s', secrets_manager.get_federated_token())
        os.environ['KSM_OIDC_TOKEN_FILE'] = self.write_file('token', 'h.file-token.s\n')
        self.assertEqual('h.file-token.s', secrets_manager.get_federated_token())
        secrets_manager.oidc_token = lambda: 'h.callable-token.s'
        self.assertEqual('h.callable-token.s', secrets_manager.get_federated_token())
        secrets_manager.oidc_token = None
        del os.environ['KSM_OIDC_TOKEN_FILE'], os.environ['KSM_OIDC_TOKEN']
        with self.assertRaisesRegex(KeeperOidcError, 'No OIDC token source is configured'):
            secrets_manager.get_federated_token()

    def test_an_option_that_is_not_a_string_or_a_callable(self):
        os.environ['KSM_OIDC_TOKEN'] = 'h.env-token.s'
        for option in (0, False, b'', b'h.t.s', ['h.t.s']):
            self.assert_refused('The oidc_token option is not a string or a callable', oidc_token=option)

    def test_callable_errors_name_the_callable(self):
        self.assert_refused('The OIDC token from the oidc_token callable is empty', oidc_token=lambda: '  ')
        self.assert_refused('The oidc_token callable did not return a string', oidc_token=lambda: None)
        self.assert_refused('The oidc_token callable did not return a string', oidc_token=lambda: b'h.t.s')

        def failing():
            raise RuntimeError('a message that names /a/secret/path')

        error = self.assert_refused('Getting the OIDC token from the oidc_token callable failed (RuntimeError)',
                                    oidc_token=failing)
        self.assertNotIn('/a/secret/path', str(error))
        # No chained error: a printed traceback would show its message
        self.assertIsNone(error.__cause__)
        self.assertIsNone(error.__context__)
        self.assertNotIn('/a/secret/path', ''.join(traceback.format_exception(type(error), error, error.__traceback__)))
        self.assertEqual('the oidc_token callable', error.token_source)

    def test_an_async_callable_is_refused_without_a_warning(self):
        async def provider():
            return 'h.t.s'

        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter('always')
            self.assert_refused('The oidc_token callable returned an awaitable', oidc_token=provider)
        self.assertEqual([], [w for w in caught if issubclass(w.category, RuntimeWarning)])

    def test_a_source_that_goes_away_after_construction(self):
        os.environ['KSM_OIDC_TOKEN'] = 'h.env-token.s'
        config = federated_config()
        secrets_manager = SecretsManager(config=config)
        del os.environ['KSM_OIDC_TOKEN']
        server = Server().install(secrets_manager)
        with self.assertRaisesRegex(KeeperOidcError, 'No OIDC token source is configured'):
            secrets_manager.get_secrets()
        self.assertEqual([], server.requests)

    def test_the_token_shape_is_strict(self):
        for token in ('not-a-jwt', 'a.b', 'a.b.c.d', 'a.b.', '.b.c', 'a.b.c=', 'a+b.c.d', 'a/b.c.d', 'a b.c.d',
                      'a.b.c\nx'):
            self.assert_refused('is not a signed JWT', oidc_token=token)
        self.assertFalse(core_module._is_oidc_token_shape('a.b.c\n'))
        self.assertTrue(core_module._is_oidc_token_shape('a-_9.B.c'))

    def test_the_length_limit(self):
        token = 'h.' + 'p' * (16384 - 4) + '.s'
        self.assertEqual(16384, len(token))
        self.assertEqual(token, self.run_once(oidc_token=token))
        self.assert_refused('at most 16384', oidc_token='h.' + 'p' * (16384 - 3) + '.s')

    def test_a_token_that_is_not_a_jwt_is_refused_from_every_source(self):
        os.environ['KSM_OIDC_TOKEN'] = 'plain text with spaces'
        error = self.assert_refused('The OIDC token from KSM_OIDC_TOKEN is not a signed JWT')
        self.assertNotIn('plain text', str(error))
        del os.environ['KSM_OIDC_TOKEN']
        os.environ['KSM_OIDC_TOKEN_FILE'] = self.write_file('token', 'plain text in a file')
        error = self.assert_refused('The OIDC token from KSM_OIDC_TOKEN_FILE is not a signed JWT')
        self.assertNotIn('plain text', str(error))


class FederatedTokenFileTest(FederatedTestBase):
    """A token file that is not a small regular file fails before anything is sent"""

    def assert_file_error(self, path, problem):
        os.environ['KSM_OIDC_TOKEN_FILE'] = path
        error = self.assert_refused('The file named by KSM_OIDC_TOKEN_FILE ' + problem)
        self.assertNotIn(path, str(error))
        # No chained OSError, which holds the path
        self.assertIsNone(error.__cause__)
        self.assertIsNone(error.__context__)
        self.assertEqual('KSM_OIDC_TOKEN_FILE', error.token_source)
        return error

    def assert_refused_without_an_open(self, path, problem):
        """The os.stat check refuses the file, so the SDK never opens it"""
        opened = []
        real_open = os.open

        def recording_open(name, *args, **kwargs):
            if name == path:
                opened.append(name)
            return real_open(name, *args, **kwargs)

        with patch('os.open', side_effect=recording_open):
            self.assert_file_error(path, problem)
        self.assertEqual([], opened)

    def test_a_directory_is_refused(self):
        self.assert_file_error(self.tmp.name, 'is not a regular file')

    def test_a_missing_file_names_the_variable_not_the_path(self):
        self.assert_file_error(os.path.join(self.tmp.name, 'very-secret-path-name'), 'does not exist')

    @unittest.skipIf(IS_WINDOWS or IS_ROOT, 'needs POSIX permissions and a user that is not root')
    def test_a_file_that_cannot_be_read(self):
        self.assert_file_error(self.write_file('token', 'h.t.s', mode=0o000), 'cannot be read: permission denied')

    def test_the_file_size_limit(self):
        os.environ['KSM_OIDC_TOKEN_FILE'] = self.write_file('token', 'h.' + 'p' * (16384 - 4) + '.s')
        self.assertEqual(16384, len(self.run_once()))
        self.assert_refused_without_an_open(self.write_file('token', 'h.' + 'p' * (16384 - 3) + '.s'),
                                            'is larger than 16384 bytes')

    def test_a_file_that_is_not_utf8(self):
        error = self.assert_file_error(self.write_file('token', b'\xff' + LEAK_TOKEN.encode()), 'is not UTF-8 text')
        self.assertNotIn(LEAK_PAYLOAD, str(error))

    @unittest.skipUnless(hasattr(os, 'mkfifo'), 'needs FIFOs')
    def test_a_fifo_is_refused_without_blocking(self):
        path = os.path.join(self.tmp.name, 'fifo')
        os.mkfifo(path)
        self.assert_refused_without_an_open(path, 'is not a regular file')

    @unittest.skipUnless(os.path.exists('/dev/zero'), 'needs /dev/zero')
    def test_a_device_is_refused_without_reading_it(self):
        self.assert_refused_without_an_open('/dev/zero', 'is not a regular file')

    def test_a_symlink_to_a_token_file_works(self):
        # A projected Kubernetes token is a symlink chain to a regular file.
        if not hasattr(os, 'symlink'):
            self.skipTest('needs symlinks')
        target, link = self.write_file('token', 'h.linked-token.s\n'), os.path.join(self.tmp.name, 'link')
        try:
            os.symlink(target, link)
        except (OSError, NotImplementedError):
            self.skipTest('symlinks not permitted here')
        os.environ['KSM_OIDC_TOKEN_FILE'] = link
        self.assertEqual('h.linked-token.s', self.run_once())

    @unittest.skipUnless(hasattr(os, 'mkfifo') and hasattr(os, 'O_NONBLOCK'), 'needs FIFOs')
    def test_a_path_swapped_to_a_fifo_after_the_check_is_opened_without_blocking(self):
        regular = os.stat(self.write_file('token', 'h.t.s'))
        fifo = os.path.join(self.tmp.name, 'fifo')
        os.mkfifo(fifo)
        flags = []
        real_open = os.open

        def recording_open(path, mode, *args, **kwargs):
            flags.append(mode)
            return real_open(path, mode, *args, **kwargs)

        # os.stat sees the regular file, then the open gets the FIFO: fstat must refuse it
        with patch('os.stat', return_value=regular), patch('os.open', side_effect=recording_open):
            with self.assertRaisesRegex(KeeperOidcError, 'KSM_OIDC_TOKEN_FILE is not a regular file'):
                core_module._read_oidc_token_file(fifo)
        self.assertTrue(flags[0] & os.O_NONBLOCK)

    def test_a_file_that_grows_after_the_check_is_refused(self):
        path = self.write_file('token', 'h.' + 'p' * 50000 + '.s')
        small = os.stat(self.write_file('small', 'h.t.s'))
        reads = []
        real_read = os.read

        def recording_read(fd, size):
            reads.append(size)
            return real_read(fd, size)

        with patch('os.stat', return_value=small), patch('os.read', side_effect=recording_read):
            with self.assertRaisesRegex(KeeperOidcError, 'KSM_OIDC_TOKEN_FILE is larger than 16384 bytes'):
                core_module._read_oidc_token_file(path)
        # The SDK reads at most one byte past the limit
        self.assertLessEqual(sum(reads), 16385)

    def test_the_file_is_closed(self):
        good = self.write_file('token', 'h.t.s')
        not_utf8 = self.write_file('not-utf8', b'\xffh.t.s')
        grown = self.write_file('grown', 'x' * 20000)
        small = os.stat(self.write_file('small', 'h.t.s'))
        opened, closed = [], []
        real_open, real_close = os.open, os.close

        def recording_open(*args, **kwargs):
            fd = real_open(*args, **kwargs)
            opened.append(fd)
            return fd

        def recording_close(fd):
            closed.append(fd)
            return real_close(fd)

        with patch('os.open', side_effect=recording_open), patch('os.close', side_effect=recording_close):
            core_module._read_oidc_token_file(good)
            # Errors after the open: text that is not UTF-8, and a file that grew after os.stat
            with self.assertRaisesRegex(KeeperOidcError, 'is not UTF-8 text'):
                core_module._read_oidc_token_file(not_utf8)
            with patch('os.stat', return_value=small):
                with self.assertRaisesRegex(KeeperOidcError, 'is larger than 16384 bytes'):
                    core_module._read_oidc_token_file(grown)
        self.assertEqual(3, len(opened))
        self.assertEqual(opened, closed)


class FederatedConfigTest(FederatedTestBase):
    """Checks on a federated config. They run before the constructor writes anything."""

    def test_invalid_federated_configs(self):
        cases = (
            (dict(config=federated_config(skip=['appKey'])), 'The OIDC configuration is missing appKey'),
            (dict(config=federated_config(skip=['clientId'])), 'The OIDC configuration is missing clientId'),
            (dict(config=federated_config(clientId='  ')), 'The OIDC configuration is missing clientId'),
            (dict(config=federated_config(skip=['hostname'])), 'The OIDC configuration is missing hostname'),
            (dict(config=federated_config()), 'No OIDC token source is configured'),
        )
        for kwargs, message in cases:
            if 'missing' in message:
                kwargs['oidc_token'] = 'h.t.s'
            with self.assertRaises(KeeperOidcError) as ctx:
                SecretsManager(**kwargs)
            self.assertIn(message, str(ctx.exception))
            # One error type for the constructor and for requests
            self.assertIsInstance(ctx.exception, KeeperError)
            self.assertIsInstance(ctx.exception, ValueError)

    def test_blank_hostname_settings_refuse_a_federated_config(self):
        cases = (
            ({'KSM_HOSTNAME': '  '}, federated_dict(skip=['hostname']), None),
            ({}, federated_dict(hostname=''), None),
            ({}, federated_dict(hostname='  '), None),
            ({}, federated_dict(hostname=5), None),
            ({}, federated_dict(skip=['hostname']), '  '),
            ({}, federated_dict(skip=['hostname']), 0),
        )
        for env, config_dict, hostname in cases:
            with patch.dict(os.environ, env):
                with self.assertRaisesRegex(KeeperOidcError, 'missing hostname'):
                    SecretsManager(config=InMemoryKeyValueStorage(json.dumps(config_dict)), oidc_token='h.t.s',
                                   hostname=hostname)

    def test_the_hostname_is_checked_for_each_request(self):
        os.environ['KSM_HOSTNAME'] = 'keepersecurity.eu'
        secrets_manager = SecretsManager(config=federated_config(skip=['hostname']), oidc_token='h.t.s')
        server = Server().install(secrets_manager)
        for value in ('  ', None):
            if value is None:
                del os.environ['KSM_HOSTNAME']
            else:
                os.environ['KSM_HOSTNAME'] = value
            with self.assertRaisesRegex(KeeperOidcError, 'missing hostname'):
                secrets_manager.get_secrets()
        self.assertEqual([], server.requests)

    def test_the_hostname_check_and_the_url_use_one_read(self):
        class ChangingStorage(InMemoryKeyValueStorage):
            """The next hostname reads give these values, then the saved hostname"""
            hostnames = []

            def get(self, key):
                if key == ConfigKeys.KEY_HOSTNAME and self.hostnames:
                    return self.hostnames.pop(0)
                return super().get(key)

        config = ChangingStorage(json.dumps(federated_dict(hostname='keepersecurity.eu')))
        secrets_manager = SecretsManager(config=config, oidc_token='h.t.s')
        server = Server().install(secrets_manager)
        config.hostnames = [None]
        with self.assertRaisesRegex(KeeperOidcError, 'missing hostname'):
            secrets_manager.get_secrets()
        self.assertEqual([], server.requests)

    def test_a_vault_session_config_gets_a_hint(self):
        with self.assertRaisesRegex(KeeperOidcError, 'vault-session access is for Commander'):
            SecretsManager(config=federated_config(skip=['appKey'], dataKey='abc'), oidc_token='h.t.s')

    def test_ksm_hostname_is_enough(self):
        os.environ['KSM_HOSTNAME'] = 'keepersecurity.jp'
        config = federated_config(skip=['hostname'])
        secrets_manager = SecretsManager(config=config, oidc_token='h.t.s')
        server = Server(records_reply(config)).install(secrets_manager)
        secrets_manager.get_secrets()
        self.assertTrue(server.requests[0].url.startswith('https://keepersecurity.jp/'))

    def test_a_mistyped_auth_type_is_refused_before_any_write(self):
        for auth_type in ('OAuth', ' oauth', 'oauth ', 'OAUTH', '\toauth\n'):
            path = self.config_file(federated_dict(authType=auth_type))
            before = self.file_bytes(path)
            for kwargs in ({'oidc_token': 'h.t.s'}, {'token': 'US:' + 'A' * 43}, {'token': 'A' * 43}, {}):
                with self.assertRaisesRegex(KeeperOidcError, "must be 'oauth' in lowercase, with no spaces"):
                    SecretsManager(config=FileKeyValueStorage(path), **kwargs)
                self.assertEqual(before, self.file_bytes(path), (auth_type, kwargs))

    def test_other_auth_types_still_sign(self):
        for auth_type in ('', 'bearer', 'oidc'):
            config = InMemoryKeyValueStorage(MockConfig.make_json())
            config.set(ConfigKeys.KEY_AUTH_TYPE, auth_type)
            self.assertFalse(SecretsManager(config=config).is_federated())

    def test_a_one_time_token_is_refused_and_the_config_is_unchanged(self):
        il5_token = 'IL5:%s:99:%s' % ('A' * 43, keeper_public_keys['7'])
        cases = ({'token': 'US:' + 'A' * 43}, {'token': 'EU:' + 'A' * 43}, {'token': il5_token},
                 {'token': 'A' * 43, 'hostname': 'keepersecurity.com'}, {'token': 'US:'},
                 {'token': 'ksm.example.com:' + 'A' * 43})
        for kwargs in cases:
            path = self.config_file(federated_dict(hostname='keepersecurity.eu'))
            before = self.file_bytes(path)
            with self.assertRaisesRegex(KeeperOidcError, 'does not use a one-time token'):
                SecretsManager(config=FileKeyValueStorage(path), oidc_token='h.t.s', **kwargs)
            self.assertEqual(before, self.file_bytes(path), kwargs)

    def test_a_one_time_token_is_refused_before_it_is_parsed(self):
        # Tokens that the parse refuses (no hostname, a bad IL5 form) get the same error and type
        for kwargs in ({'token': 'A' * 43}, {'token': 'IL5:a:b'}, {'token': 'IL5:a::'}):
            path = self.config_file(federated_dict())
            before = self.file_bytes(path)
            with self.assertRaisesRegex(KeeperOidcError, 'does not use a one-time token'):
                SecretsManager(config=FileKeyValueStorage(path), oidc_token='h.t.s', **kwargs)
            self.assertEqual(before, self.file_bytes(path), kwargs)
        # A blank token counts as not set, also with no hostname argument
        path = self.config_file(federated_dict())
        before = self.file_bytes(path)
        SecretsManager(config=FileKeyValueStorage(path), oidc_token='h.t.s', token='   ')
        self.assertEqual(before, self.file_bytes(path))
        # KSM_CONFIG_FILE can name the federated config
        os.environ['KSM_CONFIG_FILE'] = path
        with self.assertRaisesRegex(KeeperOidcError, 'does not use a one-time token'):
            SecretsManager(token='A' * 43, oidc_token='h.t.s')
        self.assertEqual(before, self.file_bytes(path))

    def test_a_token_error_without_a_config_file_makes_no_file(self):
        cwd = os.getcwd()
        os.chdir(self.tmp.name)
        try:
            # A blank hostname counts as not set, as in get_server. So does a hostname that is not a string.
            for hostname in (None, '  ', '\t', 0, 5, 1.5, True, b'eu'):
                for token in ('A' * 43, ':' + 'A' * 43, ' : ' + 'A' * 43):
                    with self.assertRaisesRegex(ValueError, 'The hostname must be present in the token'):
                        SecretsManager(token=token, hostname=hostname)
                    self.assertFalse(os.path.exists('client-config.json'), (token, hostname))
            with self.assertRaisesRegex(ValueError, 'The hostname must be present in the token'):
                SecretsManager(config=ReadOnlyFileStorage('client-config.json'), token='A' * 43)
            self.assertFalse(os.path.exists('client-config.json'))
        finally:
            os.chdir(cwd)

    def test_a_token_error_leaves_an_empty_config_file_unchanged(self):
        # str.strip, which read_storage uses, also removes \x1c and U+00A0
        for content in (b'', b'  \n', b'\x1c\n', b'\xc2\xa0'):
            path = self.write_file('empty.json', content)
            with self.assertRaisesRegex(ValueError, 'The hostname must be present in the token'):
                SecretsManager(config=FileKeyValueStorage(path), token='A' * 43)
            self.assertEqual(content, self.file_bytes(path))

    def test_a_federated_config_in_a_storage_subclass(self):
        path = self.config_file(federated_dict(hostname='keepersecurity.eu'))
        before = self.file_bytes(path)
        with self.assertRaisesRegex(KeeperOidcError, 'does not use a one-time token'):
            SecretsManager(config=OtherPlaceStorage(path), token='US:' + 'A' * 43, oidc_token='h.t.s')
        with self.assertRaisesRegex(KeeperOidcError, 'No OIDC token source is configured'):
            SecretsManager(config=OtherPlaceStorage(path))
        self.assertEqual(before, self.file_bytes(path))

    def test_a_storage_that_is_not_a_key_value_storage(self):
        class DictStorage:
            """A storage with only get, set, and delete"""

            def __init__(self, data):
                self.data = dict(data)

            def get(self, key):
                return self.data.get(key.value)

            def set(self, key, value):
                self.data[key.value] = value

            def delete(self, key):
                self.data.pop(key.value, None)

        signed = DictStorage(json.loads(MockConfig.make_json()))
        self.assertFalse(SecretsManager(config=signed).is_federated())
        config = DictStorage(federated_dict(hostname='keepersecurity.eu'))
        secrets_manager = SecretsManager(config=config, oidc_token='h.t.s')
        server = Server(records_reply(config)).install(secrets_manager)
        secrets_manager.get_secrets()
        self.assertTrue(server.requests[0].url.startswith('https://keepersecurity.eu/'))

    def test_a_signed_ksm_config_ignores_a_token(self):
        os.environ['KSM_CONFIG'] = base64.b64encode(MockConfig.make_json().encode()).decode()
        secrets_manager = SecretsManager(token='US:' + 'B' * 43)
        self.assertIsNone(secrets_manager.config.get(ConfigKeys.KEY_CLIENT_KEY))

    def test_the_saved_hostname_is_trimmed(self):
        il5_token = 'IL5 :%s:7:%s' % ('A' * 43, keeper_public_keys['7'])
        cases = ((dict(token='A' * 43, hostname=' keepersecurity.eu '), 'keepersecurity.eu'),
                 (dict(token='ksm.example.com :' + 'A' * 43), 'ksm.example.com'),
                 # A blank prefix counts as not set, so the hostname option applies
                 (dict(token=' :' + 'A' * 43, hostname=' keepersecurity.jp '), 'keepersecurity.jp'),
                 (dict(token=il5_token), 'il5.keepersecurity.us'))
        for kwargs, host in cases:
            config = InMemoryKeyValueStorage({})
            SecretsManager(config=config, **kwargs)
            self.assertEqual(host, config.get(ConfigKeys.KEY_HOSTNAME), kwargs)
        # The IL5 key material of a token with a padded prefix
        self.assertEqual('7', config.get(ConfigKeys.KEY_SERVER_PUBLIC_KEY_ID))
        self.assertEqual(keeper_public_keys['7'], config.get(ConfigKeys.KEY_SERVER_PUBLIC_KEY))

    def test_the_logger_is_set_before_the_first_config_read(self):
        states = []

        class RecordingStorage(InMemoryKeyValueStorage):
            def get(self, key):
                states.append(logging.getLogger(logger_name).disabled)
                return super().get(key)

        # MockConfig.make_json makes a client too, so the storage comes first
        storage = RecordingStorage(MockConfig.make_json())
        logging.getLogger(logger_name).disabled = False
        states.clear()
        SecretsManager(config=storage)
        self.assertTrue(states)
        self.assertTrue(all(states))

    def test_blank_hostname_settings_count_as_not_set(self):
        cases = (
            ({'KSM_HOSTNAME': '  '}, federated_dict(hostname='keepersecurity.eu'), None, 'keepersecurity.eu'),
            ({}, federated_dict(hostname='  '), 'EU', 'keepersecurity.eu'),
            ({'KSM_HOSTNAME': ' \n'}, federated_dict(skip=['hostname']), 'keepersecurity.jp', 'keepersecurity.jp'),
            ({}, federated_dict(skip=['hostname']), ' eu ', 'keepersecurity.eu'),
            ({'KSM_HOSTNAME': 'jp'}, federated_dict(hostname='keepersecurity.eu'), None, 'keepersecurity.jp'),
            # The order is KSM_HOSTNAME, then the config, then the hostname option
            ({}, federated_dict(hostname='keepersecurity.eu'), 'JP', 'keepersecurity.eu'),
            ({'KSM_HOSTNAME': 'keepersecurity.eu'}, federated_dict(skip=['hostname']), 'JP', 'keepersecurity.eu'),
        )
        for env, config_dict, hostname, host in cases:
            with patch.dict(os.environ, env):
                config = InMemoryKeyValueStorage(json.dumps(config_dict))
                secrets_manager = SecretsManager(config=config, oidc_token='h.t.s', hostname=hostname)
                server = Server(records_reply(config)).install(secrets_manager)
                secrets_manager.get_secrets()
            self.assertTrue(server.requests[0].url.startswith('https://%s/' % host), (env, hostname))
        # The same rules for a signed client
        self.assertEqual('keepersecurity.eu', helpers.get_server(' eu ', InMemoryKeyValueStorage({})))
        self.assertEqual('ksm.example.com', helpers.get_server('ksm.example.com', InMemoryKeyValueStorage({})))
        for host in ('myhttp.example.com', 'https://myhttp.example.com/', 'HTTPS://myhttp.example.com'):
            self.assertEqual('myhttp.example.com', helpers.get_server(host, InMemoryKeyValueStorage({})))

    def test_a_blank_token_writes_nothing(self):
        path = self.config_file(federated_dict(hostname='keepersecurity.eu', skip=['serverPublicKeyId']))
        before = self.file_bytes(path)
        SecretsManager(config=FileKeyValueStorage(path), oidc_token='h.t.s', token='   ', hostname='keepersecurity.com')
        self.assertEqual(before, self.file_bytes(path))

    def test_the_owner_key_warning_shows_once_for_each_client(self):
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter('always')
            config = federated_config(skip=['appOwnerPublicKey'])
            SecretsManager(config=config, oidc_token='h.t.s')
            SecretsManager(config=federated_config(), oidc_token='h.t.s')
        messages = [str(w.message) for w in caught]
        self.assertEqual(1, len([m for m in messages if 'no appOwnerPublicKey. Reads work' in m]))

    def test_a_warning_shows_the_line_of_the_application(self):
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter('always')
            SecretsManager(config=federated_config(skip=['appOwnerPublicKey']), oidc_token='h.t.s')
        self.assertEqual([os.path.abspath(__file__)], [os.path.abspath(w.filename) for w in caught])

    @unittest.skipIf(IS_WINDOWS, 'needs a deleted working directory')
    def test_a_warning_after_the_working_directory_is_gone(self):
        folder = os.path.join(self.tmp.name, 'gone')
        os.mkdir(folder)
        code = compile('SecretsManager(config=config, oidc_token="h.t.s")', 'relative.py', 'exec')
        names = {'SecretsManager': SecretsManager, 'config': federated_config(skip=['appOwnerPublicKey'])}
        cwd = os.getcwd()
        try:
            os.chdir(folder)
            os.rmdir(folder)
            with warnings.catch_warnings(record=True) as caught:
                warnings.simplefilter('always')
                exec(code, names)
        finally:
            os.chdir(cwd)
        self.assertEqual(['relative.py'], [w.filename for w in caught])

    def test_creates_and_uploads_without_the_owner_key(self):
        storage = federated_config(skip=['appOwnerPublicKey'])
        message = 'The OIDC configuration has no appOwnerPublicKey. The SDK needs it to create a record'
        with self.assertRaisesRegex(KeeperOidcError, message):
            SecretsManager.prepare_create_payload(storage, CreateOptions('folder', None), '{}', b'k' * 32)
        with self.assertRaisesRegex(KeeperOidcError, message):
            SecretsManager.prepare_file_upload_payload(storage, None, None)
        # An NSF (Keeper Drive) create does not use the owner key
        payload = SecretsManager.prepare_create_payload(storage, CreateOptions('folder', None), '{}', b'k' * 32,
                                                        is_drive=True)
        self.assertTrue(payload.recordKey)
        # A signed config keeps its earlier message
        signed = InMemoryKeyValueStorage(MockConfig.make_json())
        signed.delete(ConfigKeys.KEY_OWNER_PUBLIC_KEY)
        with self.assertRaisesRegex(KeeperError, 'out of date client'):
            SecretsManager.prepare_create_payload(signed, CreateOptions('folder', None), '{}', b'k' * 32)


class FederatedStorageTest(FederatedTestBase):
    """Federated configs in files, read-only files, base64 text, and KSM_CONFIG"""

    def test_a_writable_config_file_is_unchanged_by_reads(self):
        path = self.config_file(federated_dict(skip=['serverPublicKeyId']))
        before = self.file_bytes(path)
        config = FileKeyValueStorage(path)
        secrets_manager = SecretsManager(config=config, oidc_token='h.t.s')
        server = Server(records_reply(config)).install(secrets_manager)
        secrets_manager.get_secrets()
        self.assertEqual('10', str(server.requests[0].transmission_key.publicKeyId))
        self.assertEqual(before, self.file_bytes(path))

    def test_a_writable_config_file_saves_only_the_rotated_key_id(self):
        original = federated_dict(skip=['serverPublicKeyId'])
        path = self.config_file(original)
        config = FileKeyValueStorage(path)
        secrets_manager = SecretsManager(config=config, oidc_token=LEAK_TOKEN)
        server = Server(key_reply(8), records_reply(config)).install(secrets_manager)

        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter('always')
            secrets_manager.get_secrets()

        self.assertEqual([], [w for w in caught if 'in memory only' in str(w.message)])
        saved = json.loads(self.file_bytes(path))
        self.assertEqual(dict(original, serverPublicKeyId='8'), saved)
        self.assertNotIn(LEAK_PAYLOAD, self.file_bytes(path).decode())
        self.assertEqual(['10', '8'], [str(r.transmission_key.publicKeyId) for r in server.requests])
        if not IS_WINDOWS:
            self.assertEqual(0o600, stat.S_IMODE(os.stat(path).st_mode))

    def read_only_client(self, config_dict=None, **kwargs):
        path = self.config_file(config_dict or federated_dict(skip=['serverPublicKeyId']))
        before = self.file_bytes(path)
        config = ReadOnlyFileStorage(path)
        secrets_manager = SecretsManager(config=config, oidc_token='h.t.s', **kwargs)
        return path, before, config, secrets_manager

    def test_a_read_only_config_works_and_keeps_a_rotated_key_id_in_memory(self):
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter('always')
            path, before, config, secrets_manager = self.read_only_client()
            server = Server(key_reply(8), records_reply(config), records_reply(config), key_reply(9),
                            records_reply(config)).install(secrets_manager)
            secrets_manager.get_secrets()
            secrets_manager.get_secrets()
            secrets_manager.get_secrets()
        self.assertEqual(['10', '8', '8', '8', '9'], [str(r.transmission_key.publicKeyId) for r in server.requests])
        self.assertEqual(before, self.file_bytes(path))
        self.assertEqual(1, len([w for w in caught if 'keeps the id in memory only' in str(w.message)]))

    def test_a_new_stored_key_id_wins_over_the_kept_id(self):
        path, before, config, secrets_manager = self.read_only_client()
        server = Server(key_reply(8), records_reply(config), records_reply(config)).install(secrets_manager)
        with warnings.catch_warnings():
            warnings.simplefilter('ignore')
            secrets_manager.get_secrets()
        # Another process saves a newer id into the file
        FileKeyValueStorage(path).set(ConfigKeys.KEY_SERVER_PUBLIC_KEY_ID, '9')
        secrets_manager.get_secrets()
        self.assertEqual(['10', '8', '9'], [str(r.transmission_key.publicKeyId) for r in server.requests])

    def test_an_unknown_stored_key_id_uses_the_default_without_a_write(self):
        path, before, config, secrets_manager = self.read_only_client(federated_dict(serverPublicKeyId='9999'))
        server = Server(records_reply(config)).install(secrets_manager)
        secrets_manager.get_secrets()
        self.assertEqual('10', str(server.requests[0].transmission_key.publicKeyId))
        self.assertEqual(before, self.file_bytes(path))

    def test_server_key_options_on_a_read_only_config(self):
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter('always')
            path, before, config, secrets_manager = self.read_only_client(server_public_key_id='8')
        server = Server(records_reply(config)).install(secrets_manager)
        secrets_manager.get_secrets()
        self.assertEqual('8', str(server.requests[0].transmission_key.publicKeyId))
        self.assertEqual(before, self.file_bytes(path))
        self.assertEqual(1, len([w for w in caught if 'keeps the id in memory only' in str(w.message)]))

    def test_a_custom_server_key_on_a_read_only_config(self):
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter('always')
            path, before, config, secrets_manager = self.read_only_client(server_public_key=keeper_public_keys['7'])
        server = Server(records_reply(config), key_reply(8)).install(secrets_manager)
        secrets_manager.get_secrets()
        # No key id in the config: the default id goes with the custom key, never "None"
        self.assertEqual('10', str(server.requests[0].transmission_key.publicKeyId))
        self.assertEqual(1, len([w for w in caught if 'keeps the key in memory only' in str(w.message)]))
        # A custom key is never replaced by a standard key
        with self.assertRaisesRegex(KeeperError, 'Server rejected the custom server public key'):
            secrets_manager.get_secrets()
        self.assertEqual(before, self.file_bytes(path))

    def test_a_custom_server_key_with_its_own_key_id(self):
        config = federated_config(serverPublicKeyId='99', serverPublicKey=keeper_public_keys['7'])
        secrets_manager = SecretsManager(config=config, oidc_token='h.t.s')
        server = Server(records_reply(config)).install(secrets_manager)
        secrets_manager.get_secrets()
        self.assertEqual('99', str(server.requests[0].transmission_key.publicKeyId))

    def test_a_rotation_back_to_the_stored_key_id(self):
        with warnings.catch_warnings():
            warnings.simplefilter('ignore')
            path, before, config, secrets_manager = self.read_only_client(federated_dict(serverPublicKeyId='7'))
            server = Server(key_reply(8), records_reply(config), key_reply(7), records_reply(config),
                            records_reply(config)).install(secrets_manager)
            for _ in range(3):
                secrets_manager.get_secrets()
        self.assertEqual(['7', '8', '8', '7', '7'], [str(r.transmission_key.publicKeyId) for r in server.requests])
        self.assertEqual({}, secrets_manager._unsaved_config)
        self.assertEqual(before, self.file_bytes(path))

    def test_a_server_key_id_option_equal_to_the_stored_id(self):
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter('always')
            path, before, config, secrets_manager = self.read_only_client(federated_dict(serverPublicKeyId='8'),
                                                                          server_public_key_id='8')
        self.assertEqual([], [w for w in caught if 'in memory only' in str(w.message)])
        self.assertEqual({}, secrets_manager._unsaved_config)

    def test_a_warning_that_a_filter_makes_an_error_has_no_chained_save_error(self):
        path, before, config, secrets_manager = self.read_only_client()
        Server(key_reply(8)).install(secrets_manager)
        with warnings.catch_warnings():
            warnings.simplefilter('error')
            error = self.raised(UserWarning, secrets_manager.get_secrets)
        self.assertIn('keeps the id in memory only', str(error))
        # The save error holds the config path
        self.assertIsNone(error.__context__)
        self.assertNotIn(path, ''.join(traceback.format_exception(type(error), error, error.__traceback__)))

    @unittest.skipIf(IS_WINDOWS or IS_ROOT, 'needs POSIX permissions and a user that is not root')
    def test_a_config_file_with_mode_0400(self):
        path = self.config_file(federated_dict(skip=['serverPublicKeyId']), mode=0o400)
        before = self.file_bytes(path)
        config = FileKeyValueStorage(path)
        with warnings.catch_warnings():
            warnings.simplefilter('ignore')
            secrets_manager = SecretsManager(config=config, oidc_token='h.t.s', server_public_key_id='7')
            server = Server(key_reply(8), records_reply(config)).install(secrets_manager)
            secrets_manager.get_secrets()
        self.assertEqual(['7', '8'], [str(r.transmission_key.publicKeyId) for r in server.requests])
        self.assertEqual(before, self.file_bytes(path))

    def test_a_signed_read_only_config_still_fails_on_a_rotation(self):
        path = self.config_file(json.loads(MockConfig.make_json(skip_list=['clientKey'])))
        config = ReadOnlyFileStorage(path)
        secrets_manager = SecretsManager(config=config)
        Server(key_reply(8)).install(secrets_manager)
        with self.assertRaises(OSError):
            secrets_manager.get_secrets()

    def test_base64_config_text_with_line_breaks(self):
        encoded = base64.b64encode(json.dumps(federated_dict()).encode()).decode()
        wrapped = '\n'.join(encoded[i:i + 76] for i in range(0, len(encoded), 76)) + '\n'
        for text in (encoded, encoded + '\n', wrapped):
            config = InMemoryKeyValueStorage(text)
            self.assertEqual('oauth', config.get(ConfigKeys.KEY_AUTH_TYPE))
        os.environ['KSM_CONFIG'] = wrapped
        os.environ['KSM_OIDC_TOKEN'] = 'h.env-token.s'
        secrets_manager = SecretsManager()
        server = Server(records_reply(secrets_manager.config)).install(secrets_manager)
        secrets_manager.get_secrets()
        self.assertEqual('h.env-token.s', server.requests[0].token)

    def test_config_text_that_cannot_be_parsed(self):
        marker = 'config-text-marker'
        texts = ['', '   ', 'not a config ' + marker, '1234', '"%s"' % marker, '[1, 2]',
                 base64.b64encode(b'\xff\xfe').decode(), '[' * 100000]
        if hasattr(sys, 'get_int_max_str_digits'):
            # A number with more digits than the limit of int()
            texts.append('{"%s": %s}' % (marker, '1' * (sys.get_int_max_str_digits() + 1)))
        for text in texts:
            with self.assertRaisesRegex(KeeperError, 'Could not load config data') as ctx:
                InMemoryKeyValueStorage(text)
            # The message never holds the config text
            self.assertNotIn(marker, str(ctx.exception))

    @unittest.skipIf(IS_WINDOWS, 'needs POSIX file modes')
    def test_the_file_mode_warning_shows_once_for_each_file(self):
        path = self.config_file(federated_dict(), mode=0o644)
        with patch('sys.stderr') as stderr:
            config = FileKeyValueStorage(path)
            secrets_manager = SecretsManager(config=config, oidc_token='h.t.s')
            Server(records_reply(config)).install(secrets_manager)
            secrets_manager.get_secrets()
        text = ''.join(str(c.args[0]) for c in stderr.write.call_args_list if c.args)
        self.assertEqual(1, text.count('is too open'))
        # A relative path names a different file in another working directory
        counts = []
        cwd = os.getcwd()
        try:
            for name in ('a', 'b'):
                folder = os.path.join(self.tmp.name, name)
                os.mkdir(folder)
                self.config_file(federated_dict(), name=os.path.join(name, 'relative.json'), mode=0o644)
                os.chdir(folder)
                with patch('sys.stderr') as stderr:
                    FileKeyValueStorage('relative.json').get(ConfigKeys.KEY_CLIENT_ID)
                text = ''.join(str(c.args[0]) for c in stderr.write.call_args_list if c.args)
                counts.append(text.count('is too open'))
        finally:
            os.chdir(cwd)
        self.assertEqual([1, 1], counts)


class FederatedRetryTest(FederatedTestBase):
    """Each attempt gets a fresh token under its own transmission key"""

    def test_a_fresh_token_for_every_attempt(self):
        calls = []

        def provider():
            calls.append(1)
            return 'h.attempt-%d.s' % len(calls)

        config = federated_config()
        secrets_manager = SecretsManager(config=config, oidc_token=provider)
        server = Server(THROTTLE_REPLY, key_reply(8), records_reply(config)).install(secrets_manager)

        secrets_manager.get_secrets()

        self.assertEqual(3, len(calls))
        self.assertEqual(['h.attempt-1.s', 'h.attempt-2.s', 'h.attempt-3.s'], [r.token for r in server.requests])
        keys = [r.transmission_key.key for r in server.requests]
        self.assertEqual(3, len(set(keys)))

    def test_the_throttle_limit(self):
        config = federated_config()
        secrets_manager = SecretsManager(config=config, oidc_token='h.t.s')
        server = Server(*[THROTTLE_REPLY] * (MAX_THROTTLE_RETRIES + 1)).install(secrets_manager)
        with self.assertRaisesRegex(KeeperError, 'exhausted'):
            secrets_manager.get_secrets()
        self.assertEqual(MAX_THROTTLE_RETRIES + 1, len(server.requests))

    def test_the_key_rotation_limit(self):
        config = federated_config()
        secrets_manager = SecretsManager(config=config, oidc_token='h.t.s')
        server = Server(*[key_reply(8)] * (MAX_KEY_ROTATION_RETRIES + 1)).install(secrets_manager)
        with self.assertRaisesRegex(KeeperError, 'Server key rotation exhausted 3 retries'):
            secrets_manager.get_secrets()
        self.assertEqual(MAX_KEY_ROTATION_RETRIES + 1, len(server.requests))

    def test_an_unknown_rotated_key_id(self):
        secrets_manager = SecretsManager(config=federated_config(), oidc_token='h.t.s')
        Server(key_reply(9999)).install(secrets_manager)
        with self.assertRaisesRegex(ValueError, 'The public key at 9999 does not exist in the SDK'):
            secrets_manager.get_secrets()

    def test_a_direct_key_reply_with_a_custom_key(self):
        # handler_http_error uses the rules of the key-rotation guard
        config = InMemoryKeyValueStorage(MockConfig.make_json())
        secrets_manager = SecretsManager(config=config, server_public_key=keeper_public_keys['7'],
                                         server_public_key_id='77')
        reply = FakeHttpResponse(403, json.dumps({'error': 'key', 'key_id': '8'}).encode(), 'Error')
        with self.assertRaisesRegex(KeeperError, r'custom server public key \(id 77\)'):
            secrets_manager.handler_http_error(reply)
        self.assertEqual('77', config.get(ConfigKeys.KEY_SERVER_PUBLIC_KEY_ID))


class FederatedRejectionTest(FederatedTestBase):
    """A server refusal of a federated request gives the shared text of the KSM SDKs"""

    def rejected(self, status, body, oidc_token='h.t.s'):
        secrets_manager = SecretsManager(config=federated_config(), oidc_token=oidc_token)
        Server((status, body)).install(secrets_manager)
        with self.assertRaises(KeeperError) as ctx:
            secrets_manager.get_secrets()
        return ctx.exception

    def test_token_is_invalid(self):
        error = self.rejected(403, {'error': 'access_denied', 'message': 'Token is invalid.',
                                    'additional_info': 'more'})
        self.assertEqual("The server rejected the OIDC request (HTTP 403, access_denied): Token is invalid. The SDK"
                         " sent the token from the oidc_token option. Check the token's issuer, subject, audience"
                         " (https://<Keeper host>) and expiry against the federated client", str(error))
        self.assertEqual('access_denied', error.result_code)
        self.assertEqual(403, error.status_code)
        self.assertEqual('more', error.additional_info)

    def test_the_message_names_the_source(self):
        os.environ['KSM_OIDC_TOKEN_FILE'] = self.write_file('token', 'h.t.s')
        error = self.rejected(401, {'error': 'x'}, oidc_token=None)
        self.assertTrue(str(error).endswith('sent the token from KSM_OIDC_TOKEN_FILE'), str(error))
        del os.environ['KSM_OIDC_TOKEN_FILE']
        os.environ['KSM_OIDC_TOKEN'] = 'h.t.s'
        error = self.rejected(401, {'error': 'x', 'message': 'm'}, oidc_token=None)
        self.assertEqual('The server rejected the OIDC request (HTTP 401, x): m. The SDK sent the token from'
                         ' KSM_OIDC_TOKEN', str(error))
        error = self.rejected(401, {'error': 'x'}, oidc_token=lambda: 'h.t.s')
        self.assertIn('sent the token from the oidc_token callable', str(error))

    def test_an_html_400(self):
        error = self.rejected(400, '<html><body>Request Header Or Cookie Too Large</body></html>')
        self.assertEqual("The server rejected the OIDC request (HTTP 400, no error code). The SDK sent the token from"
                         " the oidc_token option. A 400 reply without a Keeper error code can mean the request"
                         " headers are too large; check the OIDC token's size", str(error))
        self.assertNotIn('<html>', str(error))
        self.assertIsNone(error.result_code)

    def test_a_reply_that_is_not_json(self):
        error = self.rejected(502, 'Bad Gateway')
        self.assertEqual('The server rejected the OIDC request (HTTP 502, no error code). The SDK sent the token from'
                         ' the oidc_token option', str(error))

    def test_reason_in_additional_info(self):
        error = self.rejected(403, {'result_code': 'invalid_client_version', 'additional_info': 'Version not known'})
        self.assertIn('(HTTP 403, invalid_client_version): Version not known.', str(error))

    def test_a_server_echo_of_the_token_is_removed(self):
        error = self.rejected(403, {'error': 'access_denied', 'message': 'bad token ' + LEAK_TOKEN,
                                    'additional_info': LEAK_PAYLOAD}, oidc_token=LEAK_TOKEN)
        for part in (LEAK_HEADER, LEAK_PAYLOAD, LEAK_SIGNATURE):
            self.assertNotIn(part, str(error))
            self.assertNotIn(part, str(error.additional_info))
        self.assertIn('bad token [removed]', str(error))
        # A part that starts with "eyI", and a token whose header does not start with "eyJ"
        error = self.rejected(401, {'error': 'x', 'message': 'eyIxMjM0NTY3ODkw and ewogICJhbGciOiJSUzI1NiJ9.'
                                                             'payload-part-number-1.' + LEAK_SIGNATURE})
        self.assertEqual('The server rejected the OIDC request (HTTP 401, x): [removed] and [removed]. The SDK sent'
                         ' the token from the oidc_token option', str(error))
        # A token after a dotted word, and one part after "_"
        for text in ('client_assertion.' + LEAK_TOKEN, 'abcdefgh.' + LEAK_TOKEN, 'id_' + LEAK_PAYLOAD):
            error = self.rejected(401, {'error': 'x', 'message': text})
            for part in (LEAK_HEADER, LEAK_PAYLOAD, LEAK_SIGNATURE):
                self.assertNotIn(part, str(error), text)
        # Words that contain "keyI" or "keyJ", and dotted host names, stay
        message = 'Unknown keyIdentifier for publicKeyIdMismatch at keycloak.platform.internal'
        error = self.rejected(401, {'error': 'x', 'message': message})
        self.assertIn(': %s. The SDK' % message, str(error))
        # The scrub does not reach the values of a dict or a list, so the SDK drops them
        for info in ({'token': LEAK_TOKEN}, [LEAK_TOKEN]):
            self.assertIsNone(self.rejected(401, {'error': 'x', 'additional_info': info}).additional_info)
        self.assertEqual(7, self.rejected(401, {'error': 'x', 'additional_info': 7}).additional_info)

    def test_the_result_code_wins_over_the_error_field(self):
        self.assertIn('(HTTP 403, first)', str(self.rejected(403, {'result_code': 'first', 'error': 'second'})))

    def test_a_400_with_a_code_has_no_header_size_hint(self):
        self.assertNotIn('headers are too large', str(self.rejected(400, {'error': 'x'})))

    def test_long_and_structured_server_values(self):
        error = self.rejected(403, {'error': 'c' * 1000, 'message': 'm' * 1000})
        self.assertIn('(HTTP 403, %s): %s. The SDK' % ('c' * 100, 'm' * 300), str(error))
        error = self.rejected(403, {'error': 'x', 'message': {'text': 'm'}})
        self.assertEqual('The server rejected the OIDC request (HTTP 403, x). The SDK sent the token from the'
                         ' oidc_token option', str(error))

    def test_json_that_is_not_an_object(self):
        for status, body in ((403, '[1, 2]'), (403, 'true'), (403, '"text"'), (500, '[' * 100000)):
            error = self.rejected(status, body)
            self.assertIn('(HTTP %d, no error code)' % status, str(error))
        # A signed client gets the HTTPError for a reply that it cannot read
        secrets_manager = SecretsManager(config=InMemoryKeyValueStorage(MockConfig.make_json()))
        Server((403, '[1, 2]')).install(secrets_manager)
        with self.assertRaises(requests.HTTPError):
            secrets_manager.get_secrets()

    def test_a_key_reply_without_a_key_id(self):
        for body in ({'error': 'key'}, {'error': 'key', 'key_id': None}):
            error = self.rejected(403, body)
            self.assertIn('(HTTP 403, key): The public key is blank from the server. The SDK', str(error))


class FederatedLeakTest(FederatedTestBase):
    """The token, the token file path, and the file content stay out of logs, errors, and traceback frames"""

    def setUp(self):
        super().setUp()
        self.records = []
        handler = logging.Handler()
        handler.emit = lambda record: self.records.append(record.getMessage())
        self.handler = handler
        logging.getLogger(logger_name).addHandler(handler)

    def tearDown(self):
        logging.getLogger(logger_name).removeHandler(self.handler)
        logging.getLogger(logger_name).setLevel(logging.NOTSET)
        super().tearDown()

    def assert_no_leak(self, error, *secrets):
        """Check the logs, the error and its chain, the printed traceback, and every local of each SDK frame"""
        printed = ''.join(traceback.format_exception(type(error), error, error.__traceback__))
        texts = list(self.records) + [str(error), repr(error), printed, str(error.__cause__), str(error.__context__),
                                      repr(getattr(error, 'additional_info', None))]
        for secret in secrets:
            for text in texts:
                self.assertNotIn(secret, text)
        sdk_frames = 0
        tb = error.__traceback__
        while tb is not None:
            frame = tb.tb_frame
            if 'keeper_secrets_manager_core' in frame.f_code.co_filename:
                sdk_frames += 1
                for name, value in frame.f_locals.items():
                    for secret in secrets:
                        self.assertNotIn(secret, repr(value), (frame.f_code.co_name, name))
            tb = tb.tb_next
        # An error without its traceback would pass this check for the wrong reason
        self.assertGreater(sdk_frames, 0)

    def client(self, *replies, **kwargs):
        config = federated_config()
        secrets_manager = SecretsManager(config=config, log_level='DEBUG', **kwargs)
        Server(*replies).install(secrets_manager)
        return secrets_manager

    def failed(self, secrets_manager, error_type=KeeperError):
        return self.raised(error_type, secrets_manager.get_secrets)

    def test_retry_and_rejection_paths(self):
        cases = (
            [THROTTLE_REPLY] * (MAX_THROTTLE_RETRIES + 1),
            [key_reply(8)] * (MAX_KEY_ROTATION_RETRIES + 1),
            [key_reply(8), (403, {'error': 'access_denied', 'message': 'Token is invalid'})],
            [(400, '<html>large</html>')],
            # A server that echoes the token
            [(403, {'error': 'access_denied', 'message': 'bad token ' + LEAK_TOKEN, 'additional_info': LEAK_PAYLOAD})],
            [(401, {'error': 'x', 'additional_info': {'token': LEAK_TOKEN}})],
        )
        for replies in cases:
            self.records.clear()
            error = self.failed(self.client(*replies, oidc_token=LEAK_TOKEN))
            self.assert_no_leak(error, LEAK_PAYLOAD, LEAK_SIGNATURE)
            self.assertTrue(self.records)

    def test_refused_tokens(self):
        bad_token = LEAK_TOKEN + '.extra'

        def failing():
            raise RuntimeError('cannot use ' + LEAK_TOKEN)

        class Finished:
            """An awaitable with a result, such as a finished Future"""
            def __await__(self):
                return iter(())

            def __repr__(self):
                return LEAK_TOKEN

        class Provider:
            """A callable whose repr holds a secret, for example a path"""
            def __init__(self, result):
                self.result = result

            def __call__(self):
                if isinstance(self.result, Exception):
                    raise self.result
                return self.result

            def __repr__(self):
                return LEAK_TOKEN

        cases = ({'oidc_token': bad_token}, {'oidc_token': lambda: bad_token}, {'oidc_token': Finished},
                 {'oidc_token': Provider(b'h.t.s')}, {'oidc_token': Provider(RuntimeError('x'))},
                 # Values that are not strings can hold the token too
                 {'oidc_token': LEAK_TOKEN.encode()}, {'oidc_token': bytearray(LEAK_TOKEN.encode())},
                 {'oidc_token': [LEAK_TOKEN]}, {'oidc_token': lambda: LEAK_TOKEN.encode()},
                 {'oidc_token': lambda: [LEAK_TOKEN]}, {'oidc_token': failing})
        for kwargs in cases:
            error = self.failed(self.client(**kwargs), KeeperOidcError)
            self.assert_no_leak(error, LEAK_PAYLOAD, LEAK_SIGNATURE)
        os.environ['KSM_OIDC_TOKEN'] = bad_token
        error = self.failed(self.client(), KeeperOidcError)
        self.assert_no_leak(error, LEAK_PAYLOAD, LEAK_SIGNATURE)

    def test_constructor_refusals(self):
        cases = (dict(config=federated_config(), token='US:' + 'A' * 43),
                 dict(config=federated_config(skip=['clientId'])),
                 dict(config=federated_config(skip=['hostname'])))
        for kwargs in cases:
            error = self.raised(KeeperOidcError, SecretsManager, oidc_token=LEAK_TOKEN, **kwargs)
            self.assert_no_leak(error, LEAK_PAYLOAD, LEAK_SIGNATURE)

    def test_a_payload_that_cannot_be_encoded(self):
        # A set of record UIDs is not JSON, so the payload step fails after the SDK has the token
        secrets_manager = self.client(oidc_token=lambda: LEAK_TOKEN)
        error = self.raised(TypeError, secrets_manager.get_secrets, {'uid'})
        self.assert_no_leak(error, LEAK_PAYLOAD, LEAK_SIGNATURE)

    def test_a_failed_token_encryption(self):
        real_encrypt = CryptoUtils.encrypt_aes

        def encrypt(data, key, *args, **kwargs):
            if data == LEAK_TOKEN.encode():
                raise RuntimeError('encryption failed')
            return real_encrypt(data, key, *args, **kwargs)

        secrets_manager = self.client(oidc_token=LEAK_TOKEN)
        with patch.object(CryptoUtils, 'encrypt_aes', side_effect=encrypt):
            error = self.failed(secrets_manager, RuntimeError)
        self.assert_no_leak(error, LEAK_PAYLOAD, LEAK_SIGNATURE)

    def test_bad_token_files(self):
        secret_dir = os.path.join(self.tmp.name, 'very-secret-dir-name')
        os.mkdir(secret_dir)
        cases = (
            os.path.join(secret_dir, 'missing'),
            self.write_file('very-secret-dir-name/not-utf8', b'\xff' + LEAK_TOKEN.encode()),
            self.write_file('very-secret-dir-name/big', LEAK_TOKEN + 'x' * 16384),
            self.write_file('very-secret-dir-name/bad', LEAK_TOKEN + '.extra'),
        )
        for path in cases:
            os.environ['KSM_OIDC_TOKEN_FILE'] = path
            self.records.clear()
            error = self.failed(self.client(), KeeperOidcError)
            self.assert_no_leak(error, 'very-secret-dir-name', LEAK_PAYLOAD, LEAK_SIGNATURE)


if __name__ == '__main__':
    unittest.main()
