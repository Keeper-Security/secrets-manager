# -*- coding: utf-8 -*-
#  _  __
# | |/ /___ ___ _ __  ___ _ _ (R)
# | ' </ -_) -_) '_ \/ -_) '_|
# |_|\_\___\___| .__/\___|_|
#              |_|
#
# Keeper Secrets Manager
# Copyright 2023 Keeper Security Inc.
# Contact: sm@keepersecurity.com

import errno
import hmac
import inspect
import json
import logging
import os
import random
import re
import requests
import stat
import sys
import time
import warnings
from base64 import urlsafe_b64decode
from http import HTTPStatus
from typing import List, Tuple, Optional

from keeper_secrets_manager_core import utils, helpers
from keeper_secrets_manager_core.configkeys import ConfigKeys
from keeper_secrets_manager_core.crypto import CryptoUtils
from keeper_secrets_manager_core.dto.dtos import Folder, Record, \
    RecordCreate, SecretsManagerResponse, AppData, \
    KeeperFileUpload, KeeperFile, KeeperFolder, guard_invalid_url
from keeper_secrets_manager_core.dto.payload import GetPayload, \
    CompleteTransactionPayload, UpdateOptions, UpdatePayload, TransmissionKey, \
    EncryptedPayload, KSMHttpResponse, CreatePayload, FileUploadPayload, \
    DeletePayload, CreateFolderPayload, UpdateFolderPayload, \
    DeleteFolderPayload, CreateOptions, QueryOptions
from keeper_secrets_manager_core.exceptions import KeeperError, KeeperOidcError, KeeperThrottleError
from keeper_secrets_manager_core.keeper_globals import keeper_public_keys, \
    keeper_secrets_manager_sdk_client_id, logger_name, keeper_servers, \
    MAX_THROTTLE_RETRIES, BASE_THROTTLE_DELAY_SEC, MAX_KEY_ROTATION_RETRIES
from keeper_secrets_manager_core.storage import FileKeyValueStorage, \
    KeyValueStorage, InMemoryKeyValueStorage
from keeper_secrets_manager_core.utils import base64_to_bytes, dict_to_json, \
    url_safe_str_to_bytes, bytes_to_base64, generate_random_bytes, \
    generate_uid_bytes, now_milliseconds, string_to_bytes, json_to_dict, \
    bytes_to_string, strtobool

# The server accepts an NSF (Keeper Drive) write only into a folder that is shared directly to the application, and
# the SDK gets the key of an NSF folder from get_secrets(), which lists the folder only when it holds a record
_DRIVE_FOLDER_HINT = 'An NSF (Keeper Drive) folder must be shared directly to the application and hold at least one record.'
_DRIVE_FOLDER_CREATE_REFUSED = 'Unable to create folder - the SDK cannot create a folder in an NSF (Keeper Drive) folder.'
_DRIVE_FOLDER_UPDATE_REFUSED = 'Unable to update folder - the SDK cannot update an NSF (Keeper Drive) folder.'
# The SDK renames and deletes only a subfolder of a shared folder. For any other folder, it gives the result
# that the server gives for a shared folder or for an unknown folder. For a classic folder, this result is the
# same as in 17.3.0.
_FOLDER_NOT_EDITABLE = "Error: access_denied, message=Folder {} is not editable"
_FOLDER_DELETE_SHARED_FOLDER = "Folder [{}] is a shared folder and cannot be deleted"
_FOLDER_DELETE_NOT_FOUND = ("Folder [{}] is either not associated with this device, has already been deleted,"
                            " or doesn't exist")

AUTH_TYPE_OAUTH = 'oauth'
# The token sources of a federated (OIDC) client, the same names as in the other KSM SDKs.
OIDC_TOKEN_FILE_ENV = 'KSM_OIDC_TOKEN_FILE'
OIDC_TOKEN_ENV = 'KSM_OIDC_TOKEN'


# An OIDC token is a signed JWT in compact form (three base64url parts joined by dots), at most
# this long, whatever its source. A token file larger than this is refused before it is read, so a
# wrong path (a device, a FIFO, a large file) can't fill memory or block a request.
OIDC_TOKEN_MAX_LENGTH = 16384
OIDC_TOKEN_RULE = 'three base64url parts, at most %d characters' % OIDC_TOKEN_MAX_LENGTH
_OIDC_TOKEN_SHAPE = re.compile(r'[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+')
# Text in a server reply that looks like a JWT. The SDK removes it from a rejection, in case the server
# echoes the token. One form starts with "eyI" or "eyJ", the base64url form of a JSON object. The other
# form is three base64url parts with dots between them. Its first two parts have 16 or more characters,
# so a host name with shorter labels stays. A host name with two long labels in a row goes too. Its last
# part can hold dots, so a token after a dotted word goes too. A match does not start after a letter, so
# a word such as "keyIdentifier" stays.
_OIDC_TOKEN_ECHO = re.compile(r'(?:(?<![A-Za-z])ey[IJ][A-Za-z0-9_.-]{8,}'
                              r'|(?<![A-Za-z0-9_-])[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_.-]{8,})')

_OIDC_SOURCE_OPTION = 'the oidc_token option'
_OIDC_SOURCE_CALLABLE = 'the oidc_token callable'
_OIDC_AUTH_TYPE_MISTYPED = "The authType in the configuration must be 'oauth' in lowercase, with no spaces"
_OIDC_ONE_TIME_TOKEN = 'This configuration holds an OIDC client, which does not use a one-time token'
_OIDC_NO_TOKEN_SOURCE = ('No OIDC token source is configured: pass the oidc_token option, or set {} or {}'
                         .format(OIDC_TOKEN_FILE_ENV, OIDC_TOKEN_ENV))
_OIDC_NO_HOSTNAME = ('The OIDC configuration is missing hostname: add it to the configuration, pass hostname,'
                     ' or set KSM_HOSTNAME')
# Commander also makes a federated config for vault-session access. That config has no appKey.
_OIDC_NO_APP_KEY = ('The OIDC configuration is missing appKey. A config that Commander makes for'
                    ' vault-session access is for Commander, not for this SDK')
_OIDC_OWNER_KEY_WARNING = ('The OIDC configuration has no appOwnerPublicKey. Reads work, but creating records'
                           ' in classic shared folders and uploading files will fail.')
_OIDC_OWNER_KEY_MISSING = ('The OIDC configuration has no appOwnerPublicKey. The SDK needs it to create a'
                           ' record in a classic shared folder or to upload a file.')
_OIDC_TOKEN_IGNORED = ("An OIDC token option is set, but the configuration is not a federated (authType"
                       " 'oauth') configuration. The SDK ignores the token and signs requests.")
_UNSAVED_CONFIG_WARNING = {
    ConfigKeys.KEY_SERVER_PUBLIC_KEY_ID: 'Could not save the serverPublicKeyId to the configuration.'
                                         ' The SDK keeps the id in memory only.',
    ConfigKeys.KEY_SERVER_PUBLIC_KEY: 'Could not save the serverPublicKey to the configuration.'
                                      ' The SDK keeps the key in memory only.',
}
# Hints for the server messages of a refused OIDC request, the same as in the other KSM SDKs
_OIDC_ADMIN_HINT = 'Check the federated client settings with your Keeper administrator'
_OIDC_HINTS = {
    'Token is invalid':
        "Check the token's issuer, subject, audience (https://<Keeper host>) and expiry against the federated client",
    'Unable to verify token':
        "Keeper could not fetch the issuer's signing keys (OIDC discovery or JWKS URI) over public HTTPS",
    'Federated authentication is not available': 'Federated authentication is not enabled on this Keeper server',
    'Federated authentication is only allowed for general clients': _OIDC_ADMIN_HINT,
    'Secrets Manager access is not allowed for this client': _OIDC_ADMIN_HINT,
    'Vault session is not available for this client': _OIDC_ADMIN_HINT,
}
_OIDC_HEADER_SIZE_HINT = ("A 400 reply without a Keeper error code can mean the request headers are too large;"
                          " check the OIDC token's size")


def _is_oidc_token_shape(token):
    return len(token) <= OIDC_TOKEN_MAX_LENGTH and _OIDC_TOKEN_SHAPE.fullmatch(token) is not None


def _is_oidc_config(config):
    """True for a federated (OIDC) client config. Only the exact authType 'oauth' counts.

    A case or space variant of 'oauth' raises KeeperOidcError, so the SDK never signs a request for a
    mistyped federated config.
    """
    auth_type = config.get(ConfigKeys.KEY_AUTH_TYPE)
    if auth_type == AUTH_TYPE_OAUTH:
        return True
    if isinstance(auth_type, str) and auth_type.strip().lower() == AUTH_TYPE_OAUTH:
        raise KeeperOidcError(_OIDC_AUTH_TYPE_MISTYPED)
    return False


def _is_existing_oidc_config(config):
    """_is_oidc_config for the constructor, before it parses a one-time token.

    A read through FileKeyValueStorage makes a missing file and rewrites a blank file. A token error must
    not change the file. So for a plain config file, this check reads the file directly first. A file that
    is missing, cannot be read, or is blank is not federated. A storage of another kind gets a full read.
    A storage does not have to be a KeyValueStorage. The check needs only its get method.
    """
    storage_type = type(config)
    if (getattr(storage_type, 'read_storage', None) is FileKeyValueStorage.read_storage
            and getattr(storage_type, 'get', None) is FileKeyValueStorage.get):
        try:
            with open(config.default_config_file_location, 'rb') as fh:
                # The same blank test as read_storage, which strips the text after the read
                if not fh.read().decode('utf-8', errors='replace').strip():
                    return False
        except OSError:
            return False
    return _is_oidc_config(config)


_PACKAGE = __name__.rpartition('.')[0] or __name__


def _in_package(module_name):
    return isinstance(module_name, str) and (module_name == _PACKAGE or module_name.startswith(_PACKAGE + '.'))


def _caller_stacklevel():
    """The warnings.warn stacklevel for a warning from the function that calls this function.

    The level points to the first frame outside of this package, so the warning shows the line of the
    application. The check uses module names only, so it does not use the file system.
    """
    level = 1
    frame = sys._getframe(1)
    try:
        while frame is not None and _in_package(frame.f_globals.get('__name__')):
            frame = frame.f_back
            level += 1
    finally:
        frame = None
    return level


def _env_value(name):
    """The value of the environment variable without the white space around it. A blank value counts as not set."""
    return (os.environ.get(name) or '').strip()


def _is_blank(value):
    return value is None or not str(value).strip()


def _scrub_oidc_echo(text):
    return _OIDC_TOKEN_ECHO.sub('[removed]', text)


def _token_file_os_problem(error_number):
    # Fixed texts only: the system message of an OSError holds the path.
    if error_number in (errno.ENOENT, errno.ENOTDIR, errno.ELOOP):
        return 'does not exist'
    if error_number in (errno.EACCES, errno.EPERM):
        return 'cannot be read: permission denied'
    return 'cannot be read'


def _read_oidc_token_file(path):
    """The text of the token file. Errors name KSM_OIDC_TOKEN_FILE, never the path or the content.

    The function raises the error after it closes the file and outside of an except block. So the error
    has no chained OSError, which holds the path. The function clears the read data first, so no traceback
    frame holds it.
    """
    problem = None
    text = data = chunk = None
    fd = None
    try:
        # os.stat follows symlinks, so a projected Kubernetes token (a symlink) still works. A FIFO
        # or a device fails this check and is never opened.
        st = os.stat(path)
        if not stat.S_ISREG(st.st_mode):
            problem = 'is not a regular file'
        elif st.st_size > OIDC_TOKEN_MAX_LENGTH:
            problem = 'is larger than {} bytes'.format(OIDC_TOKEN_MAX_LENGTH)
        else:
            # The path can change after os.stat. O_NONBLOCK keeps the open from waiting on a FIFO. fstat
            # checks the file that is open.
            fd = os.open(path, os.O_RDONLY | getattr(os, 'O_NONBLOCK', 0) | getattr(os, 'O_BINARY', 0))
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                problem = 'is not a regular file'
            else:
                # Read at most one byte past the limit, so a file that grew after os.stat fails too.
                data = b''
                while len(data) <= OIDC_TOKEN_MAX_LENGTH:
                    chunk = os.read(fd, OIDC_TOKEN_MAX_LENGTH + 1 - len(data))
                    if not chunk:
                        break
                    data += chunk
                if len(data) > OIDC_TOKEN_MAX_LENGTH:
                    problem = 'is larger than {} bytes'.format(OIDC_TOKEN_MAX_LENGTH)
                else:
                    try:
                        text = data.decode('utf-8')
                    except UnicodeDecodeError:
                        problem = 'is not UTF-8 text'
    except OSError as e:
        problem = _token_file_os_problem(e.errno)
    finally:
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass
    data = chunk = None
    if problem is not None:
        text = path = None
        raise KeeperOidcError('The file named by {} {}'.format(OIDC_TOKEN_FILE_ENV, problem),
                              token_source=OIDC_TOKEN_FILE_ENV)
    return text


def find_secrets_by_title(record_title, records):
    # Find all records with specified title
    records = records or []
    return [x for x in records if x.title == record_title]


def find_secret_by_title(record_title, records):
    # Find first record with specified title
    records = records or []
    return next((x for x in records if x.title == record_title), None)


# data class to represent parsed notation section
class NotationSection:
    def __init__(self, section: str):
        self.section: str = section     # section name - ex. prefix
        self.is_present: bool = False   # presence flag
        self.start_pos: int = -1        # section start pos in URI
        self.end_pos: int = -1          # section end pos in URI
        self.text: Optional[Tuple[str, str]] = None       # [unescaped, raw] text
        self.parameter: Optional[Tuple[str, str]] = None  # <field type>|<field label>|<file name>
        self.index1: Optional[Tuple[str, str]] = None     # numeric index [N] or []
        self.index2: Optional[Tuple[str, str]] = None     # property index - ex. field/name[0][middle]


class SecretsManager:

    notation_prefix = "keeper"
    default_key_id = "10"

    # Field types that can be inflated. Used for notation.
    inflate_ref_types = {
        "addressRef": ["address"],
        "cardRef": ["paymentCard", "text", "pinCode", "addressRef"]
    }

    def __init__(self,
                 token=None,
                 hostname=None,
                 verify_ssl_certs=True,
                 config=None,
                 log_level=None,
                 custom_post_function=None,
                 proxy_url=None,
                 server_public_key=None,
                 server_public_key_id=None,
                 oidc_token=None,
                 ):
        """Construct a SecretsManager client.

        Federated (OIDC) clients: a config with ``"authType": "oauth"`` has no private key. Every request
        carries a token from the client's identity provider instead. The SDK never binds such a config
        and never writes a token into it.

        :param oidc_token: The OIDC token (a signed JWT) for a federated config, or a callable that
            returns one. The SDK calls a callable for each request attempt, so it can return a fresh
            token. If omitted, the SDK reads the token from the file named by ``KSM_OIDC_TOKEN_FILE``
            (again for each attempt, so a rotated token such as a Kubernetes projected token works), or
            else from ``KSM_OIDC_TOKEN``. A blank variable counts as not set. When
            ``KSM_OIDC_TOKEN_FILE`` is set but the SDK cannot use the file, it does not use
            ``KSM_OIDC_TOKEN``. The SDK ignores this option for a config that is not federated.

        Custom-server-key parameters (KSM-932) — both optional, intended for
        isolated deployments where the server public key is not shipped with
        the SDK. Unused for standard Keeper deployments.

        :param server_public_key: Url-safe base64 of an EC P-256 public key
            to override the SDK's built-in server public key table. When
            provided, this key is persisted to config under
            ``serverPublicKey`` and used for all subsequent transmission-key
            encryption.
        :param server_public_key_id: Optional public key id to pair with
            ``server_public_key``. Persisted to config under
            ``serverPublicKeyId``. If omitted, an existing value in config
            is preserved.

        A federated config can fail to save these values, for example a read-only file. Then the SDK keeps
        each value in memory for this client and shows one warning for each value.

        Precedence when multiple provisioning paths supply a custom key:
        programmatic params (this constructor) > one-time-token segments
        > pre-existing config file values.
        """

        # Make sure the Python is 3.10 or higher. We'll handle Python 4 in the future :)
        python_version = sys.version_info
        if python_version.major < 3 or (python_version.major == 3 and python_version.minor < 10):
            raise Exception("KSM SDK requires Python 3.10 or greater")

        self.token = None
        self.hostname = None
        self.oidc_token = oidc_token
        # No frame of a constructor error keeps the token
        oidc_token = None

        # Init the log, create a logger for the core. The first config read can log.
        self._init_logger(log_level=log_level)
        self.logger = logging.getLogger(logger_name)

        # If the config is not defined and the KSM_CONFIG env var exists, get the config from the env var.
        config_from_env = config is None and os.environ.get("KSM_CONFIG") is not None
        if config_from_env:
            config = InMemoryKeyValueStorage(os.environ.get("KSM_CONFIG"))
        elif config is None:
            # This reads nothing yet. KSM_CONFIG_FILE can name a federated config.
            config = FileKeyValueStorage()

        # The constructor checks a federated config before it parses a token and before it writes to the
        # config. A mistyped authType fails here too, before a one-time token can bind the config.
        federated = _is_existing_oidc_config(config)
        if federated:
            # Any token that is not blank fails here, so a federated config never gets the IL5 key
            # material of a token
            self._check_oidc_config(config, token, hostname)
        elif token and not config_from_env:

            token = token.strip()
            token_parts = token.split(":")

            if len(token_parts) == 1:
                self.token = token
                self.hostname = self._one_time_token_hostname(hostname)
            else:
                prefix = token_parts[0].strip()
                token_host = keeper_servers.get(prefix.upper())

                if token_host:
                    # meaning that token contained abbreviation:
                    #   ex. 'US:ONE_TIME_TOKEN'
                    self.hostname = token_host
                elif prefix:
                    # meaning that token contained url prefix:
                    #   ex. ksm.company.com:ONE_TIME_TOKEN
                    self.hostname = prefix
                else:
                    # A blank prefix counts as not set, as for a token without a prefix
                    self.hostname = self._one_time_token_hostname(hostname)

                self.token = token_parts[1]

                # Layer 2: IL5 OTT carries embedded key material as extra segments
                # Format: IL5:[clientKey]:[keyId]:[serverPublicKeyBase64]
                if prefix.upper() == 'IL5' and len(token_parts) > 2:
                    if len(token_parts) != 4:
                        raise ValueError(
                            "Malformed IL5 one-time token: expected exactly 4 segments "
                            "'IL5:clientKey:keyId:serverPublicKeyBase64', got {}".format(len(token_parts)))
                    if not token_parts[2] or not token_parts[3]:
                        raise ValueError(
                            "Malformed IL5 one-time token: keyId and serverPublicKey segments must be non-empty")
                    try:
                        url_safe_str_to_bytes(token_parts[3])
                    except Exception:
                        raise ValueError(
                            "Malformed IL5 one-time token: serverPublicKey segment is not valid url-safe base64")
                    self._il5_key_id = token_parts[2]
                    self._il5_server_public_key = token_parts[3]

        # Accept the env var KSM_SKIP_VERIFY. Modules like 'requests' already use it.
        self.verify_ssl_certs = verify_ssl_certs
        if os.environ.get("KSM_SKIP_VERIFY") is not None:
            # We need to flip the value of KSM_SKIP_VERIFY, if true, we want verify_ssl_certs to be false.
            self.verify_ssl_certs = not bool(strtobool(os.environ.get("KSM_SKIP_VERIFY")))

        self.custom_post_function = custom_post_function

        self.config: KeyValueStorage = config
        # Config values that a federated config could not save, for example into a read-only file. The key
        # is the config key. The value is (the stored value at that time, the value in use).
        self._unsaved_config = {}
        self._warnings_given = set()

        if federated:
            # A federated client never binds, so nothing from a token goes into its config. The hostname
            # option applies only when KSM_HOSTNAME and the config have no hostname.
            self.hostname = helpers.server_setting(hostname)

        # If the server or client key are set in the args, make sure they makes it's way into the config. They
        # will override what is already in the config if they exist.
        if self.token is not None:
            config.set(ConfigKeys.KEY_CLIENT_KEY, self.token)
        if self.hostname is not None and not federated:
            config.set(ConfigKeys.KEY_HOSTNAME, self.hostname)

        # Layer 2: IL5 OTT with embedded key material — write before key ID validation runs
        if hasattr(self, '_il5_key_id'):
            config.set(ConfigKeys.KEY_SERVER_PUBLIC_KEY_ID, self._il5_key_id)
            config.set(ConfigKeys.KEY_SERVER_PUBLIC_KEY, self._il5_server_public_key)

        # Layer 3: programmatic injection — takes precedence over config file, written before validation
        if server_public_key:
            self._set_config_value(ConfigKeys.KEY_SERVER_PUBLIC_KEY, server_public_key, federated)
        if server_public_key_id:
            self._set_config_value(ConfigKeys.KEY_SERVER_PUBLIC_KEY_ID, server_public_key_id, federated)

        # Make sure our public key id is set and pointing an existing key. A federated config can be
        # read-only, for example a mounted Kubernetes Secret. So the SDK does not write the default into
        # it. It picks the key id for each request (see _transmission_key_settings).
        if federated:
            pass
        elif config.get(ConfigKeys.KEY_SERVER_PUBLIC_KEY_ID) is None:
            self.logger.debug("Setting public key id to the default: {}".format(SecretsManager.default_key_id))
            config.set(ConfigKeys.KEY_SERVER_PUBLIC_KEY_ID, SecretsManager.default_key_id)
        elif config.get(ConfigKeys.KEY_SERVER_PUBLIC_KEY_ID) not in keeper_public_keys:
            if not config.get(ConfigKeys.KEY_SERVER_PUBLIC_KEY):
                self.logger.debug("Public key id {} does not exists, set to default : {}".format(
                    config.get(ConfigKeys.KEY_SERVER_PUBLIC_KEY_ID),
                    SecretsManager.default_key_id))
                config.set(ConfigKeys.KEY_SERVER_PUBLIC_KEY_ID, SecretsManager.default_key_id)

        self.proxy_url = proxy_url or None

        self._init()

    @staticmethod
    def _one_time_token_hostname(hostname):
        """The hostname option for a one-time token that does not give a server.

        The SDK uses the rule of get_server. A blank value or a value that is not a string counts as not set.
        """
        host = helpers.server_setting(hostname)
        if host is None:
            raise ValueError('The hostname must be present in the token or provided as a parameter')
        return host

    def _check_oidc_config(self, config, token, hostname):
        """Check a federated config before the constructor parses a token, writes, or binds. Raises KeeperOidcError."""
        # The SDK refuses any token that is not blank, also a prefix such as 'US:' alone
        if token is not None and not _is_blank(token):
            raise KeeperOidcError(_OIDC_ONE_TIME_TOKEN)
        if _is_blank(config.get(ConfigKeys.KEY_CLIENT_ID)):
            raise KeeperOidcError('The OIDC configuration is missing clientId')
        if _is_blank(config.get(ConfigKeys.KEY_APP_KEY)):
            raise KeeperOidcError(_OIDC_NO_APP_KEY)
        # Without a hostname, the SDK would send the token to the default (US) server
        if not helpers.has_server(hostname, config):
            raise KeeperOidcError(_OIDC_NO_HOSTNAME)
        if self.oidc_token is None and not _env_value(OIDC_TOKEN_FILE_ENV) and not _env_value(OIDC_TOKEN_ENV):
            raise KeeperOidcError(_OIDC_NO_TOKEN_SOURCE)

    def _warn_once(self, key, message):
        """Show the warning one time for this client. The SDK logger is off by default, so this uses warnings.

        The warning shows the line of the application that called the SDK.
        """
        if key in self._warnings_given:
            return
        self._warnings_given.add(key)
        warnings.warn(message, UserWarning, stacklevel=_caller_stacklevel())

    def _config_value(self, key):
        """The config value in use: a value that the SDK could not save wins while the stored value stays the same"""
        stored = self.config.get(key)
        unsaved = self._unsaved_config.get(key)
        if unsaved is not None and unsaved[0] == stored:
            return unsaved[1]
        return stored

    def _set_config_value(self, key, value, federated):
        """Save a server key setting. A federated config keeps the value in memory if the save fails.

        A config that is not federated fails with the save error, as before.
        """
        if not federated:
            self.config.set(key, value)
            return
        stored = self.config.get(key)
        if stored == value:
            self._unsaved_config.pop(key, None)
            return
        saved = True
        try:
            self.config.set(key, value)
        except Exception:
            saved = False
        if saved:
            self._unsaved_config.pop(key, None)
            return
        # The SDK does not show the save error, because its message holds the config path. The SDK warns
        # after the except block. So a filter that makes the warning an error does not chain the save error.
        self._unsaved_config[key] = (stored, value)
        self._warn_once(('unsaved', key), _UNSAVED_CONFIG_WARNING[key])

    def _transmission_key_settings(self, federated):
        """The server key id and the custom server key (or None) for the next request"""
        key_id = self._config_value(ConfigKeys.KEY_SERVER_PUBLIC_KEY_ID)
        custom_key = self._config_value(ConfigKeys.KEY_SERVER_PUBLIC_KEY)
        if key_id is not None:
            key_id = str(key_id)
        # A federated config can have no key id or an id that this SDK does not know. The SDK does not
        # change the config for this: it uses the default, and the server answers with the id it wants.
        if federated and (_is_blank(key_id) or (key_id not in keeper_public_keys and not custom_key)):
            key_id = SecretsManager.default_key_id
        return key_id, custom_key

    @staticmethod
    def _init_logger(log_level=None):

        logger = logging.getLogger(logger_name)

        # If the log level was passed in, then we want to set up the logging. If not, there is no logging.
        if log_level is not None:

            # If the log level is a string, get the enum value.
            if type(log_level) is str:
                valid_log_levels = ["CRITICAL", "ERROR", "WARNING", "INFO", "DEBUG", "NOTSET"]
                if log_level not in valid_log_levels:
                    raise ValueError("Log level {} is invalid. Valid values are: {}".format(
                        log_level, ", ".join(valid_log_levels)))
                log_level = getattr(logging, log_level)

            logger.disabled = False
            logger.setLevel(log_level)

            # If we don't have my handlers, set the logger up with default settings. The handler and formatters
            # can be set outside of the SDK if an integration or company
            if len(logger.handlers) == 0:
                # Default to stderr
                sh = logging.StreamHandler()
                sh.setLevel(log_level)

                sh.setFormatter(logging.Formatter("%(asctime)s | %(name)s | %(levelname)s | %(message)s"))
                logger.addHandler(sh)
        else:
            logger.disabled = True

    def _init(self):

        if not self.verify_ssl_certs:
            self.logger.warning("WARNING: Running without SSL cert verification. "
                                "Execute 'SecretsManager(..., verify_ssl_certs=True)' or 'KSM_SKIP_VERIFY=FALSE' "
                                "to enable verification.")

        client_id = self.config.get(ConfigKeys.KEY_CLIENT_ID)

        if self.is_federated():
            # A federated client never binds. The config already has the client id and the app key. The
            # OIDC token takes the place of the private key. The constructor checked the config.
            if _is_blank(self.config.get(ConfigKeys.KEY_OWNER_PUBLIC_KEY)):
                self._warn_once('owner-key', _OIDC_OWNER_KEY_WARNING)
            return

        if self.oidc_token is not None:
            self._warn_once('token-ignored', _OIDC_TOKEN_IGNORED)

        unbound_token = False
        if self.token:
            unbound_token = True
            if client_id: # config is initialized
                client_key = self.token
                client_key_bytes = url_safe_str_to_bytes(client_key)
                client_key_hash = hmac.new(client_key_bytes, b'KEEPER_SECRETS_MANAGER_CLIENT_ID', 'sha512').digest()
                token_client_id = bytes_to_base64(client_key_hash)
                if token_client_id == client_id: # with same token - check if bound
                    app_key = self.config.get(ConfigKeys.KEY_APP_KEY)
                    if app_key: # and bound
                        unbound_token = False
                        self.logger.warning(f"The storage is already initialized with same token")
                    else: # not bound
                        self.logger.warning(f"The storage is already initialized but not bound")
                else: # initialized with different token
                    raise ValueError(f"The storage is already initialized with a different token - Client ID: {client_id}")

        if client_id and not unbound_token:
            self.logger.debug("Already bound")

            if self.config.get(ConfigKeys.KEY_CLIENT_KEY):
                self.config.delete(ConfigKeys.KEY_CLIENT_KEY)

        else:

            existing_secret_key = self.load_secret_key()

            if existing_secret_key is None:
                raise ValueError("Cannot locate One Time Token.")

            existing_secret_key_bytes = url_safe_str_to_bytes(existing_secret_key)
            digest = 'sha512'
            existing_secret_key_hash = bytes_to_base64(hmac.new(existing_secret_key_bytes,
                                                                      b'KEEPER_SECRETS_MANAGER_CLIENT_ID',
                                                                      digest).digest())

            self.config.delete(ConfigKeys.KEY_CLIENT_ID)
            self.config.delete(ConfigKeys.KEY_PRIVATE_KEY)
            if self.config.get(ConfigKeys.KEY_CLIENT_ID):
                self.config.delete(ConfigKeys.KEY_APP_KEY)

            self.config.set(ConfigKeys.KEY_CLIENT_ID, existing_secret_key_hash)

            private_key_str = self.config.get(ConfigKeys.KEY_PRIVATE_KEY)

            if not private_key_str:
                private_key_der = CryptoUtils.generate_private_key_der()
                self.config.set(ConfigKeys.KEY_PRIVATE_KEY, bytes_to_base64(private_key_der))

    def is_federated(self):
        """True for a federated (OIDC) client config, which sends an OIDC token instead of a signature.

        Raises KeeperOidcError when the authType is a case or space variant of 'oauth'.
        """
        return _is_oidc_config(self.config)

    def get_federated_token(self):
        """The OIDC token of a federated client, from its source as it is now. Raises KeeperOidcError."""
        return self._resolve_oidc_token()[0]

    def _resolve_oidc_token(self):
        """The OIDC token for one request attempt and the name of its source, as (token, source).

        The order is: the oidc_token option (a string, or a callable that the SDK calls), then the file
        named by KSM_OIDC_TOKEN_FILE, then KSM_OIDC_TOKEN. When KSM_OIDC_TOKEN_FILE is set but the file
        cannot be used, the SDK does not use KSM_OIDC_TOKEN. Errors name the source, never the token.
        """
        option = self.oidc_token
        if option is not None:
            if callable(option):
                source = _OIDC_SOURCE_CALLABLE
                failure = None
                try:
                    value = option()
                except Exception as e:
                    failure = type(e).__name__
                option = None
                if failure is not None:
                    # The class name only, and no chained error: the message of the error can hold a path or
                    # the token. The SDK raises outside of the except block, as for a token file.
                    raise KeeperOidcError('Getting the OIDC token from {} failed ({})'.format(source, failure),
                                          token_source=source)
                if inspect.isawaitable(value):
                    if inspect.iscoroutine(value):
                        value.close()
                    value = None
                    raise KeeperOidcError('The oidc_token callable returned an awaitable. The SDK does not'
                                          ' await it: pass a function that returns the token as a string',
                                          token_source=source)
                if not isinstance(value, str):
                    # A value that is not a string (bytes, for example) can still hold the token
                    value = None
                    raise KeeperOidcError('The oidc_token callable did not return a string', token_source=source)
            elif isinstance(option, str):
                source = _OIDC_SOURCE_OPTION
                value = option
            else:
                option = None
                raise KeeperOidcError('The oidc_token option is not a string or a callable',
                                      token_source=_OIDC_SOURCE_OPTION)
            option = None
        elif _env_value(OIDC_TOKEN_FILE_ENV):
            source = OIDC_TOKEN_FILE_ENV
            value = _read_oidc_token_file(_env_value(OIDC_TOKEN_FILE_ENV))
        elif _env_value(OIDC_TOKEN_ENV):
            source = OIDC_TOKEN_ENV
            value = os.environ.get(OIDC_TOKEN_ENV)
        else:
            raise KeeperOidcError(_OIDC_NO_TOKEN_SOURCE)
        token = value.strip()
        value = None
        if not token:
            raise KeeperOidcError('The OIDC token from {} is empty'.format(source), token_source=source)
        # Checked for every source, before anything is sent. The message never quotes the token.
        if not _is_oidc_token_shape(token):
            token = None
            raise KeeperOidcError('The OIDC token from {} is not a signed JWT ({})'.format(source, OIDC_TOKEN_RULE),
                                  token_source=source)
        return token, source

    def _encrypt_payload(self, transmission_key, payload, federated):
        """Encrypt the payload, then sign it or add the OIDC token. Returns (EncryptedPayload, token source).

        The token source is None for a client that is not federated. The token goes straight into
        encrypt_and_sign_payload, so no frame of _post_query holds the plain token.
        """
        if not federated:
            return self.encrypt_and_sign_payload(self.config, transmission_key, payload), None
        token, source = self._resolve_oidc_token()
        try:
            return self.encrypt_and_sign_payload(self.config, transmission_key, payload, token), source
        finally:
            token = None

    def load_secret_key(self):

        """Returns client_id from the environment variable, config file, or in the code"""

        # Case 1: Environment Variable
        env_secret_key = os.getenv('KSM_TOKEN')

        current_secret_key = None

        if env_secret_key:
            if ":" in env_secret_key:
                _, env_secret_key = env_secret_key.split(":", 1)

            current_secret_key = env_secret_key
            self.logger.info("Secret key found in environment variable")

        # Case 2: Code
        if not current_secret_key:
            code_secret_key = self.token

            if code_secret_key:
                current_secret_key = code_secret_key
                self.logger.info("Secret key found in code")

        # Case 3: Config storage
        if not current_secret_key:
            config_secret_key = self.config.get(ConfigKeys.KEY_CLIENT_KEY)

            if config_secret_key:
                current_secret_key = config_secret_key
                self.logger.info("Secret key found in configuration file")

        return current_secret_key

    @staticmethod
    def generate_transmission_key(key_id, custom_public_key_b64=None):
        """Generate a per-request transmission key wrapped with the server public key.

        :param key_id: Public key id used to look up the wrapping key in the
            built-in ``keeper_public_keys`` registry. When
            ``custom_public_key_b64`` is provided, ``key_id`` is treated as
            opaque metadata and not looked up.
        :param custom_public_key_b64: Optional url-safe base64 of an EC P-256
            public key (KSM-932). When supplied, this key wraps the
            transmission key instead of the built-in registry — supports
            isolated deployments where the server public key is not shipped
            with the SDK.
        """
        transmission_key = utils.generate_random_bytes(32)

        if custom_public_key_b64:
            server_public_raw_key_bytes = url_safe_str_to_bytes(custom_public_key_b64)
        elif key_id not in keeper_public_keys:
            raise ValueError("The public key id {} does not exist.".format(key_id))
        else:
            server_public_raw_key_bytes = url_safe_str_to_bytes(keeper_public_keys[key_id])

        encrypted_key = CryptoUtils.public_encrypt(transmission_key, server_public_raw_key_bytes)

        return TransmissionKey(key_id, transmission_key, encrypted_key)

    @staticmethod
    def encrypt_and_sign_payload(storage, transmission_key, payload, federated_token=None):
        """Encrypts the payload with the transmission key, then signs it with the client's private key.

        With ``federated_token`` (the OIDC token of a federated client) nothing is signed: the token is
        encrypted with the same transmission key and sent as ``Authorization: EncryptedBearer``. Keeper
        rejects a plain Bearer. Use ``EncryptedPayload.authorization_header()`` to get the header value.
        """

        try:
            if not (
                    isinstance(payload, GetPayload) or
                    isinstance(payload, UpdatePayload) or
                    isinstance(payload, CreatePayload) or
                    isinstance(payload, FileUploadPayload) or
                    isinstance(payload, CompleteTransactionPayload) or
                    isinstance(payload, DeletePayload) or
                    isinstance(payload, CreateFolderPayload) or
                    isinstance(payload, UpdateFolderPayload) or
                    isinstance(payload, DeleteFolderPayload)):
                raise Exception('Unknown payload type "%s"' % payload.__class__.__name__)

            payload_json_str = dict_to_json(payload.__dict__)
            payload_bytes = utils.string_to_bytes(payload_json_str)

            encrypted_payload = CryptoUtils.encrypt_aes(payload_bytes, transmission_key.key)
        except BaseException:
            # This frame does not keep the plain token if the payload step fails
            federated_token = None
            raise

        if federated_token:
            try:
                encrypted_token = CryptoUtils.encrypt_aes(utils.string_to_bytes(federated_token),
                                                          transmission_key.key)
            finally:
                # This frame does not keep the plain token if the encryption fails
                federated_token = None
            return EncryptedPayload(
                encrypted_payload,
                None,
                'EncryptedBearer %s' % bytes_to_base64(encrypted_token)
            )

        encrypted_key = transmission_key.encryptedKey
        signature_base = encrypted_key + encrypted_payload

        private_key = storage.get(ConfigKeys.KEY_PRIVATE_KEY)
        pk = CryptoUtils.der_base64_private_key_to_private_key(private_key)
        signature = CryptoUtils.sign(signature_base, pk)

        return EncryptedPayload(
            encrypted_payload,
            signature
        )

    @staticmethod
    def prepare_delete_payload(storage, record_uids):
        payload = DeletePayload()

        payload.clientVersion = keeper_secrets_manager_sdk_client_id
        payload.clientId = storage.get(ConfigKeys.KEY_CLIENT_ID)
        payload.recordUids = record_uids

        return payload

    @staticmethod
    def prepare_get_payload(storage, query_options: QueryOptions):
        payload = GetPayload()

        payload.clientVersion = keeper_secrets_manager_sdk_client_id
        payload.clientId = storage.get(ConfigKeys.KEY_CLIENT_ID)

        app_key_str = storage.get(ConfigKeys.KEY_APP_KEY)

        if not app_key_str:

            public_key_bytes = CryptoUtils.extract_public_key_bytes(storage.get(ConfigKeys.KEY_PRIVATE_KEY))
            public_key_base64 = bytes_to_base64(public_key_bytes)
            # passed once when binding
            payload.publicKey = public_key_base64

        if query_options:
            if query_options.records_filter:
                payload.requestedRecords = query_options.records_filter
            if query_options.folders_filter:
                payload.requestedFolders = query_options.folders_filter
            if query_options.request_links:
                payload.requestLinks = True

        return payload

    @staticmethod
    def prepare_create_payload(storage, create_options: CreateOptions, record_data_json_str, folder_key, is_drive=False):
        if is_drive:
            return SecretsManager.prepare_create_drive_payload(storage, create_options, record_data_json_str, folder_key)

        owner_public_key = storage.get(ConfigKeys.KEY_OWNER_PUBLIC_KEY)

        if not owner_public_key:
            if _is_oidc_config(storage):
                raise KeeperOidcError(_OIDC_OWNER_KEY_MISSING)
            raise KeeperError('Unable to create record - owner key is missing.'
                              ' Looks like application was created using'
                              ' out of date client (Web Vault or Commander)')

        owner_public_key_bytes = url_safe_str_to_bytes(owner_public_key)

        if not folder_key:
            raise KeeperError('Unable to create record - folder key for ' + create_options.folder_uid + ' is missing')

        record_key = generate_random_bytes(32)
        record_uid = generate_uid_bytes()

        record_data_bytes = utils.string_to_bytes(record_data_json_str)
        record_data_encrypted = CryptoUtils.encrypt_aes(record_data_bytes, record_key)

        record_key_encrypted = CryptoUtils.public_encrypt(record_key, owner_public_key_bytes)

        folder_key_encrypted = CryptoUtils.encrypt_aes(record_key, folder_key)

        payload = CreatePayload()

        payload.clientVersion = keeper_secrets_manager_sdk_client_id
        payload.clientId = storage.get(ConfigKeys.KEY_CLIENT_ID)
        payload.recordUid = CryptoUtils.bytes_to_url_safe_str(record_uid)
        payload.recordKey = bytes_to_base64(record_key_encrypted)
        payload.folderUid = create_options.folder_uid
        payload.folderKey = bytes_to_base64(folder_key_encrypted)
        payload.data = bytes_to_base64(record_data_encrypted)
        payload.subFolderUid = create_options.subfolder_uid

        return payload

    @staticmethod
    def prepare_create_drive_payload(storage, create_options: CreateOptions, record_data_json_str, folder_key):
        """
        Prepare a create_secret payload for an NSF folder.

        folder_key is the key of the folder that holds the new record. The server keeps the record key
        wrapped with that folder key and rejects record data under 412 encrypted bytes. The owner
        public key and the legacy folderKey field are not used.
        """

        if not folder_key:
            raise KeeperError('Unable to create record - folder key for '
                              f'{create_options.subfolder_uid or create_options.folder_uid} is missing')

        record_key = generate_random_bytes(32)
        record_uid = generate_uid_bytes()

        record_data_bytes = utils.pad_aes_gcm(utils.string_to_bytes(record_data_json_str))
        record_data_encrypted = CryptoUtils.encrypt_aes(record_data_bytes, record_key)

        record_key_encrypted = CryptoUtils.encrypt_aes(record_key, folder_key)

        payload = CreatePayload()

        payload.clientVersion = keeper_secrets_manager_sdk_client_id
        payload.clientId = storage.get(ConfigKeys.KEY_CLIENT_ID)
        payload.recordUid = CryptoUtils.bytes_to_url_safe_str(record_uid)
        payload.recordKey = bytes_to_base64(record_key_encrypted)
        payload.folderUid = create_options.folder_uid
        payload.data = bytes_to_base64(record_data_encrypted)
        payload.subFolderUid = create_options.subfolder_uid

        return payload

    @staticmethod
    def prepare_update_payload(storage, record, update_options=None):

        payload = UpdatePayload()

        payload.clientVersion = keeper_secrets_manager_sdk_client_id
        payload.clientId = storage.get(ConfigKeys.KEY_CLIENT_ID)

        # for update, uid of the record
        payload.recordUid = record.uid
        payload.revision = record.revision

        if update_options and update_options.links_to_remove:
            ltr = (update_options.links_to_remove
                   if isinstance(update_options.links_to_remove, list)
                   else [str(update_options.links_to_remove)])
            payload.links2Remove = ltr

            # NB! files[] are parsed from raw JSON and may not be up to date
            # file_refs = [f for f in record.files if f.f.get('fileUid') not in update_options.links_to_remove]
            # use raw JSON directly
            dic = utils.json_to_dict(record.raw_json)
            fields = dic.get('fields')
            if isinstance(fields, list):
                fref = [f for f in fields if f.get('type') == 'fileRef']
                if fref:
                    fld = fref[0]
                    val = fld.get('value')
                    if val and isinstance(val, list):
                        file_refs = [r for r in val if r not in update_options.links_to_remove]
                        if len(val) != len(file_refs):
                            fld['value'] = file_refs
                            record.raw_json = utils.dict_to_json(dic)

        raw_json_bytes = utils.string_to_bytes(record.raw_json)
        encrypted_raw_json_bytes = CryptoUtils.encrypt_aes(raw_json_bytes, record.record_key_bytes)

        payload.data = bytes_to_base64(encrypted_raw_json_bytes)

        # transaction_type - 'general' or 'rotation'
        if update_options and update_options.transaction_type:
            payload.transactionType = update_options.transaction_type

        return payload

    @staticmethod
    def prepare_complete_transaction_payload(storage, record_uid):

        payload = CompleteTransactionPayload()

        payload.clientVersion = keeper_secrets_manager_sdk_client_id
        payload.clientId = storage.get(ConfigKeys.KEY_CLIENT_ID)
        payload.recordUid = record_uid

        return payload

    @staticmethod
    def prepare_file_upload_payload(storage, owner_record, file: KeeperFileUpload):

        owner_public_key = storage.get(ConfigKeys.KEY_OWNER_PUBLIC_KEY)

        if not owner_public_key:
            if _is_oidc_config(storage):
                raise KeeperOidcError(_OIDC_OWNER_KEY_MISSING)
            raise KeeperError('Unable to upload file - owner key is missing. Looks like application was created '
                              'using out date client (Web Vault or Commander)')

        owner_public_key_bytes = url_safe_str_to_bytes(owner_public_key)

        file_record_dict = {
            'name': file.Name,
            'size': len(file.Data),
            'title': file.Title,
            'lastModified': now_milliseconds(),
            'type': file.Type
        }

        file_record_json_str = dict_to_json(file_record_dict)
        file_record_bytes = utils.string_to_bytes(file_record_json_str)

        file_record_key = generate_random_bytes(32)
        file_record_uid = generate_random_bytes(16)
        file_record_uid_str = CryptoUtils.bytes_to_url_safe_str(file_record_uid)

        encrypted_file_record_bytes = CryptoUtils.encrypt_aes(file_record_bytes, file_record_key)
        encrypted_file_record_key = CryptoUtils.public_encrypt(file_record_key, owner_public_key_bytes)
        encrypted_link_key_bytes = CryptoUtils.encrypt_aes(file_record_key, owner_record.record_key_bytes)

        encrypted_file_data = CryptoUtils.encrypt_aes(file.Data, file_record_key)

        # Add fileRef here
        rec_dict = owner_record.dict
        fields = rec_dict.get('fields')

        file_refs = [f for f in fields if f['type'] == 'fileRef']

        if not file_refs:
            fields.append({'type': 'fileRef', 'value': [file_record_uid_str]})
        else:
            file_uid_list = file_refs[0].get('value')
            file_uid_list.append(file_record_uid_str)

        owner_record.raw_json = utils.dict_to_json(rec_dict)

        owner_record_bytes = string_to_bytes(owner_record.raw_json)

        encrypted_owner_record_bytes = CryptoUtils.encrypt_aes(owner_record_bytes, owner_record.record_key_bytes)
        encrypted_owner_record_str = CryptoUtils.bytes_to_url_safe_str(encrypted_owner_record_bytes)

        payload = FileUploadPayload()
        payload.clientVersion = keeper_secrets_manager_sdk_client_id
        payload.clientId = storage.get(ConfigKeys.KEY_CLIENT_ID)
        payload.fileRecordUid = file_record_uid_str
        payload.fileRecordData = CryptoUtils.bytes_to_url_safe_str(encrypted_file_record_bytes)
        payload.fileRecordKey = bytes_to_base64(encrypted_file_record_key)
        payload.ownerRecordUid = owner_record.uid
        payload.ownerRecordRevision = owner_record.revision

        payload.ownerRecordData = encrypted_owner_record_str

        payload.linkKey = bytes_to_base64(encrypted_link_key_bytes)

        payload.fileSize = len(encrypted_file_data)
        return {
            'payload': payload,
            'encryptedFileData': encrypted_file_data
        }

    @staticmethod
    def prepare_create_folder_payload(storage, create_options, folder_name, shared_folder_key, is_drive=False):
        """
        Prepare a create_folder payload for a legacy shared folder.

        sharedFolderUid is create_options.folder_uid, parentUid is create_options.subfolder_uid, and
        shared_folder_key is the key of the shared folder. The new folder key and the folder name use
        AES-CBC, the format that other clients read.

        The SDK does not create a folder in an NSF (Keeper Drive) folder. is_drive stays for source
        compatibility; is_drive=True raises KeeperError and builds no payload. An empty or blank
        create_options.folder_uid also raises KeeperError, because the server sends a request with an
        empty or blank sharedFolderUid to the NSF path.
        """

        if is_drive:
            raise KeeperError(_DRIVE_FOLDER_CREATE_REFUSED)
        if not str(create_options.folder_uid or '').strip():
            raise KeeperError('Unable to create folder - the shared folder UID is missing.')

        payload = CreateFolderPayload()

        payload.clientVersion = keeper_secrets_manager_sdk_client_id
        payload.clientId = storage.get(ConfigKeys.KEY_CLIENT_ID)
        payload.sharedFolderUid = create_options.folder_uid
        payload.parentUid = create_options.subfolder_uid

        folder_uid = generate_uid_bytes()
        payload.folderUid = CryptoUtils.bytes_to_url_safe_str(folder_uid)

        folder_key = generate_random_bytes(32)
        encrypted_folder_key = CryptoUtils.encrypt_aes_cbc(folder_key, shared_folder_key)
        payload.sharedFolderKey = CryptoUtils.bytes_to_url_safe_str(encrypted_folder_key)

        folder_json = dict_to_json({"name": folder_name})
        folder_data_bytes = string_to_bytes(folder_json)
        encrypted_folder_data = CryptoUtils.encrypt_aes_cbc(folder_data_bytes, folder_key)
        payload.data = CryptoUtils.bytes_to_url_safe_str(encrypted_folder_data)

        return payload

    @staticmethod
    def prepare_update_folder_payload(storage, folder_uid, folder_name, folder_key, use_gcm=False, folder_data=None):
        """
        Build an update_folder payload only. update_folder() checks the folder kind before it sends one.

        Supply the complete folder_data to keep its other fields. Without it, this helper sends only the name.
        """

        if folder_data is not None and not isinstance(folder_data, dict):
            raise KeeperError(f'Unable to update folder - folder data for {folder_uid} is not a JSON object')

        payload = UpdateFolderPayload()

        payload.clientVersion = keeper_secrets_manager_sdk_client_id
        payload.clientId = storage.get(ConfigKeys.KEY_CLIENT_ID)
        payload.folderUid = folder_uid

        updated_data = dict(folder_data) if folder_data is not None else {}
        updated_data['name'] = folder_name
        folder_json = dict_to_json(updated_data)
        folder_data_bytes = utils.string_to_bytes(folder_json)
        if use_gcm:
            encrypted_folder_data = CryptoUtils.encrypt_aes(folder_data_bytes, folder_key)
        else:
            encrypted_folder_data = CryptoUtils.encrypt_aes_cbc(folder_data_bytes, folder_key)
        payload.data = CryptoUtils.bytes_to_url_safe_str(encrypted_folder_data)

        return payload

    @staticmethod
    def prepare_delete_folder_payload(storage, folder_uids, force_deletion):
        """
        Build a delete_folder payload only. delete_folder() checks the folder kind before it sends one.
        """

        payload = DeleteFolderPayload()

        payload.clientVersion = keeper_secrets_manager_sdk_client_id
        payload.clientId = storage.get(ConfigKeys.KEY_CLIENT_ID)
        payload.folderUids = folder_uids
        payload.forceDeletion = force_deletion

        return payload

    def _post_query(self, path, payload):

        # Read for each request, so a config file that changes takes effect on the next request
        federated = self.is_federated()
        # A federated client checks the hostname for each request too. Without a hostname, the URL gets
        # the default (US) server. KSM_HOSTNAME and the config can change after the constructor. The SDK
        # reads the server setting one time, so the check and the URL use the same value.
        server_to_use = helpers.first_server(self.hostname, self.config)
        if federated and server_to_use is None:
            raise KeeperOidcError(_OIDC_NO_HOSTNAME)
        keeper_server = helpers.server_host(server_to_use or keeper_servers.get('US'))
        url = "https://%s/api/rest/sm/v1/%s" % (keeper_server, path)

        throttle_attempt = 0
        key_rotation_attempt = 0

        while True:

            transmission_key_id, custom_key = self._transmission_key_settings(federated)
            transmission_key = self.generate_transmission_key(transmission_key_id, custom_key)
            # A federated client resolves and encrypts the OIDC token again for every attempt
            encrypted_payload_and_signature, token_source = self._encrypt_payload(transmission_key, payload,
                                                                                  federated)

            if self.custom_post_function and path == 'get_secret':
                ksm_rs = self.custom_post_function(url, transmission_key, encrypted_payload_and_signature, self.verify_ssl_certs, self.proxy_url)
            else:
                ksm_rs = self.post_function(url, transmission_key, encrypted_payload_and_signature, self.verify_ssl_certs, self.proxy_url)

            # If we are ok, then break out of the while loop
            if ksm_rs.status_code == 200:
                break

            # The backend throttles with HTTP 403 {"error":"throttled"}. Retry with exponential
            # backoff + jitter before falling through to generic error handling. Checked before
            # handler_http_error so the existing key-rotation retry path is left untouched.
            # Gated on the 403 status so a non-403 response (e.g. 500/502) that happens to carry
            # a {"error":"throttled"} body is not mistaken for a throttle and retried.
            if ksm_rs.status_code == 403:
                retry_after = self._parse_throttle(ksm_rs.http_response)
                if retry_after is not None:
                    if throttle_attempt >= MAX_THROTTLE_RETRIES:
                        raise KeeperThrottleError(
                            "Request throttled by Keeper backend; exhausted %d retries"
                            % MAX_THROTTLE_RETRIES)
                    delay = self._throttle_delay(throttle_attempt, retry_after)
                    self.logger.warning(
                        "Request throttled (attempt %d/%d); retrying in %.1fs"
                        % (throttle_attempt + 1, MAX_THROTTLE_RETRIES, delay))
                    time.sleep(delay)
                    throttle_attempt += 1
                    continue

            # Key-rotation guard. A custom server public key (IL5) must never be silently
            # replaced by a standard key; raise immediately. For standard key rotation, bound
            # the retry count so a persistently misbehaving backend cannot loop indefinitely.
            key_id = self._parse_key_rotation(ksm_rs.http_response)
            if key_id is not None:
                if custom_key:
                    raise KeeperError(
                        "Server rejected the custom server public key (id %s); "
                        "suggested key id %s is incompatible with this deployment. "
                        "Update the KSM configuration with a valid server public key."
                        % (transmission_key_id, key_id))
                if key_rotation_attempt >= MAX_KEY_ROTATION_RETRIES:
                    raise KeeperError(
                        "Server key rotation exhausted %d retries; "
                        "suggested key id %s was not accepted"
                        % (MAX_KEY_ROTATION_RETRIES, key_id))
                if str(key_id) not in keeper_public_keys:
                    raise ValueError("The public key at {} does not exist in the SDK".format(key_id))
                # A federated config keeps the new id in memory if it cannot save it
                self._set_config_value(ConfigKeys.KEY_SERVER_PUBLIC_KEY_ID, str(key_id), federated)
                self.logger.info("Key rotation: switching to public key %s (attempt %d/%d)"
                                 % (key_id, key_rotation_attempt + 1, MAX_KEY_ROTATION_RETRIES))
                key_rotation_attempt += 1
                continue

            if federated:
                self._raise_oidc_rejection(ksm_rs.http_response, token_source)

            # Handle the error. Handling will throw an exception if it doesn't want us to retry.
            self.handler_http_error(ksm_rs.http_response)

        if ksm_rs.data:
            return CryptoUtils.decrypt_aes(ksm_rs.data, transmission_key.key)
        else:
            return ksm_rs.data

    @staticmethod
    def post_function(url, transmission_key, encrypted_payload_and_signature, verify_ssl_certs=True, proxy_url=None):

        request_headers = {
            'Content-Type': 'application/octet-stream',
            'Content-Length': str(len(encrypted_payload_and_signature.encrypted_payload)),
            'PublicKeyId': str(transmission_key.publicKeyId),
            'TransmissionKey': bytes_to_base64(transmission_key.encryptedKey),
            'Authorization': SecretsManager._authorization_header(encrypted_payload_and_signature)
        }

        with guard_invalid_url():
            rs = requests.post(
                url,
                headers=request_headers,
                data=encrypted_payload_and_signature.encrypted_payload,
                verify=verify_ssl_certs,
                proxies=SecretsManager.__get_proxies(proxy_url)
            )

        ksm_rs = KSMHttpResponse(rs.status_code, rs.content, rs)

        return ksm_rs

    @staticmethod
    def __upload_file_function(url, upload_parameters, encrypted_file_data, verify_ssl_certs=True, proxy_url=None):
        """Upload file to the server"""
        files = {'file': encrypted_file_data}

        with guard_invalid_url():
            rs = requests.post(url,
                               data=upload_parameters,
                               files=files,
                               verify=verify_ssl_certs,
                               proxies=SecretsManager.__get_proxies(proxy_url)
                               )

        rs_status_code = rs.status_code
        rs_data = rs.text

        return {
            'isOk': rs.ok,
            'statusCode': rs_status_code,
            'data': rs_data
        }

    @staticmethod
    def __get_proxies(proxy_url):
        if proxy_url:
            return { "https": proxy_url }
        else:
            return None

    @staticmethod
    def _parse_throttle(http_response):
        """If the response is a backend throttle error, return its retry_after (>= 0), else None.

        Throttle responses are HTTP 403 with a JSON body {"error":"throttled", ...} and an
        optional numeric "retry_after" field (seconds). Returns None for any non-throttle
        response (including non-JSON bodies) so the caller falls through to normal error handling.
        """
        try:
            response_dict = utils.json_to_dict(http_response.text)
        except Exception:
            return None
        # JSON that is not an object (a list, for example) is not a throttle reply
        if not isinstance(response_dict, dict):
            return None
        if response_dict.get('result_code', response_dict.get('error')) != 'throttled':
            return None
        try:
            retry_after = float(response_dict.get('retry_after', 0) or 0)
        except (TypeError, ValueError):
            retry_after = 0.0
        return max(retry_after, 0.0)

    @staticmethod
    def _parse_key_rotation(http_response):
        """If the response requests a public-key rotation, return the suggested key_id, else None.

        Key-rotation responses carry {"error": "key", "key_id": N} (or "result_code": "key").
        Returns None for any non-key-rotation response (including non-JSON bodies).
        """
        try:
            response_dict = utils.json_to_dict(http_response.text)
        except Exception:
            return None
        if not isinstance(response_dict, dict):
            return None
        if response_dict.get('result_code', response_dict.get('error')) != 'key':
            return None
        return response_dict.get('key_id')

    @staticmethod
    def _authorization_header(encrypted_payload_and_signature):
        # A payload object of a custom post function can be a different class
        if hasattr(encrypted_payload_and_signature, 'authorization_header'):
            return encrypted_payload_and_signature.authorization_header()
        return getattr(encrypted_payload_and_signature, 'authorization', None) \
            or 'Signature %s' % bytes_to_base64(encrypted_payload_and_signature.signature)

    def _raise_oidc_rejection(self, rs, token_source):
        """Raise the error for a federated request that the server refused (not a throttle or a key rotation).

        The text names the token source, never the token. The SDK does not log the raw reply. The server can
        echo the token. So the SDK removes text that looks like a JWT from the code, the message, and a text
        additional_info. It drops an additional_info that is not text or a number.
        """
        status = rs.status_code
        try:
            body = json.loads(rs.text) if rs.text else None
        except (ValueError, RecursionError):
            body = None
        if not isinstance(body, dict):
            body = {}

        def server_text(value, limit):
            if value is None or isinstance(value, (dict, list)):
                return ''
            return _scrub_oidc_echo(str(value)).strip()[:limit].rstrip()

        def without_period(text):
            return text[:-1] if text.endswith('.') else text

        code = server_text(body.get('result_code', body.get('error')), 100)
        message = without_period(server_text(body.get('message'), 300))
        additional_info = body.get('additional_info')
        body = None
        if isinstance(additional_info, str):
            additional_info = _scrub_oidc_echo(additional_info)
        elif not isinstance(additional_info, (int, float)):
            # The scrub does not reach the values in a dict or a list
            additional_info = None
        if code == 'invalid_client_version':
            self.logger.error("Client version {} was not registered in the backend".format(
                keeper_secrets_manager_sdk_client_id))
        # Some refusals have their reason only in additional_info
        detail = message or without_period(server_text(additional_info, 300))
        if code == 'key' and not detail:
            # A key reply with no key id, the same reason as for a signed client
            detail = 'The public key is blank from the server'

        text = 'The server rejected the OIDC request (HTTP {}, {})'.format(status, code or 'no error code')
        if detail:
            text += ': ' + detail
        text += '. The SDK sent the token from ' + token_source
        hint = _OIDC_HINTS.get(message)
        if hint is None and status == 400 and not code:
            hint = _OIDC_HEADER_SIZE_HINT
        if hint:
            text += '. ' + hint
        self.logger.error(text)
        raise KeeperError(text, result_code=code or None, status_code=status, additional_info=additional_info)

    @staticmethod
    def _throttle_delay(attempt, retry_after=0.0):
        """Compute the throttle backoff delay in seconds for a 0-based attempt number.

        Uses retry_after when the server provides one (> 0), otherwise exponential backoff
        (BASE_THROTTLE_DELAY_SEC * 2**attempt -> 11s, 22s, 44s, 88s, 176s). A +/- 25% jitter is
        then applied to desynchronize concurrent clients retrying at the same time.
        """
        if retry_after and retry_after > 0:
            delay = retry_after
        else:
            delay = BASE_THROTTLE_DELAY_SEC * (2 ** attempt)
        delay += delay * random.uniform(-0.25, 0.25)
        return delay

    def handler_http_error(self, rs):

        log_level = logging.ERROR
        try:
            # Decode the JSON content, throw exception if not JSON
            response_dict = utils.json_to_dict(rs.text)
            # JSON that is not an object (a list, for example) goes to the HTTPError at the end too
            if not isinstance(response_dict, dict):
                raise json.JSONDecodeError("Not JSON", "NONE", 0)

            # Try to get the error from result_code, then from error.
            error = response_dict.get('result_code', response_dict.get('error'))

            if error == 'invalid_client_version':
                self.logger.error("Client version {} was not registered in the backend".format(
                    keeper_secrets_manager_sdk_client_id))
                msg = response_dict.get('additional_info')

            # The server wants us to use a different public key.
            elif error == 'key':
                key_id = response_dict.get("key_id")
                self.logger.info("Server has requested we use public key {}".format(key_id))

                if key_id is None:
                    raise ValueError("The public key is blank from the server")

                # The same rules as the key-rotation guard in _post_query, for a direct call
                if self._config_value(ConfigKeys.KEY_SERVER_PUBLIC_KEY):
                    raise KeeperError(
                        "Server rejected the custom server public key (id %s); "
                        "suggested key id %s is incompatible with this deployment. "
                        "Update the KSM configuration with a valid server public key."
                        % (self._config_value(ConfigKeys.KEY_SERVER_PUBLIC_KEY_ID), key_id))
                if str(key_id) not in keeper_public_keys:
                    raise ValueError("The public key at {} does not exist in the SDK".format(key_id))

                self._set_config_value(ConfigKeys.KEY_SERVER_PUBLIC_KEY_ID, str(key_id), self.is_federated())

                # This is not an error, it's info. Make it so the 'finally' display info about the
                # key change.
                log_level = logging.DEBUG

                # The only non-exception exit from this method
                return True
            else:
                msg = "Error: {}, message={}".format(error, response_dict.get('message', "NA"))

            # Some refusals, for example an NSF validation error, have their reason only in additional_info
            raise KeeperError(msg, result_code=error, status_code=rs.status_code,
                              additional_info=response_dict.get('additional_info'))

        except json.JSONDecodeError as _:
            # The content wasn't JSON. Let the catch-all exception at the end handle it.
            pass
        except KeeperError as err:
            # This was one of our exceptions, just rethrow it.
            raise err
        finally:
            self.logger.log(log_level, "Error: {} (http error code {}): {}".format(
                rs.reason,
                rs.status_code,
                rs.text
            ))

        # This is a unknown error, not one of ours, just throw a HTTPError
        reason = f", Reason: {str(rs.reason)}" if rs.reason else ""
        message = f", Message: {str(rs.text)}" if rs.text else ""
        raise requests.HTTPError(f"Status Code: {rs.status_code}{reason}{message}", response=rs)

    @staticmethod
    def get_shared_folder_key(folders: list, response_folders: list, parent: str):
        folders = folders or []
        response_folders = response_folders or []
        visited = set()
        while True:
            if parent in visited:
                raise KeeperError(f"Folder data inconsistent - parent cycle detected at folder UID {parent}")
            visited.add(parent)
            parent_folder = next((x for x in response_folders if x.get('folderUid', None) == parent), None)
            if parent_folder is None:
                return None
            if not parent_folder.get('parent', ''):
                shared_folder = next((x for x in folders if x.folder_uid == parent_folder.get('folderUid', None)), None)
                if shared_folder is None:
                    return None
                else:
                    return shared_folder.folder_key
            parent = parent_folder.get('parent', '')

    def _post_read_query(self, path, payload):
        """
        Post a read query that can bind a new client: get_secret or get_folders.

        If the query fails while the client is not bound yet (no appKey), remove
        a file config and raise the "Initialization failed" error. get_secrets()
        and get_folders() share this cleanup.
        """

        try:
            return self._post_query(path, payload)
        except Exception as e:
            if self.config.get(ConfigKeys.KEY_APP_KEY) is None:
                if isinstance(self.config, FileKeyValueStorage):
                    try:
                        os.remove(self.config.default_config_file_location)
                    except OSError:
                        pass
                    raise KeeperError(
                        "Initialization failed: '{}' has been removed. "
                        "Please generate a new One-Time Token and try again.".format(
                            self.config.default_config_file_location
                        )
                    ) from e
            raise

    def _fetch_folders_response(self):
        """
        Send one get_folders request and return the response and the application key.

        For a new client, this read also stores the application key from the response.
        """

        payload = SecretsManager.prepare_get_payload(self.config, None)
        decrypted_response_bytes = self._post_read_query('get_folders', payload)
        decrypted_response_str = utils.bytes_to_string(decrypted_response_bytes)
        decrypted_response_dict = utils.json_to_dict(decrypted_response_str) or {}

        if decrypted_response_dict.get('encryptedAppKey'):
            encrypted_master_key = url_safe_str_to_bytes(decrypted_response_dict.get('encryptedAppKey'))
            client_key_b64 = self.config.get(ConfigKeys.KEY_CLIENT_KEY)
            if client_key_b64 is None:
                raise KeeperError(
                    "Required config key 'clientKey' is missing. Reinitialize the SDK "
                    "with a fresh One-Time Token to repair the configuration."
                )
            client_key = url_safe_str_to_bytes(client_key_b64)
            secret_key = CryptoUtils.decrypt_aes(encrypted_master_key, client_key)
            self.config.set(ConfigKeys.KEY_APP_KEY, bytes_to_base64(secret_key))
            self.config.delete(ConfigKeys.KEY_CLIENT_KEY)
            if decrypted_response_dict.get('appOwnerPublicKey'):
                appOwnerPublicKeyBytes = url_safe_str_to_bytes(decrypted_response_dict.get('appOwnerPublicKey'))
                self.config.set(ConfigKeys.KEY_OWNER_PUBLIC_KEY, bytes_to_base64(appOwnerPublicKeyBytes))

        app_key_b64 = self.config.get(ConfigKeys.KEY_APP_KEY)
        if app_key_b64 is None:
            raise KeeperError(
                "Required config key 'appKey' is missing. Reinitialize the SDK "
                "with a fresh One-Time Token to repair the configuration."
            )
        app_key = base64_to_bytes(app_key_b64)
        return decrypted_response_dict, app_key

    def fetch_and_decrypt_folders(self):
        decrypted_response_dict, app_key = self._fetch_folders_response()
        response_folders = decrypted_response_dict.get("folders", []) or []
        if not response_folders:
            return []

        folders = []
        for folder in response_folders:
            try:
                folder_key_raw = folder.get('folderKey')
                folder_parent = folder.get('parent', '') or ''
                gcm_folder_name = None
                if not folder_parent:
                    folder_key = CryptoUtils.decrypt_aes(utils.base64_to_bytes(folder_key_raw), app_key)
                    # Try AES-GCM first for a top-level folder name, then AES-CBC. get_folders() cannot tell an
                    # NSF folder from a legacy one, so only use_gcm is set here.
                    gcm_folder_name = helpers.get_drive_folder_name(folder.get('data', ''), folder_key)
                    use_gcm = gcm_folder_name is not None
                else:
                    shared_folder_key = SecretsManager.get_shared_folder_key(folders, response_folders, folder_parent)
                    folder_key_bytes = utils.base64_to_bytes(folder_key_raw)
                    if len(folder_key_bytes) == 60:
                        folder_key = CryptoUtils.decrypt_aes(folder_key_bytes, shared_folder_key)
                        use_gcm = True
                    else:
                        folder_key = CryptoUtils.decrypt_aes_cbc(folder_key_bytes, shared_folder_key)
                        use_gcm = False

                folder_name = ''
                folder_data_dict = None
                folder_data = folder.get('data', '')
                if gcm_folder_name is not None:
                    folder_name = gcm_folder_name
                elif folder_data:
                    folder_data_bytes = utils.base64_to_bytes(folder_data)
                    if use_gcm:
                        folder_data_json = CryptoUtils.decrypt_aes(folder_data_bytes, folder_key)
                    else:
                        folder_data_json = CryptoUtils.decrypt_aes_cbc(folder_data_bytes, folder_key)
                    folder_data_dict = json.loads(folder_data_json.decode())
                    folder_name = folder_data_dict.get('name', '') or ''
                fldr = KeeperFolder(folder_key,
                                    folder.get('folderUid', '') or '',
                                    folder_parent,
                                    folder_name,
                                    use_gcm,
                                    data=folder_data_dict)
                folders.append(fldr)
            except Exception as e:
                self.logger.error('Folder %s skipped due to error: %s', folder.get('folderUid', ''), e)
        return folders


    def fetch_and_decrypt_secrets(self, query_options: QueryOptions):
        payload = SecretsManager.prepare_get_payload(self.config, query_options=query_options)

        decrypted_response_bytes = self._post_read_query('get_secret', payload)

        decrypted_response_str = utils.bytes_to_string(decrypted_response_bytes)
        decrypted_response_dict = utils.json_to_dict(decrypted_response_str) or {}

        records = []
        shared_folders = []

        just_bound = False

        if decrypted_response_dict.get('encryptedAppKey'):
            just_bound = True

            encrypted_master_key = url_safe_str_to_bytes(decrypted_response_dict.get('encryptedAppKey'))
            client_key_b64 = self.config.get(ConfigKeys.KEY_CLIENT_KEY)
            if client_key_b64 is None:
                raise KeeperError(
                    "Required config key 'clientKey' is missing. Reinitialize the SDK "
                    "with a fresh One-Time Token to repair the configuration."
                )
            client_key = url_safe_str_to_bytes(client_key_b64)
            secret_key = CryptoUtils.decrypt_aes(encrypted_master_key, client_key)
            self.config.set(ConfigKeys.KEY_APP_KEY, bytes_to_base64(secret_key))

            self.config.delete(ConfigKeys.KEY_CLIENT_KEY)

            if decrypted_response_dict.get('appOwnerPublicKey'):
                appOwnerPublicKeyBytes = url_safe_str_to_bytes(decrypted_response_dict.get('appOwnerPublicKey'))
                self.config.set(ConfigKeys.KEY_OWNER_PUBLIC_KEY, bytes_to_base64(appOwnerPublicKeyBytes))

        else:
            app_key_b64 = self.config.get(ConfigKeys.KEY_APP_KEY)
            if app_key_b64 is None:
                raise KeeperError(
                    "Required config key 'appKey' is missing. Reinitialize the SDK "
                    "with a fresh One-Time Token to repair the configuration."
                )
            secret_key = base64_to_bytes(app_key_b64)

        records_resp = decrypted_response_dict.get('records')
        folders_resp = decrypted_response_dict.get('folders')

        self.logger.debug("Individual record count: {}".format(len(records_resp or [])))
        self.logger.debug("Folder count: {}".format(len(folders_resp or [])))

        sm_response = SecretsManagerResponse()
        # Only an NSF folder entry has "data", also when the SDK cannot decrypt the entry
        sm_response.drive_folder_uids = {f.get('folderUid') for f in (folders_resp or [])
                                         if isinstance(f, dict) and f.get('folderUid') and f.get('data')}

        if records_resp:
            for r in records_resp:
                try:
                    record = Record(r, secret_key)
                    record.links = r.get('links') or []
                    records.append(record)
                except Exception as err:
                    msg = f"{err.__class__.__name__}, {str(err)}"
                    sm_response.bad_records.append({
                        "r": r,
                        "err": msg
                    })

        if folders_resp:
            for f in folders_resp:
                try:
                    folder = Folder(f, secret_key)
                    records.extend(folder.records)
                    sm_response.bad_records.extend(folder.bad_records)
                    shared_folders.append(folder)
                except Exception as err:
                    msg = f"{err.__class__.__name__}, {str(err)}"
                    sm_response.bad_folders.append({
                        "f": f,
                        "err": msg
                    })

        seen_uids = set()
        deduped = []
        for r in records:
            if r.uid not in seen_uids:
                seen_uids.add(r.uid)
                deduped.append(r)
        records = deduped

        # A record is an NSF record when an NSF folder entry holds it
        drive_record_uids = {r.get('recordUid') for f in (folders_resp or [])
                             if isinstance(f, dict) and f.get('folderUid') in sm_response.drive_folder_uids
                             for r in (f.get('records') or []) if isinstance(r, dict)}
        for record in records + [r for f in shared_folders for r in f.records]:
            record.is_drive = record.uid in drive_record_uids

        self.logger.debug("Total record count: {}".format(len(records)))

        if 'appData' in decrypted_response_dict:
            app_data_json = CryptoUtils.decrypt_aes(
                url_safe_str_to_bytes(decrypted_response_dict['appData']),
                base64_to_bytes(self.config.get(ConfigKeys.KEY_APP_KEY))
            )

            app_data_dict = utils.json_to_dict(app_data_json)

            sm_response.appData = AppData(title=app_data_dict['title'], app_type=app_data_dict['type'])
        else:
            sm_response.appData = AppData()

        if 'expiresOn' in decrypted_response_dict:
            sm_response.expiresOn = decrypted_response_dict.get('expiresOn')

        if 'warnings' in decrypted_response_dict:
            sm_response.warnings = decrypted_response_dict.get('warnings')

        sm_response.records = records
        sm_response.folders = shared_folders
        sm_response.justBound = just_bound

        return sm_response

    def get_secrets(self, uids=None, full_response=False):
        """
        Retrieve all records associated with the given application
        optionally filtered by record uids
        """

        if isinstance(uids, str):
            uids = [uids]

        query_options = QueryOptions(records_filter=uids, folders_filter=None, request_links=None)
        return self.get_secrets_with_options(query_options, full_response)

    def get_secrets_with_options(self, query_options=None, full_response=False):
        """
        Retrieve records associated with the given application
        optionally filtered by the query options
        """

        records_resp = self.fetch_and_decrypt_secrets(query_options)

        if records_resp.justBound:
            records_resp = self.fetch_and_decrypt_secrets(query_options)

        # Log warnings we got from the server
        # Will only be displayed if logging is enabled:
        if records_resp.warnings:
            for warning in records_resp.warnings:
                self.logger.warning(warning)

        if records_resp.had_bad_records:
            for error in records_resp.bad_records:
                uid = error.get('r').get("recordUid")
                err = error.get('err')
                self.logger.error(f"Record {uid} skipped due to error: {err}")

        if records_resp.had_bad_folders:
            for error in records_resp.bad_folders:
                uid = error.get('f').get("folderUid")
                err = error.get('err')
                self.logger.error(f"Folder {uid} skipped due to error: {err}")
        if full_response:
            return records_resp
        else:
            records: list = records_resp.records or []

            return records

    def get_folders(self, *, include_nsf=False):
        """
        Retrieve all folders.

        The result has the folders that the server lists in get_folders. The SDK cannot tell an NSF
        (Keeper Drive) folder from a classic folder in that list, so it marks none of them as NSF.

        With include_nsf=True, the SDK also sends one get_secret request with no filter. It adds each
        NSF folder that the response lists: a folder that is shared directly to the application and
        holds at least one record. That request downloads every record that the application can
        access, and it fails when the application has more records than the server limit. An NSF
        folder in the result has no parent and has is_drive=True.
        """

        # Retrieve all folders
        binding = not self.config.get(ConfigKeys.KEY_APP_KEY)
        folders = self.fetch_and_decrypt_folders()
        if binding and self.config.get(ConfigKeys.KEY_APP_KEY):
            # As in get_secrets_with_options(): the server finishes the binding of a new client only on a later
            # read without the public key, and it refuses each write until then. _get_folder_parents() has the
            # same rule.
            folders = self.fetch_and_decrypt_folders()
        if include_nsf:
            folders = SecretsManager._with_drive_folders(folders, self.get_secrets(full_response=True))
        return folders

    @staticmethod
    def _drive_folders_of(response_folders):
        """
        Return the NSF (Keeper Drive) folders of a get_secrets(full_response=True) response.

        Every lookup of an NSF folder uses this method, so one rule decides a repeated UID: the later
        entry wins and the first position stays.
        """

        drive_folders = {x.uid: x for x in (response_folders or []) if x.is_drive}
        return [KeeperFolder(x.key, x.uid, '', x.name, use_gcm=True, is_drive=True) for x in drive_folders.values()]

    @staticmethod
    def _with_drive_folders(folders, secrets_response):
        """
        Return folders plus the NSF (Keeper Drive) folders of a get_secrets(full_response=True) response.

        Each NSF folder UID appears once. If folders has a folder that the response marks as NSF, the SDK
        keeps the copy from the response, because only that copy has is_drive=True.
        """

        drive_folders = SecretsManager._drive_folders_of(secrets_response.folders)
        drive_folder_uids = {x.folder_uid for x in drive_folders}
        return [x for x in folders if x.folder_uid not in drive_folder_uids] + drive_folders

    def _get_folder_parents(self):
        """
        Send a get_folders request and return the map of _folder_parents() for the response.

        As in get_folders(), a new client reads again after the binding.
        """

        binding = not self.config.get(ConfigKeys.KEY_APP_KEY)
        decrypted_response_dict, _ = self._fetch_folders_response()
        if binding and self.config.get(ConfigKeys.KEY_APP_KEY):
            # As in get_folders(): the server finishes the binding of a new client only on a later read
            decrypted_response_dict, _ = self._fetch_folders_response()
        return SecretsManager._folder_parents(decrypted_response_dict)

    @staticmethod
    def _folder_parents(decrypted_response_dict):
        """
        Return {folderUid: parent} for each folder entry of a get_folders response.

        The map also holds a folder that get_folders() skips because it cannot decrypt it. The server
        sends a parent only for a subfolder of a shared folder. A shared folder and an NSF (Keeper Drive)
        folder have no parent. If two entries of one folder have different parents, the parent is ''.
        """

        entries = decrypted_response_dict.get('folders') if isinstance(decrypted_response_dict, dict) else None
        parents = {}
        for entry in entries or []:
            folder_uid = entry.get('folderUid') if isinstance(entry, dict) else None
            if not isinstance(folder_uid, str):
                continue
            parent = entry.get('parent')
            parent = parent if isinstance(parent, str) else ''
            parents[folder_uid] = '' if parents.get(folder_uid, parent) != parent else parent
        return parents

    def _write_lookup_options(self, folder_uids):
        """
        Return the get_secrets() options for a write method that needs the folders folder_uids.

        The folder filter keeps the server from sending the records of other folders. A custom post
        function, such as KSMCache.caching_post_function, can keep each get_secrets() response, so it
        gets the full response, as before.
        """

        if self.custom_post_function:
            return QueryOptions(records_filter=None, folders_filter=None)
        # The server cannot take an empty UID in the folder filter
        folders_filter = [uid for uid in dict.fromkeys(folder_uids) if uid]
        return QueryOptions(records_filter=None, folders_filter=folders_filter or None)

    def _get_folders_with_drive(self, folders, folder_uids):
        """
        Return the folders to search for folder_uids, with the NSF folders from get_secrets().

        get_folders() does not list NSF folders, and it cannot tell an NSF folder from a legacy
        folder, because both can have an AES-GCM name. Only an NSF folder entry of get_secrets() has
        folder data. get_secrets() returns each NSF folder that is shared directly to the application
        and holds at least one record.
        """

        folder_uids = [uid for uid in dict.fromkeys(folder_uids) if uid]
        folders = list(folders or self.get_folders())

        def open_question(folder):
            # get_folders() settles a subfolder and a top-level folder with an AES-CBC name
            return not (getattr(folder, 'parent_uid', '') or not getattr(folder, 'use_gcm', False)
                        or getattr(folder, 'is_drive', False))

        def settled(folder_uid):
            folder = next((x for x in folders if x.folder_uid == folder_uid and x.folder_key), None)
            return folder is not None and not open_question(folder)

        if all(settled(uid) for uid in folder_uids):
            return folders

        secrets_and_folders = self.get_secrets_with_options(self._write_lookup_options(folder_uids),
                                                            full_response=True)
        drive_folders = SecretsManager._drive_folders_of(secrets_and_folders.folders)

        # get_secrets() lists each legacy shared folder of the application, also an empty one, but no NSF
        # folder without a record. A needed top-level AES-GCM folder that it does not list is such an NSF folder.
        listed_uids = {x.uid for x in (secrets_and_folders.folders or [])}
        listed_uids.update(x['f'].get('folderUid') for x in secrets_and_folders.bad_folders
                           if isinstance(x.get('f'), dict))
        drive_folders += [KeeperFolder(x.folder_key, x.folder_uid, '', x.name, use_gcm=True, is_drive=True)
                          for x in folders if x.folder_uid in folder_uids and x.folder_key and open_question(x)
                          and x.folder_uid not in listed_uids]

        drive_folder_uids = {x.folder_uid for x in drive_folders}
        return [x for x in folders if x.folder_uid not in drive_folder_uids] + drive_folders

    @staticmethod
    def _folder_key_not_found(action, folder_uid):
        return KeeperError(f'Unable to {action} - folder key for {folder_uid} not found. {_DRIVE_FOLDER_HINT}')

    @staticmethod
    def _find_write_folder(folders, folder_uid, subfolder_uid, action):
        """
        Return (is_drive, folder_key) for a new record or folder in folder_uid and subfolder_uid.

        The server takes the NSF path when the target folder (subfolder_uid, or folder_uid when
        subfolder_uid is empty) is an NSF folder, and that path uses the key of the target folder. The
        legacy path uses the key of the shared folder folder_uid.
        """

        target_uid = subfolder_uid or folder_uid
        target_folder = next((x for x in folders if x.folder_uid == target_uid), None)
        if target_folder is not None and getattr(target_folder, 'is_drive', False):
            if not target_folder.folder_key:
                raise SecretsManager._folder_key_not_found(action, target_uid)
            return True, target_folder.folder_key

        shared_folder = next((x for x in folders if x.folder_uid == folder_uid), None)
        if shared_folder is None or not shared_folder.folder_key:
            raise SecretsManager._folder_key_not_found(action, folder_uid)
        if getattr(shared_folder, 'is_drive', False):
            # An NSF folder holds only NSF folders, so the target is an NSF folder that the lookup did not find
            raise SecretsManager._folder_key_not_found(action, target_uid)
        return False, shared_folder.folder_key

    def get_secrets_by_title(self, record_title):
        """
        Retrieve all records with specified title
        """

        recs = self.get_secrets()
        records = [x for x in recs if x.title == record_title]

        return records

    def get_secret_by_title(self, record_title):
        """
        Retrieve first record with specified title
        """

        records = self.get_secrets_by_title(record_title) or []
        return next((iter(records)), None)

    def delete_secret(self, record_uids):
        """
        Delete secret records with specified uids

        Return the results of the server: a list of dictionaries with recordUid, folderUid, responseCode,
        and errorMessage. A record can have more than one result, one for each folder that holds it. The
        server can refuse a record in its result, for example an NSF record that an enforcement
        keeps in its folder. Such a refusal does not raise an error, so check each responseCode; the SDK
        logs each result that is not "ok". Other refusals fail the whole request with a KeeperError.
        """

        if isinstance(record_uids, str):
            record_uids = [record_uids]

        payload = SecretsManager.prepare_delete_payload(self.config, record_uids=record_uids)
        response = self._post_query('delete_secret', payload)
        response_str = bytes_to_string(response)
        response_dict = json_to_dict(response_str)

        records = (response_dict.get('records') if isinstance(response_dict, dict) else None) or []
        self._log_refused_deletes(records, 'record', 'recordUid')
        return records

    def _log_refused_deletes(self, results, item_type, uid_key):
        for item in results:
            if not isinstance(item, dict) or item.get('responseCode') == 'ok':
                continue
            code = item.get('responseCode')
            reason = str(item.get('errorMessage') or '').strip()
            where = f" in folder {item.get('folderUid')}" if uid_key != 'folderUid' and item.get('folderUid') else ''
            detail = f"{code}: {reason}" if reason and reason != code else f"{code}"
            self.logger.error("Failed to delete %s %s%s: %s", item_type, item.get(uid_key), where, detail)

    def create_secret(self, folder_uid, record_data):

        #   Backend only need a JSON string of the record, so we have different ways of handing data:
        #       - providing data as JSON string
        #       - providing data as dictionary
        #       - providing data as CreateRecord object
        #
        #   For now we will only allow CreateRecord objects

        record_data_json_str = None

        if isinstance(record_data, RecordCreate):
            record_data_json_str = record_data.to_json()
        else:
            raise KeeperError('New record data has to be a valid ' + RecordCreate.__name__ + ' object')

        # if isinstance(record_data, RecordV3):
        #     record_data_json_str = record_data.to_json()
        # elif isinstance(record_data, dict):
        #     record_data_json_str = dict_to_json(record_data)
        # elif isinstance(record_data, str):
        #     if not is_json(record_data):
        #         raise KeeperError('Record data has to be a valid JSON string.')
        #
        #     record_data_json_str = record_data

        # The SDK does not know the key of the folder that gets the record, so it asks get_secrets() for
        # that folder and reads the folder key from the returned folder data

        records_and_folders_response = self.get_secrets_with_options(self._write_lookup_options([folder_uid]),
                                                                     full_response=True)

        found_folder = helpers.get_folder_key(folder_uid=folder_uid, secrets_and_folders=records_and_folders_response)

        if not found_folder:
            raise KeeperError(f'Folder uid={folder_uid} was not retrieved. Make sure that the folder is shared to the '
                              f'application. {_DRIVE_FOLDER_HINT}')

        create_options = CreateOptions(folder_uid, None)
        payload = SecretsManager.prepare_create_payload(self.config, create_options, record_data_json_str, found_folder.key,
                                                        found_folder.is_drive)
        self._post_query('create_secret', payload)

        return payload.recordUid

    def create_secret_with_options(self, create_options: CreateOptions, record_data: RecordCreate, folders: list = []):
        if not isinstance(record_data, RecordCreate):
            raise KeeperError('New record data has to be a valid ' + RecordCreate.__name__ + ' object')
        record_data_json_str = record_data.to_json()

        folders = self._get_folders_with_drive(folders, [create_options.folder_uid, create_options.subfolder_uid])

        # As on the server, the target folder decides the payload. An NSF record key is wrapped
        # with the key of the folder that holds the record.
        is_drive, folder_key = SecretsManager._find_write_folder(
            folders, create_options.folder_uid, create_options.subfolder_uid, 'create record')

        payload = SecretsManager.prepare_create_payload(self.config, create_options, record_data_json_str, folder_key,
                                                        is_drive)
        self._post_query('create_secret', payload)

        return payload.recordUid

    def create_folder(self, create_options: CreateOptions, folder_name: str, folders=None):
        """
        Create new folder using the provided options.

        If folders is None that will force downloading all folders metadata with every request.
        Folders metadata could be retrieved from get_folders() cached and reused
        as long as it is not modified externally or internally.

        create_options.folder_uid is required and must be a parent shared folder

        create_options.subfolder_uid could be many levels deep under its parent.
        If subfolder_uid is empty - new folder is created under parent folder_uid

        The SDK does not create a folder in an NSF (Keeper Drive) folder. If folders shows that the
        parent folder (subfolder_uid, or folder_uid when it is empty) or the shared folder is an NSF
        folder, this method raises KeeperError and sends no create_folder request. get_folders() cannot
        identify an NSF folder, so the SDK can identify one only in the result of
        get_folders(include_nsf=True). If the shared folder is not in folders, this method raises
        KeeperError and sends nothing. Otherwise it sends the request. A create_folder request always has
        a shared folder UID.
        """

        if not folders:
            folders = self.get_folders()

        # A folder that the server creates in an NSF folder is not shared to the application, so refuse
        # the create before any write request.
        shared_folder = next((x for x in folders if x.folder_uid == create_options.folder_uid), None)
        target_uid = create_options.subfolder_uid or create_options.folder_uid
        target_folder = next((x for x in folders if getattr(x, 'folder_uid', None) == target_uid), None)
        if getattr(target_folder, 'is_drive', False) or getattr(shared_folder, 'is_drive', False):
            raise KeeperError(_DRIVE_FOLDER_CREATE_REFUSED)

        # The same text as in 17.3.0
        if shared_folder is None or not shared_folder.folder_key:
            raise KeeperError(f'Unable to create folder - folder key for {create_options.folder_uid} not found')

        payload = SecretsManager.prepare_create_folder_payload(self.config, create_options, folder_name,
                                                               shared_folder.folder_key)
        _ = self._post_query('create_folder', payload)
        return payload.folderUid

    def update_folder(self, folder_uid: str, folder_name: str, folders=None):
        """
        Change the folder name and keep all other fields of its decrypted JSON data.

        The SDK renames only a subfolder of a shared folder: a folder that get_folders() lists
        with a parent. For a shared folder or an NSF (Keeper Drive) folder, this method raises
        KeeperError and sends no update_folder request. An NSF folder from get_folders(include_nsf=True)
        gets its own refusal. A folder that folders does not list gets the "folder key not found" error.
        A top-level folder in folders gets the "not editable" error. If you pass folders, pass the result
        of get_folders().

        A supplied folder list must contain current data. An old list can overwrite a later metadata
        change. If the folder has no complete data, the SDK reads get_folders() once more and uses the
        current folder key and data. If that read cannot provide the data, the SDK sends no update.
        """

        if not folders:
            folders = self.get_folders()

        def editable_folder(folder_entries):
            matches = [x for x in folder_entries if getattr(x, 'folder_uid', None) == folder_uid]
            if any(getattr(x, 'is_drive', False) for x in matches):
                raise KeeperError(_DRIVE_FOLDER_UPDATE_REFUSED)

            # The same text as in 17.3.0
            folder = matches[0] if matches else None
            if folder is None or not folder.folder_key:
                raise KeeperError(f"Unable to update folder - folder key for {folder_uid} not found")

            # Keep the same folder checks before and after a metadata read.
            folder_parents = {getattr(x, 'parent_uid', '') or '' for x in matches}
            if '' in folder_parents or len(folder_parents) > 1:
                self.logger.debug("The SDK did not send update_folder for folder %s: it is not a subfolder of a "
                                  "shared folder", folder_uid)
                raise KeeperError(_FOLDER_NOT_EDITABLE.format(folder_uid), result_code='access_denied')
            return folder

        folder = editable_folder(folders)
        if not isinstance(getattr(folder, 'data', None), dict):
            folder = editable_folder(self.get_folders())
        if not isinstance(getattr(folder, 'data', None), dict):
            raise KeeperError(f"Unable to update folder - complete folder data for {folder_uid} not found")

        payload = SecretsManager.prepare_update_folder_payload(self.config, folder_uid, folder_name, folder.folder_key,
                                                               bool(getattr(folder, 'use_gcm', False)), folder.data)
        _ = self._post_query('update_folder', payload)

    def delete_folder(self, folder_uids, force_deletion=False):
        """
        Delete folders with specified folder_uids
        Use force_deletion flag to delete non-empty folders.
        Note! When using force_deletion avoid sending parent with its children folder UIDs.
        Depending on the delete order you may get an error ex. if parent force-deleted child first.
        There's no guarantee that list will always be processed in FIFO order.
        Note! Any folder_uids missing from the vault or not shared to the KSM application
        will not result in error.

        The SDK deletes only a subfolder of a shared folder. It sends a get_folders request first. It
        sends only the folders that the get_folders response lists with a parent. It does not delete a
        shared folder or an NSF (Keeper Drive) folder. For each other UID, the SDK sends nothing. The
        result has the item that the server gives for a shared folder or for an unknown folder. If the
        get_folders request fails, this method raises the error and deletes nothing. Pass one UID string or
        an iterable of UID strings. A value that is not an iterable, such as a number, raises KeeperError.
        So does an iterable with an item that is not a string.

        Return the results: a list of dictionaries with folderUid, errorMessage, and responseCode, in
        the order of folder_uids. A refusal does not raise an error, so check each responseCode; the
        SDK logs each result that is not "ok". Other refusals fail the whole request with a KeeperError.
        """

        if isinstance(folder_uids, str):
            folder_uids = [folder_uids]
        if folder_uids is not None:
            try:
                uid_iter = iter(folder_uids)
            except TypeError:
                raise KeeperError('Unable to delete folder - folder UIDs must be a string or a list of strings.')
            # Outside the try: a TypeError from the caller's own iterable is a caller bug, not a bad argument
            folder_uids = list(uid_iter)
        if not folder_uids:
            # As in 17.3.0: there is no folder to check
            return self._post_delete_folder(folder_uids, force_deletion)
        if not all(isinstance(x, str) for x in folder_uids):
            raise KeeperError('Unable to delete folder - each folder UID must be a string.')

        # Send only the folders that the get_folders response lists as a subfolder of a shared folder
        parents = self._get_folder_parents()
        allowed = [x for x in folder_uids if parents.get(x)]
        if len(allowed) == len(folder_uids):
            return self._post_delete_folder(folder_uids, force_deletion)

        local_items = {}
        for folder_uid in folder_uids:
            if folder_uid in local_items or parents.get(folder_uid):
                continue
            if folder_uid in parents:
                item = {'folderUid': folder_uid, 'errorMessage': _FOLDER_DELETE_SHARED_FOLDER.format(folder_uid),
                        'responseCode': 'access_denied'}
            else:
                item = {'folderUid': folder_uid, 'errorMessage': _FOLDER_DELETE_NOT_FOUND.format(folder_uid),
                        'responseCode': 'doesnt_exist'}
            local_items[folder_uid] = item
            self.logger.debug("The SDK did not send folder %s: get_folders() does not list it as a subfolder of a "
                              "shared folder", folder_uid)

        server_items = self._post_delete_folder(allowed, force_deletion, log=False) if allowed else []
        results = SecretsManager._merge_folder_results(folder_uids, server_items, local_items)
        self._log_refused_deletes(results, 'folder', 'folderUid')
        return results

    def _post_delete_folder(self, folder_uids, force_deletion, log=True):
        payload = SecretsManager.prepare_delete_folder_payload(self.config, folder_uids, force_deletion)
        response = self._post_query('delete_folder', payload)
        response_str = bytes_to_string(response)
        response_dict = json_to_dict(response_str)

        folders = (response_dict.get('folders') if isinstance(response_dict, dict) else None) or []
        if log:
            self._log_refused_deletes(folders, 'folder', 'folderUid')
        return folders

    @staticmethod
    def _merge_folder_results(folder_uids, server_items, local_items):
        """
        Return one result per folder UID in the order of folder_uids, as the server orders its results.

        A UID in local_items gets that item. Any other UID gets the first server item for it. Each server
        item that does not get a place, for example a second item for one UID, stays at the end.
        """

        first_items = {}
        for item in server_items:
            item_uid = item.get('folderUid') if isinstance(item, dict) else None
            if isinstance(item_uid, str) and item_uid not in first_items:
                first_items[item_uid] = item

        results, placed, seen = [], set(), set()
        for folder_uid in folder_uids:
            if folder_uid in seen:
                continue
            seen.add(folder_uid)
            item = local_items.get(folder_uid) or first_items.get(folder_uid)
            if item is not None:
                results.append(item)
                placed.add(id(item))
        results.extend(x for x in server_items if id(x) not in placed)
        return results

    def upload_file(self, owner_record, file: KeeperFileUpload):
        """
        Upload file using provided file upload object
        """

        self.logger.info(f"Uploading file: {file.Name} to record uid {owner_record.uid}")

        self.logger.debug(f"Preparing upload payload. owner_record.uid=[{owner_record.uid}], file name: [{file.Name}], file size: [{len(file.Data)}]")

        upload_payload = self.prepare_file_upload_payload(self.config, owner_record, file)
        payload = upload_payload.get('payload')
        encrypted_file_data = upload_payload.get('encryptedFileData')

        self.logger.debug(f"Posting prepare data")
        response_data = self._post_query('add_file', payload)

        response_json_str = bytes_to_string(response_data)
        response_dict = json_to_dict(response_json_str)
        upload_url = response_dict.get('url')
        parameters_json_str = response_dict.get('parameters')
        parameters_dict = json_to_dict(parameters_json_str)

        self.logger.debug(f"Uploading file data: upload url=[{upload_url}], file name: [{file.Name}], encrypted file size: [{len(encrypted_file_data)}]")
        upload_result = SecretsManager.__upload_file_function(upload_url, parameters_dict, encrypted_file_data, verify_ssl_certs=self.verify_ssl_certs, proxy_url=self.proxy_url)

        self.logger.debug(f"Finished uploading file data. Status code: {upload_result.get('statusCode')}, response data: {upload_result.get('data')}")

        if not upload_result.get('isOk'):
            raise KeeperError('Failed to upload a file')
        else:
            return payload.fileRecordUid

    def upload_file_path(self, owner_record, file_path):
        """
        Upload file using provided file path
        """

        file_to_upload = KeeperFileUpload.from_file(file_path)

        return self.upload_file(owner_record, file_to_upload)

    def save(self, record, transaction_type=None, links_to_remove=None):
        """
        Save updated secret values
        """
        options = UpdateOptions(transaction_type, links_to_remove)
        self.save_with_options(record, options)

    def save_with_options(self, record, update_options=None):
        """
        Save updated secret values using options
        """

        self.logger.info("Updating record uid: %s" % record.uid)

        payload = SecretsManager.prepare_update_payload(self.config, record, update_options)

        self._post_query(
            'update_secret',
            payload
        )

        return True

    def complete_transaction(self, record_uid: str, rollback: bool = False):
        """
        Complete transaction - commit or rollback
        """

        self.logger.info("Closing transaction for record uid: %s" % record_uid)

        payload = SecretsManager.prepare_complete_transaction_payload(self.config, record_uid)
        route = "rollback_secret_update" if rollback else "finalize_secret_update"

        self._post_query(
            route,
            payload
        )

        return True

    def get_notation(self, url):

        """Simple string notation to get a value

        * A system of figures or symbols used in a specialized field to represent numbers, quantities, tones,
          or values.

        <uid>/<field|custom_field|file>/<label|type>[INDEX][FIELD]

        Example:

            RECORD_UID/field/password                => MyPassword
            RECORD_UID/field/password[0]             => MyPassword
            RECORD_UID/field/password[]              => ["MyPassword"]
            RECORD_UID/custom_field/name[first]      => John
            RECORD_UID/custom_field/name[last]       => Smith
            RECORD_UID/custom_field/phone[0][number] => "555-5555555"
            RECORD_UID/custom_field/phone[1][number] => "777-7777777"
            RECORD_UID/custom_field/phone[]          => [{"number": "555-555...}, { "number": "777.....}]
            RECORD_UID/custom_field/phone[0]         => [{"number": "555-555...}]

        """

        parsed_notation = self.parse_notation(url, True) # prefix, record, selector, footer
        if len(parsed_notation) < 3:
            raise ValueError(f"Invalid notation '{url}'")

        if parsed_notation[1].text is None:
            raise ValueError(f"Invalid notation '{url}' - UID/Title is missing in the keeper url.")
        record_token = parsed_notation[1].text[0] # UID or Title
        if parsed_notation[2].text is None:
            raise ValueError(f"Invalid notation '{url}' - field type/selector is missing in the keeper url.")
        selector = parsed_notation[2].text[0] # type|title|notes or file|field|custom_field

        # legacy compat mode:
        # index1 is always the numeric index, and index2 is property name string
        # parse_notation() in legacy mode converts ex. name[last] to name[][last]
        # but legacy get_notation() would pick first field only ex. name[0][last]
        if (parsed_notation[2].index1 and parsed_notation[2].index2 and
            parsed_notation[2].index1[1] == "[]" and parsed_notation[2].index2[1] != "[]"):
            parsed_notation[2].index1 = ("0", "[0]")

        parameter = parsed_notation[2].parameter[0] if parsed_notation[2].parameter else None
        index1 = parsed_notation[2].index1[0] if parsed_notation[2].index1 else None
        index2 = parsed_notation[2].index2[0] if parsed_notation[2].index2 else None
        selectors_with_params = ("file", "field", "custom_field")
        if (parameter is None and selector in selectors_with_params):
            raise ValueError(f"Invalid notation '{url}' - field key/parameter is missing in the keeper url.")
        if (parameter is not None and selector not in selectors_with_params):
            raise ValueError(f"Invalid notation '{url}' - field key/parameter is required only for fields/file.")

        # Legacy to new parser mapping:
        # (uid, field_data_type, key[index][dict_key]) == (record_token, selector, parameter[index1][index2])

        # By default, we want to return a single value, which is the first item in the array
        return_single = True
        index = 0
        dict_key = None

        if parameter is not None:
            # Is the first predicate an index into an array?
            if (index1 or "").isdigit() is True:
                index = int(index1 or "")
            # Is the first predicate a key to a dictionary?
            elif index1 != "":
                dict_key = index1
            # Else it was an array indicator. Return all the values.
            else:
                return_single = False

            if index2 is not None:
                if return_single is False:
                    raise ValueError("If the second [] is a dictionary key, the first [] needs to have any index.")
                if (index2 or "").isdigit() is True:
                    raise ValueError("The second [] can only by a key for the dictionary. It cannot be an index.")
                # Is the second predicate a key to a dictionary?
                elif index2 != "":
                    dict_key = index2
                else:
                    raise ValueError("The second [] must have key for the dictionary. Cannot be blank.")

        # to minimize traffic - if it looks like a Record UID try to pull a single record
        records = []
        if re.fullmatch(r"^[A-Za-z0-9_-]{22}$", record_token):
            secrets = self.get_secrets([record_token])
            records = secrets if isinstance(secrets, list) else []
            # Remove duplicate UIDs - shortcuts/linked records both shared to same KSM App
            if len(records) > 1:
                seen_uids = set()
                unique_records = []
                for record in records:
                    if record.uid not in seen_uids:
                        seen_uids.add(record.uid)
                        unique_records.append(record)
                records = unique_records

        # If RecordUID is not found - pull all records and search by title
        if len(records) < 1:
            secrets = self.get_secrets() or []
            if isinstance(secrets, list) and len(secrets) > 0:
                records = [x for x in secrets if x.title == record_token]

        if len(records) < 1:
                raise ValueError(f"Notation error - no records match record UID/Title: '{record_token}'")
        if len(records) > 1:
                raise ValueError(f"Notation error - multiple records match record UID/Title: '{record_token}'")

        record = records[0]

        if selector.lower() == "type":
            return record.type
        elif selector.lower() == "title":
            return record.title
        elif selector.lower() == "notes":
            return record.dict.get("notes", None)
        elif selector.lower() == "file":
            if parameter is None:
                raise ValueError(f"Notation error - Missing required parameter 'filename' or 'fileUID' for files in record '{record_token}'")
            if not isinstance(record.files, list) or len(record.files) < 1:
                raise ValueError(f"Notation error - Record {record_token} has no file attachments.")
            files = record.files or []
            files = [x for x in files if parameter == x.name or parameter == x.title or parameter == x.f.get("fileUid", "")]
            # file searches do not use indexes and rely on unique file names or fileUid
            if len(files) > 1:
                raise ValueError(f"Notation error - Record {record_token} has multiple files matching the search criteria '{parameter}'")
            if len(files) < 1:
                raise ValueError(f"Notation error - Record {record_token} has no files matching the search criteria '{parameter}'")
            if isinstance(files[0], KeeperFile):
                return files[0].get_file_data(verify_ssl_certs=self.verify_ssl_certs, proxy_url=self.proxy_url)
            else:
                raise ValueError(f"Notation error - Record {record_token} has corrupted KeeperFile data.")
        elif selector.lower() in ("field", "custom_field"):
            field_kind = "standard" if selector.lower() == "field" else "custom"
            field = (record.get_standard_field(parameter)
                     if field_kind == "standard"
                     else record.get_custom_field(parameter))
            if field is None:
                raise ValueError(f"Cannot find {field_kind} field '{parameter}'")
            value = field.get("value")
            field_type = field.get("type")

            # Inflate the value if its part of list of types to inflate.
            # This will request additional records from secrets manager.
            if field_type in SecretsManager.inflate_ref_types:
                value = self.inflate_field_value(value, SecretsManager.inflate_ref_types[field_type])

            ret = value
            if return_single is True and type(value) is list:
                if len(value) == 0:
                    return None
                try:
                    ret = value[index]
                    if dict_key is not None:
                        if dict_key not in ret:
                            raise ValueError(f"Cannot find the dictionary key {dict_key} in the value")
                        ret = ret[dict_key]
                except IndexError:
                    raise ValueError(f"The value at index {index} does not exist for {url}.")
            return ret
        else:
            raise ValueError(f"Invalid notation {url} - Bad selector '{selector}'")

    @staticmethod
    def __parse_subsection(text: str, pos: int, delimiters: str, escaped: bool=False) -> Optional[Tuple[str, str]]:
        escape_char = "\\"
        escape_chars = "/[]\\" # /[]\ -> \/ ,\[, \], \\
        # escape the characters in plaintext sections only - title, label or filename

        # raw string excludes start delimiter (if '/') but includes end delimiter or both (if '[',']')
        if text is None or text == "" or pos < 0 or pos >= len(text):
            return None
        if not delimiters or len(delimiters) > 2:
            raise ValueError(f"Notation parser: Internal error - Incorrect delimiters count. Delimiters: '{delimiters}'")

        token = ""
        raw = ""
        while pos < len(text):
            if escaped and escape_char == text[pos]:
                # notation cannot end in single char incomplete escape sequence
                # and only escape_chars should be escaped
                if (((pos + 1) >= len(text)) or
                    (text[pos+1] not in escape_chars)):
                    raise ValueError(f"Notation parser: Incorrect escape sequence at position {pos}")
                # copy the properly escaped character
                token += text[pos+1]
                raw += text[pos] + text[pos+1]
                pos += 2
            else: # escaped == False or escape_char != text[pos]
                raw += text[pos] # delimiter is included in raw text
                if len(delimiters) == 1:
                    if text[pos] == delimiters[0]:
                        break
                    else:
                        token += text[pos]
                else: # 2 delimiters
                    if raw[0] != delimiters[0]:
                        raise ValueError("Notation parser error: Index sections must start with '['")
                    if (len(raw) > 1 and text[pos] == delimiters[0]):
                        raise ValueError("Notation parser error: Index sections do not allow extra '[' inside.")
                    if text[pos] not in delimiters:
                        token += text[pos]
                    elif text[pos] == delimiters[1]:
                        break
                pos += 1

        # pos = len(text)-1 if (pos >= len(text)) else pos
        if (len(delimiters) == 2 and (
            (len(raw) < 2 or raw[0] != delimiters[0] or raw[-1] != delimiters[1]) or
            (escaped and raw[-2] == escape_char))):
            raise ValueError("Notation parser error: Index sections must be enclosed in '[' and ']'")

        return (token, raw)

    @staticmethod
    def __parse_section(notation: str, section: str, pos: int) -> NotationSection:
        if not notation:
            raise ValueError("Keeper notation parsing error - missing notation URI")

        section_name = (section or "").lower()
        sections = ("prefix", "record", "selector", "footer")
        if section_name not in sections:
            raise ValueError(f"Keeper notation parsing error - unknown section: {section_name}")

        result = NotationSection(section)
        result.start_pos = pos

        # prefix "keeper://" is not mandatory
        if section_name == "prefix":
            uri_prefix = SecretsManager.notation_prefix + "://"
            if notation.lower().startswith(uri_prefix.lower()):
                result.is_present = True
                result.start_pos = 0
                result.end_pos = len(uri_prefix)-1
                result.text = (notation[:len(uri_prefix)], notation[:len(uri_prefix)])

        # footer should not be present - used only for verification
        elif section_name == "footer":
            result.is_present = True if pos < len(notation) else False
            if result.is_present:
                result.start_pos = pos
                result.end_pos = len(notation)-1
                result.text = (notation[pos:], notation[pos:])

        # record is always present - either UID or title
        elif section_name == "record":
            result.is_present = True if pos < len(notation) else False
            if result.is_present:
                parsed = SecretsManager.__parse_subsection(notation, pos, "/", True)
                if parsed is not None:
                    result.start_pos = pos
                    result.end_pos = pos + len(parsed[1]) - 1
                    result.text = parsed

        # selector is always present - type|title|notes | field|custom_field|file
        elif section_name == "selector":
            result.is_present = True if pos < len(notation) else False
            if result.is_present:
                parsed = SecretsManager.__parse_subsection(notation, pos, "/", False)
                if parsed is not None:
                    result.start_pos = pos
                    result.end_pos = pos + len(parsed[1]) - 1
                    result.text = parsed

                    # selector.parameter - <field type>|<field label> | <file name>
                    # field/name[0][middle], custom_field/my label[0][middle], file/my file[0]
                    longSelectors = ("field", "custom_field", "file")
                    if parsed[0].lower() in longSelectors:
                        # TODO: File metadata extraction: ex. filename[1][size] - that requires filename to be escaped
                        parsed = SecretsManager.__parse_subsection(notation, result.end_pos+1, "[", True)
                        if parsed is not None:
                            result.parameter = parsed # <field type>|<field label> | <filename>
                            plen = len(parsed[1]) - (1 if (parsed[1][-1:] == "[" and parsed[1][-2:] != "\\[") else 0)
                            result.end_pos += plen
                            parsed = SecretsManager.__parse_subsection(notation, result.end_pos+1, "[]", True)
                            if parsed is not None:
                                result.index1 = parsed # selector.index1 [int] or []
                                result.end_pos += len(parsed[1])
                                parsed = SecretsManager.__parse_subsection(notation, result.end_pos+1, "[]", True)
                                if parsed is not None:
                                    result.index2 = parsed # selector.index2 [str]
                                    result.end_pos += len(parsed[1])
        else:
            raise ValueError(f"Keeper notation parsing error - unknown section '{section_name}'")

        return result

    @staticmethod
    def parse_notation(notation: str, legacy_mode: bool = False) -> List[NotationSection]:
        if not (notation and isinstance(notation, str)):
            raise ValueError(f"Keeper notation is missing or invalid. Notation: '{notation}'")

        # Notation is either plaintext keeper URI format or URL safe base64 string (UTF8)
        # auto detect format - '/' is not part of base64 URL safe alphabet
        if "/" not in notation:
            try:
                plaintext = urlsafe_b64decode(notation)
                notation = plaintext.decode()
            except:
                raise ValueError("Invalid format of Keeper notation - plaintext URI or URL safe base64 string "
                                 "expected.")

        prefix = SecretsManager.__parse_section(notation, "prefix", 0)  # keeper://
        pos = prefix.end_pos+1 if prefix.is_present else 0 # prefix is optional
        record = SecretsManager.__parse_section(notation, "record", pos)  # <UID> or <Title>
        pos = record.end_pos+1 if record.is_present else len(notation) # record is required
        selector = SecretsManager.__parse_section(notation, "selector", pos)  # type|title|notes | field|custom_field|file
        pos = selector.end_pos+1 if selector.is_present else len(notation) # selector is required, indexes are optional
        footer = SecretsManager.__parse_section(notation, "footer", pos)  # Any text after the last section

        # verify parsed query
        # prefix is optional, record UID/Title and selector are mandatory
        short_selectors = ("type", "title", "notes")
        full_selectors = ("field", "custom_field", "file")
        selectors = ("type", "title", "notes", "field", "custom_field", "file")
        if not record.is_present or not selector.is_present:
            raise ValueError("Keeper notation URI missing information about the uid, file, field type, or field key.")
        if footer.is_present:
            raise ValueError("Keeper notation is invalid - extra characters after last section.")
        if not selector.text or selector.text[0].lower() not in selectors:
            raise ValueError("Keeper notation is invalid - bad selector, must be one of (type, title, notes, field, custom_field, file).")
        if selector.text and selector.text[0].lower() in short_selectors and selector.parameter:
            raise ValueError("Keeper notation is invalid - selectors (type, title, notes) do not have parameters.")
        if selector.text and selector.text[0].lower() in full_selectors:
            if selector.parameter is None:
                raise ValueError("Keeper notation is invalid - selectors (field, custom_field, file) require parameters.")
            if selector.text[0].lower() == "file" and not(selector.index1 is None and selector.index2 is None):
                raise ValueError("Keeper notation is invalid - file selectors don't accept indexes.")
            if selector.text[0].lower() != "file" and selector.index1 is None and selector.index2 is not None:
                raise ValueError("Keeper notation is invalid - two indexes required.")
            if selector.index1 is not None and not re.fullmatch(r"^\[\d*\]$", selector.index1[1]):
                if not legacy_mode:
                    raise ValueError("Keeper notation is invalid - first index must be numeric: [n] or []")
                # in legacy mode convert /name[middle] to name[][middle]
                if selector.index2 is None:
                    selector.index2 = selector.index1
                    selector.index1 = ("", "[]")

        return [prefix, record, selector, footer]

    def try_get_notation_results(self, notation: str) -> List[str]:
        """
        Returns a string list with all values specified by the notation or empty list on error.
        It simply logs any errors and continue returning an empty string list on error.
        """
        try:
            return self.get_notation_results(notation)
        except Exception as e:
            self.logger.error(e)
        return []

    # Notation:
    # keeper://<uid|title>/<field|custom_field>/<type|label>[INDEX][PROPERTY]
    # keeper://<uid|title>/file/<filename|fileUID>
    # Record title, field label, filename sections need to escape the delimiters /[]\ -> \/ \[ \] \\
    #
    # GetNotationResults returns selection of the value(s) from a single field as a string list.
    # Multiple records or multiple fields found results in error.
    # Use record UID or unique record titles and field labels so that notation finds a single record/field.
    #
    # If field has multiple values use indexes - numeric INDEX specifies the position in the value list
    # and PROPERTY specifies a single JSON object property to extract (see examples below for usage)
    # If no indexes are provided - whole value list is returned (same as [])
    # If PROPERTY is provided then INDEX must be provided too - even if it's empty [] which means all
    #
    # Extracting two or more but not all field values simultaneously is not supported - use multiple notation requests.
    #
    # Files are returned as URL safe base64 encoded string of the binary content
    #
    # Note: Integrations and plugins usually return single string value - result[0] or ""
    #
    # Examples:
    #  RECORD_UID/file/filename.ext             => ["URL Safe Base64 encoded binary content"]
    #  RECORD_UID/field/url                     => ["127.0.0.1", "127.0.0.2"] or [] if empty
    #  RECORD_UID/field/url[]                   => ["127.0.0.1", "127.0.0.2"] or [] if empty
    #  RECORD_UID/field/url[0]                  => ["127.0.0.1"] or error if empty
    #  RECORD_UID/custom_field/name[first]      => Error, numeric index is required to access field property
    #  RECORD_UID/custom_field/name[][last]     => ["Smith", "Johnson"]
    #  RECORD_UID/custom_field/name[0][last]    => ["Smith"]
    #  RECORD_UID/custom_field/phone[0][number] => "555-5555555"
    #  RECORD_UID/custom_field/phone[1][number] => "777-7777777"
    #  RECORD_UID/custom_field/phone[]          => ["{\"number\": \"555-555...\"}", "{\"number\": \"777...\"}"]
    #  RECORD_UID/custom_field/phone[0]         => ["{\"number\": \"555-555...\"}"]

    def get_notation_results(self, notation: str) -> List[str]:
        """
        Returns a string list with all values specified by the notation or throws an error.
        Use try_get_notation_results to just log errors and continue returning an empty string list on error.
        """

        result: List[str] = []

        parsed_notation = self.parse_notation(notation) # [prefix, record, selector, footer]
        if len(parsed_notation) < 3:
            raise ValueError(f"Invalid notation '{notation}'")

        if parsed_notation[2].text is None:
            raise ValueError(f"Invalid notation '{notation}'")
        selector = parsed_notation[2].text[0] # type|title|notes or file|field|custom_field
        if parsed_notation[1].text is None:
            raise ValueError(f"Invalid notation '{notation}'")
        record_token = parsed_notation[1].text[0] # UID or Title

        # to minimize traffic - if it looks like a Record UID try to pull a single record
        records = []
        if re.fullmatch(r"^[A-Za-z0-9_-]{22}$", record_token):
            secrets = self.get_secrets([record_token])
            records = secrets if isinstance(secrets, list) else []
            # Remove duplicate UIDs - shortcuts/linked records both shared to same KSM App
            if len(records) > 1:
                seen_uids = set()
                unique_records = []
                for record in records:
                    if record.uid not in seen_uids:
                        seen_uids.add(record.uid)
                        unique_records.append(record)
                records = unique_records

        # If RecordUID is not found - pull all records and search by title
        if len(records) < 1:
            secrets = self.get_secrets() or []
            if isinstance(secrets, list) and len(secrets) > 0:
                records = [x for x in secrets if x.title == record_token]

        if len(records) > 1:
                raise ValueError(f"Notation error - multiple records match record '{record_token}'")
        if len(records) < 1:
                raise ValueError(f"Notation error - no records match record '{record_token}'")

        record = records[0]
        parameter = parsed_notation[2].parameter[0] if parsed_notation[2].parameter else None
        index1 = parsed_notation[2].index1[0] if parsed_notation[2].index1 else None
        index2 = parsed_notation[2].index2[0] if parsed_notation[2].index2 else None

        if selector.lower() == "type":
            if record.type is not None: result.append(record.type)
        elif selector.lower() == "title":
            if record.title is not None: result.append(record.title)
        elif selector.lower() == "notes":
            if record.dict.get("notes", None) is not None: result.append(record.dict.get("notes", ""))
        elif selector.lower() == "file":
            if parameter is None:
                raise ValueError(f"Notation error - Missing required parameter: filename or file UID for files in record '{record_token}'")
            if not isinstance(record.files, list) or len(record.files) < 1:
                raise ValueError(f"Notation error - Record {record_token} has no file attachments.")
            files = record.files or []
            files = [x for x in files if parameter == x.name or parameter == x.title or parameter == x.f.get("fileUid", "")]
            # file searches do not use indexes and rely on unique file names or fileUid
            if len(files) > 1:
                raise ValueError(f"Notation error - Record {record_token} has multiple files matching the search criteria '{parameter}'")
            if len(files) < 1:
                raise ValueError(f"Notation error - Record {record_token} has no files matching the search criteria '{parameter}'")
            if isinstance(files[0], KeeperFile):
                contents = files[0].get_file_data(verify_ssl_certs=self.verify_ssl_certs, proxy_url=self.proxy_url)
                text = CryptoUtils.bytes_to_url_safe_str(contents)
                result.append(text)
            else:
                raise ValueError(f"Notation error - Record {record_token} has corrupted KeeperFile data.")
        elif selector.lower() in ("field", "custom_field"):
            if parameter is None:
                raise ValueError(f"Notation error - Missing required parameter for the field (type or label): ex. /field/type or /custom_field/MyLabel")

            fields = record.dict.get("fields", [])
            if selector.lower() == "custom_field":
                fields = record.dict.get("custom", [])
            fields = fields or []

            flds = [x for x in fields if parameter == x.get("type", None) or parameter == x.get("label", None)]
            if len(flds) > 1:
                    raise ValueError(f"Notation error - Record {record_token} has multiple fields matching the search criteria '{parameter}'")
            if len(flds) < 1:
                    raise ValueError(f"Notation error - Record {record_token} has no fields matching the search criteria '{parameter}'")
            field = flds[0]
            fieldType = field.get("type", "")

            idx = -1 # // -1 == full value
            try: idx = int(str(index1))
            except: idx = -1
            # valid only if [] or missing - ex. /field/phone or /field/phone[]
            if idx == -1 and not(parsed_notation[2].index1 is None or parsed_notation[2].index1[1] == "" or parsed_notation[2].index1[1] == "[]"):
                raise ValueError(f"Notation error - Invalid field index '{idx}'")

            values = []
            if isinstance(field.get("value", []), list):
                values = field.get("value", [])
            if idx >= len(values):
                raise ValueError(f"Notation error - Field index out of bounds {idx} >= {len(values)} for field '{parameter}'")
            if idx >= 0: # single index
                values = [values[idx]]

            fullObjValue = parsed_notation[2].index2 is None or parsed_notation[2].index2[1] == "" or parsed_notation[2].index2[1] == "[]"
            objPropertyName = parsed_notation[2].index2[0] if parsed_notation[2].index2 is not None else ""

            res: List[str] = []
            for fldValue in values:
                # Do not throw here to allow for ex. field/name[][middle] to pull [middle] only where present
                # NB! Not all properties of a value are always required even when the field is marked as required
                # ex. On a required `name` field only "first" and "last" properties are required but not "middle"
                # so missing property in a field value is not always an error
                if fldValue is None:
                    self.logger.error(f"Notation error - Empty field value for field '{parameter}'") # raise?

                if fullObjValue:
                    v = fldValue if isinstance(fldValue, str) else json.dumps(fldValue)
                    res.append(v)
                elif fldValue is not None and isinstance(fldValue, dict):
                    if objPropertyName in fldValue:
                        prop = fldValue.get(objPropertyName, None)
                        v = prop if isinstance(prop, str) else json.dumps(prop)
                        res.append(v)
                    else:
                        self.logger.error(f"Notation error - value object has no property '{objPropertyName}'") # skip
                else:
                    self.logger.error(f"Notation error - Cannot extract property '{objPropertyName}' from null value.")
            if len(res) != len(values):
                self.logger.error(f"Notation warning - extracted {len(res)} out of {len(values)} values for '{objPropertyName}' property.")
            if len(res) > 0:
                result.extend(res)
        else:
            raise ValueError(f"Invalid notation {notation}")

        return result

    @staticmethod
    def get_inflate_ref_types(field_type):
        return SecretsManager.inflate_ref_types.get(field_type, [])

    def inflate_field_value(self, uids, replace_fields):

        # The replacement value
        value = []

        # Get the record and make a lookup for them.
        lookup = {}
        records = self.get_secrets(uids)
        for record in records:
            lookup[record.uid] = record

        for uid in uids:
            record = lookup.get(uid)
            new_value = None
            if record is not None:
                for replacement_key in replace_fields:
                    # Replacement are always in the standard fields.
                    real_field = record.get_standard_field(replacement_key)

                    # If we can't find it, move onto the next type. There might be a problem with the record.
                    if real_field is None:
                        self.logger.debug("Cannot find {} in the fields in record UID {} for inflation. Skipping". \
                                          format(replacement_key, uid))
                        continue
                    real_values = real_field.get("value", [])
                    if len(real_values) > 0:
                        real_value = real_values[0]
                        if real_value is not None:

                            # Do we need to replace a value in our real value?
                            if replacement_key in SecretsManager.inflate_ref_types:
                                real_value = self.inflate_field_value([real_value], SecretsManager.inflate_ref_types[
                                    replacement_key])
                                if real_value is not None:
                                    real_value = real_value[0]

                            # If we don't have value, just use the real value. It might be a str or a dict. We
                            # do this because the value of the real_value might be the final value. So it might
                            # be a str or dict, just leave it that way for now.
                            if new_value is None:
                                new_value = real_value
                            else:
                                # If we need to add a new key/value use the label and fall back the the type
                                label = real_field.get("label", real_field.get("type"))

                                # Since we have more than 1 value, convert the value to a dict if it is not already
                                # one.
                                if type(new_value) is not dict:
                                    new_value = {
                                        label: new_value
                                    }
                                # If the real_value is a dict, then copy the k/v pair into the value
                                if type(real_value) is dict:
                                    for k, v in real_value.items():
                                        new_value[k] = v
                                # Else the real_value is str, use the label/type as a key
                                else:
                                    new_value[label] = real_value
            if new_value is not None:
                value.append(new_value)

        return value


# Single source of truth for the default cache path: 'ksm_cache.bin' under KSM_CACHE_DIR
# (or the current working directory when the env var is unset). The identity check in
# get_cache_file_path relies on the import-time sentinel and the lazy branch producing the
# same text, so both must build it through this helper.
def _default_cache_path():
    return os.path.join(os.environ.get("KSM_CACHE_DIR", ""), 'ksm_cache.bin')


# A str subclass used only as the import-time default-cache-path sentinel. Because it is a
# distinct subclass and a fresh instance, an explicit kms_cache_file_name assignment can
# never be object-identical to it, so get_cache_file_path detects an override by identity
# rather than value. That holds even when the override's text equals the default. It
# behaves as an ordinary str everywhere else.
class _DefaultCachePath(str):
    pass


class KSMCache:
    # Import-time default cache path. The directory is read lazily from KSM_CACHE_DIR at
    # call time (see get_cache_file_path), so setting the env var after import is honored;
    # if unset, the cache file is created in the current working directory. Assigning
    # kms_cache_file_name directly overrides the full path (backward compatibility); the
    # override is detected by object identity against this sentinel, so it holds even when
    # the assigned value equals the default text. (To restore the default, assign
    # KSMCache.kms_cache_file_name = KSMCache._default_cache_file_name.)
    _default_cache_file_name = _DefaultCachePath(_default_cache_path())
    kms_cache_file_name = _default_cache_file_name

    @classmethod
    def get_cache_file_path(cls):
        # Identity check: a same-text path assigned after import still takes precedence over KSM_CACHE_DIR.
        if cls.kms_cache_file_name is not cls._default_cache_file_name:
            return cls.kms_cache_file_name
        return _default_cache_path()

    @staticmethod
    def save_cache(data):
        path = KSMCache.get_cache_file_path()
        flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
        if utils._is_windows() and not utils._is_config_skip_mode():
            KSMCache._set_windows_cache_file_acl(path)
            # The file has the owner-only ACL now. Do not create a new file without it.
            flags &= ~os.O_CREAT
        fd = os.open(path, flags, 0o600)
        with os.fdopen(fd, 'wb') as f:
            f.write(data)
        os.chmod(path, 0o600)

    @staticmethod
    def _set_windows_cache_file_acl(path):
        # On Windows, the mode of os.open and os.chmod only sets the read-only attribute,
        # so a file that os.open creates gets the ACL of its folder. Create a new file with
        # the owner-only ACL instead, so it never has the folder ACL. Then set that ACL and
        # the owner again, which narrows an existing cache file before the data goes in.
        utils._create_windows_owner_only_file(path)
        try:
            utils._set_windows_owner_only_acl(path)
        except Exception:
            # Keep no cache file that other users can read. Also keep no empty file,
            # because the offline fallback reads an empty file as an empty response.
            try:
                os.remove(path)
            except OSError:
                pass
            raise

    @staticmethod
    def get_cached_data():
        cache_file = open(KSMCache.get_cache_file_path(), 'rb')
        cache_data = cache_file.read()
        cache_file.close()
        return cache_data

    @staticmethod
    def remove_cache_file():
        cache_file_path = KSMCache.get_cache_file_path()
        if os.path.exists(cache_file_path) is True:
            os.unlink(cache_file_path)

    @staticmethod
    def caching_post_function(url, transmission_key, encrypted_payload_and_signature, verify_ssl_certs=True, proxy_url=None):

        try:
            ksm_rs = SecretsManager.post_function(url, transmission_key, encrypted_payload_and_signature, verify_ssl_certs, proxy_url)
        except Exception:
            cached_data = KSMCache.get_cached_data()
            transmission_key.key = cached_data[:32]
            ksm_rs = KSMHttpResponse(HTTPStatus.OK, cached_data[32:], None)
            return ksm_rs

        if ksm_rs.status_code == 200:
            try:
                KSMCache.save_cache(transmission_key.key + ksm_rs.data)
            except Exception as err:
                # The live response is already valid, so a cache write error must not fail the call.
                # Log only the error class and the file path, never the data.
                logging.getLogger(logger_name).warning(
                    "Cannot write the KSM cache file %s: %s", KSMCache.get_cache_file_path(), type(err).__name__)

        return ksm_rs
