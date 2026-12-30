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
import json
import logging
import os
from urllib.parse import urlparse

from keeper_secrets_manager_core import utils
from keeper_secrets_manager_core.configkeys import ConfigKeys
from keeper_secrets_manager_core.crypto import CryptoUtils
from keeper_secrets_manager_core.keeper_globals import keeper_servers, logger_name
from keeper_secrets_manager_core.storage import KeyValueStorage


def server_setting(value):
    """The server setting without the white space around it.

    A blank value counts as not set. A value that is not a string also counts as not set.
    """
    if not isinstance(value, str):
        return None
    return value.strip() or None


def first_server(code_server, config_store: KeyValueStorage):
    """The first server setting that is set, or None. This does not use the US server.

    The order is KSM_HOSTNAME, then the config, then the hostname option.
    """
    return (server_setting(os.getenv('KSM_HOSTNAME'))
            or server_setting(config_store.get(ConfigKeys.KEY_HOSTNAME))
            or server_setting(code_server))


def has_server(code_server, config_store: KeyValueStorage):
    """True when KSM_HOSTNAME, the config, or the hostname option gives a server.

    If none of them gives a server, get_server uses the US server.
    """
    return first_server(code_server, config_store) is not None


def get_server(code_server, config_store: KeyValueStorage):

    return server_host(first_server(code_server, config_store) or keeper_servers.get('US'))


def server_host(server_to_use):
    """The host name for one server setting: a server key such as 'EU', a host name, or a URL."""

    if server_to_use.upper() in keeper_servers:
        # Server key was supplied, for example 'EU' or 'eu'
        server_to_return = keeper_servers.get(server_to_use.upper())
    else:
        # Looks like an URL
        # Un-parsing URL to get only domain:
        # A host name can hold "http", for example myhttp.example.com
        if not server_to_use.lower().startswith(('http://', 'https://')):
            server_to_use = 'https://%s' % server_to_use

        server_to_return = urlparse(server_to_use).netloc

    logging.getLogger(logger_name).debug("Keeper hostname %s" % server_to_return)

    return server_to_return


def is_json(json_str):
    try:
        json.loads(json_str)
    except ValueError as e:
        return False

    return True


def obj_to_dict(obj):
    return json.loads(
        json.dumps(obj, default=lambda o: getattr(o, '__dict__', str(o)))
    )


def get_folder_key(folder_uid, secrets_and_folders):

    folders = secrets_and_folders.folders

    for f in folders:
        if f.uid == folder_uid:
            return f

    return None


def get_drive_folder_name(folder_data, folder_key):
    """Return the folder name in AES-GCM folder data, or None when folder_data does not decrypt with AES-GCM.

    An NSF (Keeper Drive) folder name is AES-GCM. A legacy folder name is usually AES-CBC, so this function
    returns None for it. An AES-GCM name alone does not prove an NSF folder: in get_secrets(), only
    an NSF folder entry has folder data. An empty string means that the data decrypts but holds no
    readable name.
    """

    if not folder_data:
        return None

    try:
        folder_data_bytes = utils.base64_to_bytes(folder_data)
    except Exception:
        return None

    # The server can send an NSF folder name zero-padded to the size of its database column.
    # The GCM tag check passes only for the real ciphertext length, so try the full value, then
    # each length from the value without its trailing zero bytes up to the full value.
    stripped_length = len(folder_data_bytes.rstrip(b'\x00'))
    folder_data_json = None
    for length in [len(folder_data_bytes)] + list(range(stripped_length, len(folder_data_bytes))):
        try:
            folder_data_json = CryptoUtils.decrypt_aes(folder_data_bytes[:length], folder_key)
            break
        except Exception:
            pass
    if folder_data_json is None:
        return None

    try:
        return json.loads(folder_data_json.decode()).get('name', '') or ''
    except Exception:
        return ''
