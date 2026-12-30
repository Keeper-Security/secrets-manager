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

import requests


class KeeperError(Exception):

    def __init__(self, message, *, result_code=None, status_code=None, additional_info=None):

        self.message = message
        # For an error response of the server: its error code, its HTTP status, and its additional_info
        self.result_code = result_code
        self.status_code = status_code
        self.additional_info = additional_info

        super().__init__(self.message)


class KeeperAccessDenied(Exception):

    def __init__(self, message):

        self.message = message

        super().__init__(self.message)


class KeeperThrottleError(KeeperError):

    """Raised when the Keeper backend throttles requests and the SDK has
    exhausted its automatic retries (see MAX_THROTTLE_RETRIES).

    Subclasses KeeperError so existing ``except KeeperError`` handlers keep
    working; callers that want to react specifically to throttling can catch
    this type instead.
    """

    pass


class KeeperInvalidURLError(KeeperError, requests.exceptions.InvalidURL):
    """A request URL or proxy URL is not valid. The message never contains the URL.

    Subclasses requests.exceptions.InvalidURL so callers that handle the exception that
    requests raises (the Ansible plugin, user code) keep working.
    """

    pass


class KeeperOidcError(KeeperError, ValueError):
    """A federated (OIDC) client has a configuration or token problem. The SDK does not send the request.

    The SDK raises it in the constructor, before a request, and when it makes a create or upload payload.
    A create can send a read request before the error. It is also a ValueError, the type of the other
    constructor checks. A token error names the token source. No message contains the token, the token
    file path, or the file content.

    :ivar token_source: The token source that failed, for example ``KSM_OIDC_TOKEN_FILE``. None for a
        configuration error.
    """

    def __init__(self, message, *, token_source=None):
        super().__init__(message)
        self.token_source = token_source
