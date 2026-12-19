module KeeperSecretsManager
  # Federated (OIDC) clients.
  #
  # A configuration whose authType is "oauth" belongs to a federated client. It has a clientId and an
  # appKey but no private key. Instead of signing each request, the SDK sends an OIDC token issued by
  # the identity provider that the Keeper administrator bound to the client (for example GitHub
  # Actions or a Kubernetes ServiceAccount). The token is encrypted with the request's transmission
  # key and sent as "Authorization: EncryptedBearer <base64>". It is never sent in the clear, and no
  # error message or log line contains it.
  module Oidc
    # The authType value that marks a federated (OIDC) configuration. Only this exact value counts.
    AUTH_TYPE = 'oauth'.freeze

    # Names a file that holds the OIDC token. The SDK reads it before every request, so a token that
    # the platform rotates in place (a Kubernetes projected ServiceAccount token) is picked up.
    ENV_TOKEN_FILE = 'KSM_OIDC_TOKEN_FILE'.freeze
    # Holds the OIDC token itself. Read only when KSM_OIDC_TOKEN_FILE is not set.
    ENV_TOKEN = 'KSM_OIDC_TOKEN'.freeze

    # The largest token the SDK sends, in characters. The Keeper backend rejects longer tokens. A
    # token file may hold at most this many bytes, including any line end.
    TOKEN_MAX_LENGTH = 16_384

    TOKEN_SHAPE = /\A[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\z/.freeze
    TOKEN_RULE = "three base64url parts, at most #{TOKEN_MAX_LENGTH} characters".freeze

    SOURCE_PROVIDER = 'the oidc_token_provider option'.freeze
    SOURCE_OPTION = 'the oidc_token option'.freeze
    SOURCE_ENV_FILE = ENV_TOKEN_FILE
    SOURCE_ENV = ENV_TOKEN

    OWNER_KEY_WARNING = 'The OIDC configuration has no appOwnerPublicKey. Reads work, but creating records ' \
                        'in classic shared folders and uploading files will fail.'.freeze

    NO_TOKEN_SOURCE = 'No OIDC token source is configured: pass the oidc_token or oidc_token_provider option, ' \
                      "or set #{ENV_TOKEN_FILE} or #{ENV_TOKEN}".freeze

    HINTS = {
      'Token is invalid' =>
        "Check the token's issuer, subject, audience (https://<Keeper host>) and expiry against the federated client",
      'Unable to verify token' =>
        "Keeper could not fetch the issuer's signing keys (OIDC discovery or JWKS URI) over public HTTPS",
      'Federated authentication is not available' =>
        'Federated authentication is not enabled on this Keeper server',
      'Federated authentication is only allowed for general clients' =>
        'Check the federated client settings with your Keeper administrator',
      'Secrets Manager access is not allowed for this client' =>
        'Check the federated client settings with your Keeper administrator',
      'Vault session is not available for this client' =>
        'Check the federated client settings with your Keeper administrator'
    }.freeze

    HEADER_SIZE_HINT = 'A 400 reply without a Keeper error code can mean the request headers are too large; ' \
                       "check the OIDC token's size".freeze

    class << self
      # True when +config+ belongs to a federated (OIDC) client. Only the exact value "oauth" counts. A
      # case or whitespace variant raises ConfigurationError, so the SDK never signs a request for a
      # mistyped federated configuration.
      def oidc_config?(config)
        return false if config.nil?

        auth_type = config.get_string(ConfigKeys::KEY_AUTH_TYPE)
        return true if auth_type == AUTH_TYPE
        if auth_type.is_a?(String) && auth_type.strip.downcase == AUTH_TYPE
          raise ConfigurationError, "The authType in the configuration must be 'oauth' in lowercase, with no spaces"
        end

        false
      end

      # Raises ConfigurationError when a federated configuration lacks clientId or appKey.
      def validate_config!(config)
        raise ConfigurationError, 'The OIDC configuration is missing clientId' if blank?(config.get_string(ConfigKeys::KEY_CLIENT_ID))
        raise ConfigurationError, 'The OIDC configuration is missing appKey' if blank?(config.get_string(ConfigKeys::KEY_APP_KEY))
      end

      # Returns [token, source] for one request attempt. The order is: the provider option, the fixed
      # token option, the file named by KSM_OIDC_TOKEN_FILE, then KSM_OIDC_TOKEN. When
      # KSM_OIDC_TOKEN_FILE is set but the file can't be used, there is no fallback to KSM_OIDC_TOKEN.
      def resolve_token(provider: nil, token: nil, env: ENV)
        if provider
          source = SOURCE_PROVIDER
          begin
            value = provider.call
          rescue StandardError => e
            # The class name only: the message of the provider's error can hold a path or the token.
            raise OidcTokenError.new("Getting the OIDC token from #{source} failed (#{e.class})", token_source: source), cause: nil
          end
        elsif !blank?(token)
          source = SOURCE_OPTION
          value = token
        elsif !blank?(env[ENV_TOKEN_FILE])
          source = SOURCE_ENV_FILE
          value = read_token_file(env[ENV_TOKEN_FILE].strip)
        elsif !blank?(env[ENV_TOKEN])
          source = SOURCE_ENV
          value = env[ENV_TOKEN]
        else
          raise OidcTokenError.new(NO_TOKEN_SOURCE, token_source: nil)
        end
        [check_token(value, source), source]
      end

      # Trims the token and checks that it is a compact signed JWT. The error names the source only.
      def check_token(value, source)
        unless value.is_a?(String)
          raise OidcTokenError.new("The OIDC token from #{source} is not a String", token_source: source)
        end

        token = value.dup.force_encoding(Encoding::UTF_8)
        unless token.valid_encoding?
          raise OidcTokenError.new("The OIDC token from #{source} is not a signed JWT (#{TOKEN_RULE})", token_source: source)
        end

        token = token.strip
        raise OidcTokenError.new("The OIDC token from #{source} is empty", token_source: source) if token.empty?
        if token.length > TOKEN_MAX_LENGTH || !TOKEN_SHAPE.match?(token)
          raise OidcTokenError.new("The OIDC token from #{source} is not a signed JWT (#{TOKEN_RULE})", token_source: source)
        end

        token
      end

      # Reads the token file. It must be a regular file of at most TOKEN_MAX_LENGTH bytes, including any
      # line end. Symbolic links are followed (a Kubernetes projected token is a link into the volume's
      # current data directory). A FIFO, a directory or a device is refused without blocking. Errors
      # never contain the path or the file content.
      def read_token_file(path)
        # Check the path before opening it: opening a FIFO for reading would block.
        stat = file_call { File.stat(path) }
        raise token_file_error('is not a regular file') unless stat.file?
        raise token_file_error("is larger than #{TOKEN_MAX_LENGTH} bytes") if stat.size > TOKEN_MAX_LENGTH

        # Open without blocking, in case the path was replaced with a FIFO after the check above. Windows
        # has no FIFOs of this kind, and its Ruby may not accept the flag, so it is left out there; the
        # regular-file checks before and after the open still apply.
        flags = File::RDONLY
        flags |= File::NONBLOCK if File.const_defined?(:NONBLOCK) && !Gem.win_platform?
        file_call do
          File.open(path, flags, binmode: true) do |f|
            # Check the open file again: the path can change between the two checks.
            raise token_file_error('is not a regular file') unless f.stat.file?

            data = f.read(TOKEN_MAX_LENGTH + 1) || ''
            raise token_file_error("is larger than #{TOKEN_MAX_LENGTH} bytes") if data.bytesize > TOKEN_MAX_LENGTH

            data
          end
        end
      end

      # The error for a server rejection of a federated request. Nothing in it comes from the request.
      def request_error(status_code:, result_code:, server_message:, token_source:)
        OidcRequestError.new(status_code: status_code, result_code: result_code,
                             server_message: server_message, token_source: token_source)
      end

      def hint_for(status_code, result_code, server_message)
        hint = HINTS[server_message.to_s.strip]
        hint = HEADER_SIZE_HINT if hint.nil? && status_code == 400 && blank?(result_code)
        hint
      end

      private

      def blank?(value)
        value.nil? || value.to_s.strip.empty?
      end

      def token_file_error(detail)
        OidcTokenError.new("The file named by #{ENV_TOKEN_FILE} #{detail}", token_source: SOURCE_ENV_FILE)
      end

      # Runs a file call and maps system errors to fixed texts. An Errno message holds the path, so it
      # is dropped (and so is the cause).
      def file_call
        yield
      rescue OidcTokenError
        raise
      rescue Errno::ENOENT, Errno::ENOTDIR, Errno::ELOOP
        raise token_file_error('does not exist'), cause: nil
      rescue Errno::EACCES, Errno::EPERM
        raise token_file_error('cannot be read: permission denied'), cause: nil
      rescue SystemCallError, IOError
        raise token_file_error('cannot be read'), cause: nil
      end
    end
  end
end
