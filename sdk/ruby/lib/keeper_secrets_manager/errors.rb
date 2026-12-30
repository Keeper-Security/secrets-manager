module KeeperSecretsManager
  # Base error class for all KSM errors
  class Error < StandardError; end

  # Configuration errors
  class ConfigurationError < Error; end

  # Authentication/authorization errors
  class AuthenticationError < Error; end

  class AccessDeniedError < AuthenticationError; end

  # API/network errors
  class NetworkError < Error
    attr_reader :status_code, :response_body

    def initialize(message, status_code: nil, response_body: nil)
      super(message)
      @status_code = status_code
      @response_body = response_body
    end
  end

  # Crypto errors
  class CryptoError < Error; end

  class DecryptionError < CryptoError; end

  class EncryptionError < CryptoError; end

  # Notation errors
  class NotationError < Error; end

  # Record errors
  class RecordError < Error; end

  class RecordNotFoundError < RecordError; end

  class RecordValidationError < RecordError; end

  # Server errors
  class ServerError < Error
    attr_reader :result_code, :message

    def initialize(result_code, message = nil)
      @result_code = result_code
      @message = message || "Server error: #{result_code}"
      super(@message)
    end
  end

  # Specific server error types
  class InvalidClientVersionError < ServerError; end

  class InvalidTokenError < ServerError; end

  class BadRequestError < ServerError; end

  class RecordUidNotFoundError < ServerError; end

  class FolderUidNotFoundError < ServerError; end

  class AccessViolationError < ServerError; end

  class ThrottledError < ServerError; end

  # A federated (OIDC) request could not get a usable token: no source is configured, the source
  # failed, or the token is not a compact signed JWT. Raised before any request is sent. The message
  # names the token source and never contains the token, the token file path or its content.
  class OidcTokenError < ConfigurationError
    attr_reader :token_source

    def initialize(message, token_source: nil)
      super(message)
      @token_source = token_source
    end
  end

  # The Keeper server rejected a request that carried an OIDC token. It keeps the HTTP status and the
  # server's error code and message, names the token source and adds a hint when one is known. The
  # message never contains the token. The original error, when there was one, is the cause.
  class OidcRequestError < ServerError
    attr_reader :status_code, :server_message, :token_source, :hint

    def initialize(status_code:, result_code:, server_message:, token_source:)
      @status_code = status_code
      @server_message = server_message
      @token_source = token_source
      @hint = Oidc.hint_for(status_code, result_code, server_message)
      super(result_code, build_message(result_code))
    end

    private

    def build_message(result_code)
      code = result_code.to_s.strip.empty? ? 'no error code' : result_code.to_s[0, 100]
      msg = "The server rejected the OIDC request (HTTP #{@status_code}, #{code})"
      detail = @server_message.to_s.strip[0, 300].to_s.sub(/\.\z/, '')
      msg += ": #{detail}" unless detail.empty?
      msg += ". The SDK sent the token from #{@token_source}"
      msg += ". #{@hint}" if @hint
      msg
    end
  end

  # Error factory
  class ErrorFactory
    def self.from_server_response(result_code, message = nil)
      case result_code
      when 'invalid_client_version'
        InvalidClientVersionError.new(result_code, message)
      when 'invalid_client', 'invalid_token'
        InvalidTokenError.new(result_code, message)
      when 'bad_request'
        BadRequestError.new(result_code, message)
      when 'record_uid_not_found'
        RecordUidNotFoundError.new(result_code, message)
      when 'folder_uid_not_found'
        FolderUidNotFoundError.new(result_code, message)
      when 'access_violation'
        AccessViolationError.new(result_code, message)
      when 'throttled'
        ThrottledError.new(result_code, message)
      else
        ServerError.new(result_code, message)
      end
    end
  end
end
