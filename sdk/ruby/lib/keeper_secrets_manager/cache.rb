require 'json'
require 'net/http'
require 'openssl'
require 'tempfile'
require 'uri'
require_relative 'cache/windows_store'
require_relative 'cache/windows_native'

module KeeperSecretsManager
  # File-based caching for disaster recovery
  # Stores encrypted API responses to allow offline access when network is unavailable
  class Cache
    def self.cache_file_path
      override = cache_directory_override
      return File.join(override, 'ksm_cache.bin') if override
      return WindowsStore.display_path if native_windows?

      File.join(default_cache_directory, 'ksm_cache.bin')
    end

    def self.save_cache(data)
      return WindowsStore.default.save(data) if native_windows?

      path = safe_cache_path(create_directory: true)
      return unless path

      Tempfile.create('ksm-cache-', File.dirname(path), binmode: true) do |file|
        file.chmod(0o600)
        written = file.write(data)
        file.flush
        file.fsync
        file.close
        File.rename(file.path, path)
        written
      end
    rescue SystemCallError, IOError, ArgumentError, EncodingError => e
      warn_cache_error('write', e)
    end

    def self.get_cached_data
      return WindowsStore.default.read if native_windows?

      with_cache_file(&:read)
    rescue Errno::ENOENT
      nil
    rescue SystemCallError, IOError, ArgumentError, EncodingError => e
      warn_cache_error('read', e)
      nil
    end

    def self.clear_cache
      return WindowsStore.default.delete if native_windows?

      path = safe_cache_path
      File.delete(path) if path
    rescue Errno::ENOENT
      nil
    rescue SystemCallError, IOError, ArgumentError, EncodingError => e
      warn_cache_error('delete', e)
    end

    def self.cache_exists?
      return WindowsStore.default.exists? if native_windows?

      with_cache_file { true } == true
    rescue SystemCallError, IOError, ArgumentError, EncodingError
      false
    end

    def self.cache_directory_override
      directory = ENV['KSM_CACHE_DIR']
      # The value can hold bytes that are not valid text, so check it as bytes.
      directory unless directory.nil? || directory.b.strip.empty?
    end
    private_class_method :cache_directory_override

    def self.default_cache_directory
      File.join(Dir.home, '.ksm-ruby-cache')
    end
    private_class_method :default_cache_directory

    # Native Windows uses WindowsStore. Cygwin and WSL use the POSIX code below.
    def self.native_windows?
      File::ALT_SEPARATOR == '\\' && RUBY_PLATFORM.match?(/mswin|mingw/)
    end
    private_class_method :native_windows?

    def self.cache_io_supported?
      File::ALT_SEPARATOR.nil? && File.const_defined?(:NOFOLLOW) && File.const_defined?(:NONBLOCK)
    end
    private_class_method :cache_io_supported?

    def self.safe_cache_path(create_directory: false)
      return skip_cache('this platform does not support the cache file checks') unless cache_io_supported?

      path = File.expand_path(cache_file_path)
      directory = File.dirname(path)
      parent = File.realpath(File.dirname(directory))
      return unless trusted_directory_tree?(parent)

      resolved_directory = File.join(parent, File.basename(directory))
      create = create_directory && !cache_directory_override && directory == File.expand_path(default_cache_directory)
      stat = cache_directory_stat(resolved_directory, create)
      unless stat.directory? && stat.owned? && (stat.mode & 0o077).zero?
        return skip_cache("#{directory} must be a directory with mode 0700 that the process user owns")
      end

      File.join(resolved_directory, File.basename(path))
    end
    private_class_method :safe_cache_path

    def self.cache_directory_stat(directory, create)
      File.lstat(directory)
    rescue Errno::ENOENT
      raise unless create

      begin
        Dir.mkdir(directory, 0o700)
      rescue Errno::EEXIST
        # Another writer can create the directory first.
      end
      File.lstat(directory)
    end
    private_class_method :cache_directory_stat

    def self.trusted_directory_tree?(directory)
      ancestors = [directory]
      while (parent = File.dirname(ancestors.last)) != ancestors.last
        ancestors << parent
      end

      ancestors.reverse_each.all? do |path|
        stat = File.lstat(path)
        # In a sticky directory, only a trusted owner can replace its entries.
        trusted = stat.directory? && (stat.owned? || stat.uid.zero?) &&
                  ((stat.mode & 0o022).zero? || stat.sticky?)
        trusted || skip_cache("another account can change #{path}")
      end
    end
    private_class_method :trusted_directory_tree?

    def self.with_cache_file
      path = safe_cache_path
      return unless path
      return skip_cache_file unless private_cache_file?(File.lstat(path))

      flags = File::RDONLY | File::NOFOLLOW | File::NONBLOCK
      File.open(path, flags) do |file|
        next skip_cache_file unless private_cache_file?(file.stat)

        yield file.binmode
      end
    end
    private_class_method :with_cache_file

    def self.private_cache_file?(stat)
      stat.file? && stat.owned? && (stat.mode & 0o077).zero?
    end
    private_class_method :private_cache_file?

    # The message names the configured path. The checked path differs from it when a parent directory is a link.
    def self.skip_cache_file
      skip_cache("#{File.expand_path(cache_file_path)} must be a file with mode 0600 that the process user owns")
    end
    private_class_method :skip_cache_file

    # Always returns nil. A check that fails returns this value, so the cache call does nothing.
    def self.skip_cache(reason)
      debug_warning { "Disk cache not used: #{reason}" }
      nil
    end
    private_class_method :skip_cache

    def self.warn_cache_error(action, error)
      debug_warning do
        "Failed to #{action} cache #{File.expand_path(cache_file_path)}: #{error.class}"
      rescue StandardError
        "Failed to #{action} cache: #{error.class}"
      end
    end
    private_class_method :warn_cache_error

    # With KSM_DEBUG set, writes the message to standard error. The message holds
    # paths and error types only. A failure here must not change the cache result.
    def self.debug_warning
      warn(yield) if ENV['KSM_DEBUG']
      nil
    rescue StandardError
      nil
    end
    private_class_method :debug_warning
  end

  # Caching post function for disaster recovery
  # Wraps the normal post_function to save responses and fall back to cache on network failure
  # Usage: KeeperSecretsManager.new(config: storage, custom_post_function: KeeperSecretsManager::CachingPostFunction)
  module CachingPostFunction
    module CacheEntry
      HEADER = "KSMR\x01".b.freeze
      KEY_LENGTH = 32
      IV_LENGTH = 12
      TAG_LENGTH = 16
      TIMESTAMP_LENGTH = 8
      MAX_AGE_SECONDS = 24 * 60 * 60
      KEY_INFO = 'KeeperSecretsManager Ruby disaster recovery cache v1'.freeze

      def self.key?(key)
        key.is_a?(String) && key.bytesize == KEY_LENGTH
      end

      def self.encode(transmission_key, body, app_key, context:)
        return nil unless key?(app_key) && key?(transmission_key) && body.is_a?(String) && !body.empty?

        cipher = OpenSSL::Cipher.new('aes-256-gcm')
        cipher.encrypt
        cipher.key = derive_key(app_key)
        iv = cipher.random_iv
        cipher.auth_data = HEADER + context
        plaintext = [Time.now.to_i].pack('Q>') + transmission_key.b + body.b
        HEADER + iv + cipher.update(plaintext) + cipher.final + cipher.auth_tag(TAG_LENGTH)
      rescue OpenSSL::OpenSSLError
        nil
      end

      def self.decode(data, app_key, context:)
        return nil unless key?(app_key) && data.is_a?(String) && data.start_with?(HEADER)

        iv_offset = HEADER.bytesize
        ciphertext_offset = iv_offset + IV_LENGTH
        body_offset = TIMESTAMP_LENGTH + KEY_LENGTH
        return nil if data.bytesize <= ciphertext_offset + body_offset + TAG_LENGTH

        cipher = OpenSSL::Cipher.new('aes-256-gcm')
        cipher.decrypt
        cipher.key = derive_key(app_key)
        cipher.iv = data.byteslice(iv_offset, IV_LENGTH)
        cipher.auth_tag = data.byteslice(-TAG_LENGTH, TAG_LENGTH)
        cipher.auth_data = HEADER + context
        plaintext = cipher.update(data.byteslice(ciphertext_offset...-TAG_LENGTH)) + cipher.final
        age = Time.now.to_i - plaintext.unpack1('Q>')
        return nil if age.negative? || age >= MAX_AGE_SECONDS

        [plaintext.byteslice(TIMESTAMP_LENGTH, KEY_LENGTH), plaintext.byteslice(body_offset..)]
      rescue OpenSSL::OpenSSLError
        nil
      end

      def self.derive_key(app_key)
        OpenSSL::KDF.hkdf(app_key, salt: ''.b, info: KEY_INFO, length: KEY_LENGTH, hash: 'SHA256')
      end
      private_class_method :derive_key
    end
    private_constant :CacheEntry

    # Only get_secret uses the cache. The SDK supplies the app key and request JSON.
    def self.call(url, transmission_key, encrypted_payload, verify_ssl_certs = true, app_key: nil, request_json: nil)
      unless cacheable_url?(url) && CacheEntry.key?(app_key) && request_json.is_a?(String) && !request_json.empty?
        return make_http_request(url, transmission_key, encrypted_payload, verify_ssl_certs)
      end

      # Match the server URL and the request JSON. The JSON includes the client ID.
      context = JSON.generate([url.to_s, request_json]).b

      begin
        response = make_http_request(url, transmission_key, encrypted_payload, verify_ssl_certs)
      rescue NetworkError => error
        raise unless cache_fallback_error?(error)

        entry = CacheEntry.decode(Cache.get_cached_data, app_key, context: context)
        raise unless entry

        transmission_key.key, body = entry
        return Dto::KSMHttpResponse.new(status_code: 200, data: body)
      end

      entry = CacheEntry.encode(transmission_key.key, response.data, app_key, context: context) if response.success?
      Cache.save_cache(entry) if entry
      response
    end

    def self.cache_fallback_error?(error)
      return false unless error.status_code.nil?

      # Use the cache after a connection error, a timeout, or a proxy gateway error.
      # Do not use it after a TLS error or an HTTP protocol error.
      case error.cause
      when nil, SocketError, SystemCallError, IOError, Timeout::Error
        true
      when Net::HTTPExceptions
        proxy_gateway_error?(error.cause.response)
      else
        false
      end
    end
    private_class_method :cache_fallback_error?

    # Net::HTTP raises Net::HTTPExceptions before it sends the request if a proxy refuses the tunnel.
    # A proxy sends one of these replies when it cannot reach the server.
    def self.proxy_gateway_error?(reply)
      case reply
      when Net::HTTPBadGateway, Net::HTTPServiceUnavailable, Net::HTTPGatewayTimeout
        true
      else
        false
      end
    end
    private_class_method :proxy_gateway_error?

    # True when the URL is a get_secret request
    def self.cacheable_url?(url)
      URI.parse(url.to_s).path.to_s.end_with?('/get_secret')
    rescue URI::InvalidURIError
      false
    end
    private_class_method :cacheable_url?

    # Make HTTP request - extracted to be testable
    # This duplicates some logic from Core::SecretsManager#post_function
    # because that method is an instance method
    def self.make_http_request(url, transmission_key, encrypted_payload, verify_ssl_certs)
      uri = URI(url)

      request = Net::HTTP::Post.new(uri)
      request['Content-Type'] = 'application/octet-stream'
      request['PublicKeyId'] = transmission_key.public_key_id.to_s
      request['TransmissionKey'] = Utils.bytes_to_base64(transmission_key.encrypted_key)
      # "EncryptedBearer <base64>" for a federated (OIDC) client, else "Signature <base64>"
      bearer = encrypted_payload.authorization if encrypted_payload.respond_to?(:authorization)
      request['Authorization'] = bearer || "Signature #{Utils.bytes_to_base64(encrypted_payload.signature)}"
      request['Content-Length'] = encrypted_payload.encrypted_payload.bytesize.to_s
      request.body = encrypted_payload.encrypted_payload

      http = Net::HTTP.new(uri.host, uri.port)
      http.use_ssl = true

      if verify_ssl_certs
        http.verify_mode = OpenSSL::SSL::VERIFY_PEER

        # Set up certificate store with system defaults
        store = OpenSSL::X509::Store.new
        store.set_default_paths
        http.cert_store = store
      else
        http.verify_mode = OpenSSL::SSL::VERIFY_NONE
      end

      status_code = nil
      begin
        # Get the status before Net::HTTP reads the reply body.
        response = http.request(request) { |reply| status_code = reply.code.to_i }
      rescue SocketError, SystemCallError, IOError, Timeout::Error, OpenSSL::SSL::SSLError,
             Net::HTTPBadResponse, Net::HTTPHeaderSyntaxError, Net::HTTPExceptions => e
        raise NetworkError.new("HTTP request failed: #{e.message}", status_code: status_code)
      end

      Dto::KSMHttpResponse.new(
        status_code: response.code.to_i,
        data: response.body,
        http_response: response
      )
    end
  end
end
